/* Diagnostic-only FMOD C API probe. RVAs come from the supplied ARM32 ELF.
 * Load the installed product without a game lifecycle or a replacement mixer.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Diagnostic control only: substitute a supplied CPU description at the host
 * file boundary, without changing translated instructions or guest state. */
__attribute__((visibility("default")))
int open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap);
    }
    if (strcmp(path, "/proc/cpuinfo") == 0) {
        const char *replacement = getenv("SR_PROBE_CPUINFO");
        printf("CPUINFO_OPEN source=%s\n", replacement ? "controlled" : "host");
        if (replacement) path = replacement;
    }
    return (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
}

struct hle_frame {
    uint32_t core[4], guest_sp, result[2], status;
    void *context;
    uint8_t *window;
};
struct guest_call {
    uint32_t target, arguments[4], stack_argument_count;
    const uint32_t *stack_arguments;
    uint32_t result[2];
};
static void (*real_dispatch)(struct hle_frame *, uint32_t);
static int (*call_guest)(struct guest_call *);
static int (*readable)(uint32_t, uint32_t);
static uint8_t *window;
static unsigned observed;

/* Observe the real host boundary; do not alter its result. */
__attribute__((visibility("default")))
int pthread_attr_setstacksize(pthread_attr_t *attr, size_t size) {
    int (*next)(pthread_attr_t *, size_t) = dlsym(RTLD_NEXT, "pthread_attr_setstacksize");
    if (!next) return EINVAL;
    int result = next(attr, size);
    printf("HOST_STACKSIZE requested=%zu result=%d\n", size, result);
    return result;
}

__attribute__((visibility("default")))
void sr_rt_hle_dispatch(struct hle_frame *f, uint32_t op) {
    char name[160] = "";
    int saved = errno;
    if ((op == 5 || op == 6 || op == 12) && readable != NULL) {
        uint32_t address = f->core[op == 6 ? 1 : 0];
        for (unsigned i = 0; i + 1 < sizeof(name) && address <= UINT32_MAX - i; ++i) {
            if (!readable(address + i, 1)) break;
            name[i] = (char)f->window[address + i];
            if (!name[i]) break;
        }
    }
    errno = saved;
    real_dispatch(f, op);
    saved = errno;
    if (op == 5 || op == 6 || op == 12 || op == 14) {
        ++observed;
        printf("HLE op=%u name=%s argument1=%u result=%u status=%u errno=%d\n",
               op, name, f->core[1], f->result[0], f->status, saved);
        fflush(stdout);
    }
    errno = saved;
}

static uint32_t invoke(uint32_t target, uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
    struct guest_call call = {.target = target, .arguments = {a, b, c, d}};
    int status = call_guest(&call);
    printf("CALL target=0x%08x dispatch=%d result=%u\n", target, status, call.result[0]);
    fflush(stdout);
    if (status != 0) exit(3);
    return call.result[0];
}

static uint32_t invoke5(uint32_t target, uint32_t a, uint32_t b,
                        uint32_t c, uint32_t d, uint32_t fifth) {
    struct guest_call call = {.target=target, .arguments={a,b,c,d},
        .stack_argument_count=1, .stack_arguments=&fifth};
    int status = call_guest(&call);
    printf("CALL5 target=0x%08x dispatch=%d result=%u\n", target,status,call.result[0]);
    if (status) exit(3);
    return call.result[0];
}

int main(int argc, char **argv) {
    if (argc != 6 && argc != 7 && argc != 13) return 64;
    setvbuf(stdout, NULL, _IONBF, 0);
    void *owner = dlopen(argv[1], RTLD_NOW | RTLD_GLOBAL);
    if (owner == NULL) { fprintf(stderr, "OWNER_LOAD_FAILED %s\n", dlerror()); return 2; }
    real_dispatch = (void (*)(struct hle_frame *, uint32_t))dlsym(owner, "sr_rt_hle_dispatch");
    call_guest = (int (*)(struct guest_call *))dlsym(owner, "sr_rt_call_guest");
    uint32_t (*guest_base)(const char *) = (uint32_t (*)(const char *))dlsym(owner, "sr_rt_guest_base");
    uint32_t (*heap_malloc)(uint64_t) = (uint32_t (*)(uint64_t))dlsym(owner, "sr_rt_heap_malloc");
    void *(*window_base)(void) = (void *(*)(void))dlsym(owner, "sr_rt_window_base");
    readable = (int (*)(uint32_t, uint32_t))dlsym(owner, "sr_rt_window_readable");
    int (*get_info)(void *, void *, int) = (int (*)(void *, void *, int))dlsym(owner,
        "Java_org_fmod_FMODAudioDevice_fmodGetInfo");
    if (!real_dispatch || !call_guest || !guest_base || !heap_malloc || !window_base ||
        !readable || !get_info || real_dispatch == sr_rt_hle_dispatch) return 2;
    window = window_base();
    /* This export runs the owner's guest constructors first. The supplied
       fmodGetInfo ignores env/self and returns -1 before a mixer exists. */
    printf("OWNER_INITIALIZERS info=%d\n", get_info(NULL, NULL, 0));
    uint32_t base = guest_base("libfmodex.so");
    uint32_t output = heap_malloc(16);
    if (!base || !output || !window) return 2;
    memset(window + output, 0, 16);
    uint32_t create = (uint32_t)strtoul(argv[2], NULL, 0);
    uint32_t init = (uint32_t)strtoul(argv[3], NULL, 0);
    uint32_t release = (uint32_t)strtoul(argv[4], NULL, 0);
    uint32_t drivers = (uint32_t)strtoul(argv[5], NULL, 0);
    if (argc >= 7) {
        struct guest_call cpu = {.target = base + (uint32_t)strtoul(argv[6], NULL, 0)};
        int status = call_guest(&cpu);
        printf("CPU_FEATURES dispatch=%d low=0x%x high=0x%x\n",
               status, cpu.result[0], cpu.result[1]);
        if (status) return 3;
    }
    uint32_t result = invoke(base + create, output, 0, 0, 0);
    uint32_t system; memcpy(&system, window + output, 4);
    printf("FMOD_CREATE result=%u system=%s\n", result, system ? "PRESENT" : "NULL");
    if (result || !system) return 3;
    result = invoke(base + drivers, system, output + 4, 0, 0);
    uint32_t count; memcpy(&count, window + output + 4, 4);
    printf("FMOD_DRIVERS result=%u count=%u\n", result, count);
    result = invoke(base + init, system, 32, 0, 0);
    printf("FMOD_INIT result=%u observed_hle_calls=%u\n", result, observed);
    if (!result && argc == 13) {
        /* Play once, then observe the same channel for a bounded interval.
           Repeated starts overlap long tracks and are not a stream test. */
        size_t length = strlen(argv[7])+1;
        uint32_t path = heap_malloc(length);
        if (!path) return 3;
        memcpy(window+path,argv[7],length);
        uint32_t create_sound = base+(uint32_t)strtoul(argv[8],NULL,0);
        uint32_t play_sound = base+(uint32_t)strtoul(argv[9],NULL,0);
        uint32_t update = base+(uint32_t)strtoul(argv[10],NULL,0);
        uint32_t sound_release = base+(uint32_t)strtoul(argv[11],NULL,0);
        uint32_t is_playing = base+(uint32_t)strtoul(argv[12],NULL,0);
        result = invoke5(create_sound,system,path,0,0,output+8);
        uint32_t sound; memcpy(&sound,window+output+8,4);
        printf("FMOD_CREATE_SOUND result=%u sound=%s\n",result,sound?"PRESENT":"NULL");
        if (!result && !sound) result=1;
        unsigned started=0, active=0;
        uint32_t channel = 0;
        if (!result) {
            result = invoke5(play_sound,system,UINT32_MAX,sound,0,output+12);
            memcpy(&channel,window+output+12,4);
            printf("FMOD_PLAY_SOUND result=%u channel=%s\n",
                   result,channel?"PRESENT":"NULL");
            if (!result && !channel) result=1;
            if (!result) ++started;
        }
        for (unsigned i=0; !result && i<20; ++i) {
            result = invoke(update,system,0,0,0);
            if (result) break;
            result = invoke(is_playing,channel,output+4,0,0);
            uint32_t playing; memcpy(&playing,window+output+4,4);
            if (!result && playing) ++active;
            usleep(400000);
        }
        printf("FMOD_PLAYBACK result=%u started=%u active_observations=%u\n",
               result,started,active);
        if (!result && (!started || !active)) result=1;
        if (sound && !result) result=invoke(sound_release,sound,0,0,0);
    }
    uint32_t released = invoke(base + release, system, 0, 0, 0);
    printf("FMOD_RELEASE result=%u\n",released);
    return result || released ? 4 : 0;
}
