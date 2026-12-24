#include "sr_hle_internal.h"
#include "sr_opensl.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <net/if.h>
#include <stddef.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define SR_DL_HANDLES 128U

static pthread_mutex_t dl_lock = PTHREAD_MUTEX_INITIALIZER;
static void *dl_handles[SR_DL_HANDLES];
static bool dl_opensl[SR_DL_HANDLES];

static pthread_mutex_t private_files_lock = PTHREAD_MUTEX_INITIALIZER;
static int private_directory = -1;
static atomic_uint snapshot_sequence;

int sr_rt_hle_set_private_directory(const char *path) {
    if (path==NULL || path[0]!='/') return EINVAL;
    int fd=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if (fd<0) return errno;
    struct stat info;
    int error=fstat(fd,&info)<0 ? errno : info.st_uid!=getuid() ? EACCES : 0;
    pthread_mutex_lock(&private_files_lock);
    if (error==0 && private_directory>=0) {
        struct stat existing;
        if (fstat(private_directory,&existing)<0) error=errno;
        else if (existing.st_dev!=info.st_dev || existing.st_ino!=info.st_ino) error=EBUSY;
    } else if (error==0) {
        private_directory=fd;fd=-1;
    }
    pthread_mutex_unlock(&private_files_lock);
    if (fd>=0) close(fd);
    return error;
}

static int write_snapshot(int fd,const char *bytes,size_t size) {
    size_t written=0;
    while (written<size) {
        ssize_t count=write(fd,bytes+written,size-written);
        if (count<0 && errno==EINTR) continue;
        if (count<=0) { if (count==0) errno=EIO;return -1; }
        written+=(size_t)count;
    }
    return 0;
}

static int open_private_snapshot(int flags,const char *bytes,size_t size) {
    pthread_mutex_lock(&private_files_lock);
    int directory=private_directory>=0 ? fcntl(private_directory,F_DUPFD_CLOEXEC,0) : -1;
    int error=private_directory<0 ? ENOTSUP : errno;
    pthread_mutex_unlock(&private_files_lock);
    if (directory<0) { errno=error;return -1; }
    char name[64];int backing=-1;
    for (unsigned attempt=0;attempt<32;attempt++) {
        unsigned seq=atomic_fetch_add_explicit(&snapshot_sequence,1,memory_order_relaxed);
        snprintf(name,sizeof(name),".sr-snapshot-%u-%u",(unsigned)getpid(),seq);
        backing=openat(directory,name,O_CREAT|O_EXCL|O_NOFOLLOW|O_RDWR|O_CLOEXEC,0600);
        if (backing>=0 || errno!=EEXIST) break;
    }
    if (backing<0) { error=errno;close(directory);errno=error;return -1; }
    int result=write_snapshot(backing,bytes,size)<0 ? -1 : openat(directory,name,flags|O_NOFOLLOW);
    error=errno;
    if (result>=0) {
        struct stat original,reader;
        if (fstat(backing,&original)<0 || fstat(result,&reader)<0) {
            error=errno;close(result);result=-1;
        } else if (original.st_dev!=reader.st_dev || original.st_ino!=reader.st_ino) {
            error=EIO;close(result);result=-1;
        }
    }
    if (unlinkat(directory,name,0)<0 && result>=0) {
        error=errno;close(result);result=-1;
    }
    close(backing);close(directory);errno=error;
    return result;
}

static uint32_t dl_handle_insert(void *pointer, bool opensl) {
    if (pointer == NULL) return 0;
    pthread_mutex_lock(&dl_lock);
    uint32_t result = 0;
    for (uint32_t slot = 1; slot < SR_DL_HANDLES; ++slot) {
        if (dl_handles[slot] == NULL) {
            dl_handles[slot] = pointer; dl_opensl[slot] = opensl; result = slot; break;
        }
    }
    pthread_mutex_unlock(&dl_lock);
    return result;
}

static void *dl_handle_get(uint32_t handle, bool remove) {
    if (handle == 0 || handle >= SR_DL_HANDLES) return NULL;
    pthread_mutex_lock(&dl_lock);
    void *result = dl_handles[handle];
    if (remove) { dl_handles[handle] = NULL; dl_opensl[handle] = false; }
    pthread_mutex_unlock(&dl_lock);
    return result;
}

/* 32-bit Android spells RTLD_NOW as 0 and RTLD_GLOBAL as 2. */
static int dl_host_mode(uint32_t guest) {
    int mode = (int)(guest & ~3U);
    mode |= guest & 1U ? RTLD_LAZY : RTLD_NOW;
    if (guest & 2U) mode |= RTLD_GLOBAL;
    return mode;
}

/* A system folder of 32-bit libraries has nothing that this process can load.
 * The same library name selects the platform's 64-bit build. */
static const char *dl_host_path(const char *path, const char *base) {
    static const char *const folders[] = {"/system/lib/", "/vendor/lib/", "/system/vendor/lib/"};
    for (size_t i = 0; i < sizeof(folders)/sizeof(folders[0]); ++i)
        if (strlen(folders[i]) == (size_t)(base-path) && strncmp(path, folders[i], (size_t)(base-path)) == 0)
            return base;
    return path;
}

/* The handle of a library that C# declares and Android does not have. */
#define SR_DL_MISSING UINT32_C(0x7fffff01)

static bool dl_listed(const char *const *names, const char *name, size_t length) {
    for (; *names != NULL; ++names)
        if (strlen(*names) == length && memcmp(*names, name, length) == 0) return true;
    return false;
}

static bool dl_managed_library(const char *base) {
    if (&sr_hle_managed_code == NULL) return false;
    if (strncmp(base, "lib", 3) == 0) base += 3;
    const char *end = strstr(base, ".so");
    return dl_listed(sr_hle_managed_code.libraries, base, end != NULL ? (size_t)(end-base) : strlen(base));
}

void sr_rt_hle_missing_import(struct sr_hle_frame *frame, uint32_t library) {
    static const char kinds[2][28] = {"EntryPointNotFoundException", "DllNotFoundException"};
    static const char space[] = "System", message[] = "Android does not have this function.";
    const uint32_t text = sr_rt_heap_calloc(1, sizeof(kinds[0]) + sizeof(space) + sizeof(message));
    if (text == 0) { sr_hle_fail(frame, SR_TRAP_WINDOW_RANGE); return; }
    memcpy(frame->window + text, kinds[library != 0], sizeof(kinds[0]));
    memcpy(frame->window + text + sizeof(kinds[0]), space, sizeof(space));
    memcpy(frame->window + text + sizeof(kinds[0]) + sizeof(space), message, sizeof(message));
    struct sr_guest_call corlib = {.target = sr_hle_managed_code.get_corlib};
    int status = sr_rt_call_guest(&corlib);
    struct sr_guest_call make = {.target = sr_hle_managed_code.make_exception, .arguments = {
        corlib.result[0], text + sizeof(kinds[0]), text, text + sizeof(kinds[0]) + sizeof(space)}};
    if (status == SR_CALL_OK) status = sr_rt_call_guest(&make);
    sr_rt_heap_free(text);
    if (status != SR_CALL_OK || make.result[0] == 0) { sr_hle_fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); return; }
    frame->result[0] = make.result[0];
    frame->result[1] = sr_hle_managed_code.raise_exception;
}

void sr_hle_dlopen(struct sr_hle_frame *frame) {
    char *path = sr_hle_string(frame, frame->core[0]);
    if (path == NULL) return;
    const char *base = strrchr(path, '/'); base = base != NULL ? base+1 : path;
    void *host = dlopen(dl_host_path(path, base), dl_host_mode(frame->core[1]));
    uint32_t handle = dl_handle_insert(host, strcmp(base,"libOpenSLES.so")==0);
    if (host != NULL && handle == 0) { dlclose(host); errno = EMFILE; }
    if (host == NULL && dl_managed_library(base)) handle = SR_DL_MISSING;
    if (host==NULL || strcmp(base,"libOpenSLES.so")==0)
        sr_hle_log(handle ? SR_LOG_INFO : SR_LOG_ERROR,
                   "HLE dlopen path=%s handle=%u",path,handle);
    sr_hle_finish(frame, handle);
    sr_hle_sync_errno(frame, errno);
}

void sr_hle_dlclose(struct sr_hle_frame *frame) {
    if (frame->core[0] == SR_DL_MISSING) { sr_hle_finish(frame, 0); return; }
    void *host = dl_handle_get(frame->core[0], true);
    if (host == NULL) { sr_hle_fail(frame, SR_TRAP_HANDLE_INVALID); return; }
    int result = dlclose(host);
    sr_hle_finish(frame, (uint32_t)result);
    sr_hle_sync_errno(frame, errno);
}

static uint32_t dl_bridge(const char *name) {
    const struct sr_hle_host_lookup *item = sr_hle_host_lookups;
    while (item != NULL && item->name != NULL && strcmp(item->name, name) != 0) ++item;
    return item != NULL && item->name != NULL ? sr_rt_register_hostcall(item->bridge) : 0;
}

void sr_hle_dlsym(struct sr_hle_frame *frame) {
    char *name = sr_hle_string(frame, frame->core[1]);
    if (frame->core[0] == 0) {
        /* The handle of a dlopen that failed: Android finds nothing there. */
        if (name != NULL) sr_hle_finish(frame, 0);
        return;
    }
    const bool managed = name != NULL && &sr_hle_managed_code != NULL &&
        dl_listed(sr_hle_managed_code.functions, name, strlen(name));
    if (frame->core[0] == SR_DL_MISSING) {
        if (name != NULL)
            sr_hle_finish(frame, managed ? sr_rt_register_hostcall(sr_hle_managed_code.missing_library) : 0);
        return;
    }
    void *host = dl_handle_get(frame->core[0], false);
    if (host == NULL) { sr_hle_fail(frame, SR_TRAP_HANDLE_INVALID); return; }
    if (name == NULL) return;
    void *symbol = dlsym(host, name);
    if (symbol==NULL)
        sr_hle_log(SR_LOG_ERROR,"HLE dlsym missing: symbol=%s",name);
    pthread_mutex_lock(&dl_lock);
    bool opensl = frame->core[0] < SR_DL_HANDLES && dl_opensl[frame->core[0]];
    pthread_mutex_unlock(&dl_lock);
    if (opensl && symbol != NULL) {
        uint32_t bridged = 0;
        int status = sr_hle_opensl_symbol(host,name,symbol,&bridged);
        if (status != 0) {
            if (status < 0) { sr_hle_fail(frame,SR_TRAP_HANDLE_INVALID); return; }
            sr_hle_finish(frame,bridged);sr_hle_sync_errno(frame,errno);return;
        }
    }
    uint32_t guest = symbol != NULL ? sr_rt_host_to_guest(symbol) : 0;
    if (symbol != NULL && guest == 0) guest = dl_bridge(name);
    /* Callers of dlsym expect that a function may be missing. */
    if (symbol != NULL && guest == 0)
        sr_hle_log(SR_LOG_ERROR,"HLE dlsym has no bridge: symbol=%s",name);
    if (guest == 0 && managed) guest = sr_rt_register_hostcall(sr_hle_managed_code.missing_function);
    sr_hle_finish(frame, guest);
    sr_hle_sync_errno(frame, errno);
}

/* The driver decides whether a function exists; the game gets its bridge. */
void sr_hle_eglGetProcAddress(struct sr_hle_frame *frame) {
    char *name = sr_hle_string(frame, frame->core[0]);
    if (name == NULL) return;
    void *host = dlopen("libEGL.so", RTLD_NOW);
    void *(*find)(const char *) = host == NULL ? NULL :
        (void *(*)(const char *))dlsym(host, "eglGetProcAddress");
    uint32_t guest = 0;
    if (find != NULL && find(name) != NULL) {
        guest = dl_bridge(name);
        if (guest == 0) sr_hle_log(SR_LOG_ERROR, "HLE eglGetProcAddress has no bridge: symbol=%s", name);
    }
    sr_hle_finish(frame, guest);
}

static int open_needs_mode(int flags) {
    int result = (flags & O_CREAT) != 0;
#ifdef O_TMPFILE
    result |= (flags & O_TMPFILE) == O_TMPFILE;
#endif
    return result;
}

/* CPU discovery belongs to the guest ISA: code that looks for "neon" or
 * "vfpv4" must not meet the AArch64 names "asimd" and "fp". The view follows
 * what an arm64 kernel shows a 32-bit process, limited to the features the
 * translation implements (no AES, SHA or CRC32). The kernel cannot be asked for
 * it, because CPUs without 32-bit support refuse PER_LINUX32.
 */
#define SR_GUEST_FEATURES "half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt lpae"
enum {
    SR_GUEST_HWCAP = 1 << 1 | 1 << 2 | 1 << 4 | 1 << 6 | 1 << 7 | 1 << 12 | 1 << 13 | 1 << 15 |
                     1 << 16 | 1 << 17 | 1 << 18 | 1 << 20
};

static size_t describe_guest_cpu(char *out, size_t capacity) {
    if (!SR_ARM32_CPU_IDENTITY) {
        static const char fixed[] = "processor\t: 0\nProcessor\t: ARMv7 Processor (v7l)\n"
                                    "CPU architecture: 7\nFeatures\t: vfp vfpv3 neon\n\n";
        memcpy(out, fixed, sizeof(fixed) - 1);
        return sizeof(fixed) - 1;
    }
    static const char unknown[] =
        "processor\t: 0\nFeatures\t: " SR_GUEST_FEATURES "\nCPU architecture: 7\n\n";
    size_t used = 0;
    FILE *host = fopen("/proc/cpuinfo", "re");
    char line[2048];
    bool features = false;
    while (host != NULL && fgets(line, sizeof(line), host) != NULL) {
        bool replaced = strncmp(line, "Features", 8) == 0;
        features |= replaced;
        const char *text = replaced ? "Features\t: " SR_GUEST_FEATURES "\n" : line;
        size_t length = strlen(text);
        if (used + length > capacity) break;
        memcpy(out + used, text, length);
        used += length;
    }
    if (host != NULL) fclose(host);
    if (features) return used;
    memcpy(out, unknown, sizeof(unknown) - 1);
    return sizeof(unknown) - 1;
}

/* A read-only regular fd preserves read/seek/dup/close semantics. Some Android
 * app sandboxes deny memfd creation or /proc/self/fd reopening; use an unlinked
 * app-private snapshot there, or the sealed memfd itself when the app has no
 * private directory. Never fall back to the host's description.
 */
static int open_guest_description(int flags, const char *description, size_t size) {
    if ((flags & O_ACCMODE) != O_RDONLY || open_needs_mode(flags) || (flags & O_TRUNC)) {
        errno = EACCES; return -1;
    }
    if (flags & O_DIRECTORY) { errno = ENOTDIR; return -1; }
    int sealed = -1;
#ifdef SYS_memfd_create
    int backing = (int)syscall(SYS_memfd_create, "sr-guest-cpu", 3U); /* CLOEXEC, ALLOW_SEALING */
    if (backing>=0) {
        int result=-1;
        if (write_snapshot(backing,description,size)>=0) {
            char path[64];
            snprintf(path, sizeof(path), "/proc/self/fd/%d", backing);
            result = open(path, flags);
            int saved = errno;
            if (result<0 && lseek(backing,0,SEEK_SET)==0 &&
                fcntl(backing,1033 /* F_ADD_SEALS */,0xf /* SEAL, SHRINK, GROW, WRITE */)==0 &&
                fcntl(backing,F_SETFD,(flags&O_CLOEXEC) ? FD_CLOEXEC : 0)==0) sealed=backing;
            errno = saved;
        }
        int saved = errno;
        if (sealed<0) close(backing);
        errno = saved;
        if (result>=0) return result;
    }
#else
    errno=ENOSYS;
#endif
    int original_error=errno;
    int result=-1;
    if (original_error==EACCES || original_error==EPERM || original_error==ENOSYS ||
        original_error==ENOTSUP || original_error==ENOENT || original_error==ELOOP) {
        result=open_private_snapshot(flags,description,size);
        if (result<0 && errno==ENOTSUP) errno=original_error;
    }
    if (result<0) return sealed;
    if (sealed>=0) close(sealed);
    return result;
}

static bool guest_cpu_path(const char *path) {
    return strcmp(path, "/proc/cpuinfo") == 0 ||
           (SR_ARM32_CPU_IDENTITY && strcmp(path, "/proc/self/auxv") == 0);
}

static int open_guest_cpu(const char *path, int flags) {
    int result;
    if (strcmp(path, "/proc/self/auxv") == 0) {
        /* AT_HWCAP, AT_PAGESZ, AT_NULL as 32-bit pairs. */
        const uint32_t vector[] = {16, SR_GUEST_HWCAP, 6, 4096, 0, 0};
        result = open_guest_description(flags, (const char *)vector, sizeof(vector));
    } else {
        enum { CAPACITY = 1 << 16 };
        char *text = malloc(CAPACITY);
        if (text == NULL) return -1;
        result = open_guest_description(flags, text, describe_guest_cpu(text, CAPACITY));
        int saved = errno;
        free(text);
        errno = saved;
    }
    int saved = errno;
    sr_hle_log(result<0 ? SR_LOG_ERROR : SR_LOG_INFO,
               "HLE guest %s: result=%d errno=%d",path,result,result<0 ? saved : 0);
    errno = saved;
    return result;
}

bool sr_hle_open_cpu_file(const char *path, const char *mode, FILE **file) {
    if (!SR_ARM32_CPU_IDENTITY || path == NULL || mode == NULL || !guest_cpu_path(path)) return false;
    *file = NULL;
    if (mode[0] != 'r' || strchr(mode, '+') != NULL) { errno = EACCES; return true; }
    int descriptor = open_guest_cpu(path, O_RDONLY | (strchr(mode, 'e') != NULL ? O_CLOEXEC : 0));
    if (descriptor < 0) return true;
    *file = fdopen(descriptor, mode);
    if (*file == NULL) { int saved = errno; close(descriptor); errno = saved; }
    return true;
}

void sr_hle_open(struct sr_hle_frame *frame) {
    char *path = sr_hle_string(frame, frame->core[0]);
    if (path == NULL) return;
    int flags = (int)frame->core[1];
    int result = guest_cpu_path(path) ? open_guest_cpu(path, flags) :
                 open_needs_mode(flags) ? open(path, flags, (mode_t)frame->core[2]) :
                                         open(path, flags);
    sr_hle_finish(frame, (uint32_t)result); sr_hle_sync_errno(frame, errno);
}

void sr_hle_fcntl(struct sr_hle_frame *frame) {
    int descriptor = (int)frame->core[0], command = (int)frame->core[1];
    int result;
    switch (command) {
    case F_GETFD: case F_GETFL:
        result = fcntl(descriptor, command); break;
    case F_SETFD: case F_SETFL: case F_DUPFD:
#ifdef F_DUPFD_CLOEXEC
    case F_DUPFD_CLOEXEC:
#endif
        result = fcntl(descriptor, command, (int)frame->core[2]); break;
    default:
        sr_hle_fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); return;
    }
    sr_hle_finish(frame, (uint32_t)result); sr_hle_sync_errno(frame, errno);
}

/* Request numbers are identical on both Android ABIs; payloads are not.
 * Only requests with a known payload are admitted: an ioctl argument may be
 * a guest pointer, which the kernel must never see untranslated. */
static int ioctl_int_payload(unsigned long request) {
    return request == FIONREAD || request == FIONBIO || request == TIOCOUTQ ||
           request == SIOCATMARK;
}

/* struct ifreq queries whose result fits the ARM32 16-byte union
 * (sockaddr, flags, index, mtu, metric, hardware address, queue length). */
static int ioctl_ifreq_payload(unsigned long request) {
    switch (request) {
    case SIOCGIFADDR: case SIOCGIFBRDADDR: case SIOCGIFNETMASK: case SIOCGIFDSTADDR:
    case SIOCGIFFLAGS: case SIOCGIFINDEX: case SIOCGIFMTU: case SIOCGIFMETRIC:
    case SIOCGIFHWADDR: case SIOCGIFNAME: case SIOCGIFTXQLEN:
        return 1;
    default:
        return 0;
    }
}

_Static_assert(sizeof(struct ifreq) == 40 && offsetof(struct ifreq, ifr_addr) == 16 &&
               SR_G32_IFREQ_UNION == 16 && SR_G32_IFREQ_SIZE == 32,
               "ifreq: name and the first 16 union bytes are shared");

static int ioctl_ifconf(struct sr_hle_frame *frame, int descriptor, uint32_t guest) {
    uint8_t *header = sr_hle_guest(frame, guest, SR_G32_IFCONF_SIZE, true);
    if (header == NULL) return -1;
    int32_t guest_length; uint32_t guest_buffer;
    memcpy(&guest_length, header + SR_G32_IFCONF_LEN, 4);
    memcpy(&guest_buffer, header + SR_G32_IFCONF_BUF, 4);
    struct ifconf host = {0};
    uint8_t *records = NULL;
    size_t count = 0;
    if (guest_buffer != 0) {
        if (guest_length < 0) { errno = EINVAL; return -1; }
        count = (size_t)guest_length / SR_G32_IFREQ_SIZE;
        records = count == 0 ? NULL :
            sr_hle_guest(frame, guest_buffer, (uint32_t)(count * SR_G32_IFREQ_SIZE), true);
        if (count != 0 && records == NULL) return -1;
        host.ifc_req = count == 0 ? NULL : calloc(count, sizeof(struct ifreq));
        if (count != 0 && host.ifc_req == NULL) { errno = ENOMEM; return -1; }
        host.ifc_len = (int)(count * sizeof(struct ifreq));
    }
    int result = ioctl(descriptor, SIOCGIFCONF, &host);
    int error = errno;
    if (result == 0) {
        size_t produced = (size_t)host.ifc_len / sizeof(struct ifreq);
        if (host.ifc_req != NULL) {
            if (produced > count) produced = count;
            for (size_t index = 0; index < produced; ++index) {
                uint8_t *record = records + index * SR_G32_IFREQ_SIZE;
                memcpy(record + SR_G32_IFREQ_NAME, host.ifc_req[index].ifr_name, IFNAMSIZ);
                memcpy(record + SR_G32_IFREQ_UNION, &host.ifc_req[index].ifr_addr,
                       SR_G32_IFREQ_SIZE - SR_G32_IFREQ_UNION);
            }
        }
        int32_t length = (int32_t)(produced * SR_G32_IFREQ_SIZE);
        memcpy(header + SR_G32_IFCONF_LEN, &length, 4);
    }
    free(host.ifc_req);
    errno = error;
    return result;
}

void sr_hle_ioctl(struct sr_hle_frame *frame) {
    int descriptor = (int)frame->core[0];
    unsigned long request = frame->core[1];
    uint32_t argument = frame->core[2];
    int result;
    errno = 0;
    if (ioctl_int_payload(request)) {
        uint8_t *guest = sr_hle_guest(frame, argument, 4, true);
        if (guest == NULL) return;
        int value; memcpy(&value, guest, 4);
        result = ioctl(descriptor, request, &value);
        int error = errno;
        if (result == 0) memcpy(guest, &value, 4);
        errno = error;
    } else if (ioctl_ifreq_payload(request)) {
        uint8_t *guest = sr_hle_guest(frame, argument, SR_G32_IFREQ_SIZE, true);
        if (guest == NULL) return;
        struct ifreq host;
        memset(&host, 0, sizeof(host));
        memcpy(&host, guest, SR_G32_IFREQ_SIZE);
        result = ioctl(descriptor, request, &host);
        int error = errno;
        if (result == 0) memcpy(guest, &host, SR_G32_IFREQ_SIZE);
        errno = error;
    } else if (request == SIOCGIFCONF) {
        result = ioctl_ifconf(frame, descriptor, argument);
        if (frame->status != SR_HLE_OK) return;
    } else {
        sr_hle_log(SR_LOG_ERROR, "HLE ioctl request 0x%lx has no declared payload", request);
        result = -1; errno = ENOTTY;
    }
    sr_hle_finish(frame, (uint32_t)result); sr_hle_sync_errno(frame, errno);
}

/* Linux ARM EABI numbers admitted by this runtime.  The table is intentionally
 * explicit: adding a number requires defining its pointer/width conversion.
 * mprotect/mremap/MAP_FIXED mmap must refuse loaded image spans: translated
 * code may hold RX literals and GOT slots as constants (sr_image_constants). */
enum {
    ARM_NR_EXIT = 1, ARM_NR_READ = 3, ARM_NR_WRITE = 4, ARM_NR_CLOSE = 6,
    ARM_NR_GETPID = 20, ARM_NR_KILL = 37, ARM_NR_DUP = 41,
    ARM_NR_GETPPID = 64, ARM_NR_FSYNC = 118, ARM_NR_SCHED_YIELD = 158,
    ARM_NR_SIGALTSTACK = 186, ARM_NR_GETUID32 = 199, ARM_NR_GETGID32 = 200,
    ARM_NR_GETEUID32 = 201, ARM_NR_GETEGID32 = 202, ARM_NR_GETTID = 224,
    ARM_NR_TKILL = 238, ARM_NR_FUTEX = 240, ARM_NR_TGKILL = 268,
    ARM_NR_INOTIFY_INIT = 316, ARM_NR_INOTIFY_ADD_WATCH = 317, ARM_NR_INOTIFY_RM_WATCH = 318,
    ARM_NR_INOTIFY_INIT1 = 360,
};

/* The guest's own record of its alternate stack. Guest handlers always run
 * below the thread's live ARM32 sp (guest_signal_base), so the stack is
 * remembered and reported, never entered; SS_ONSTACK is therefore never set. */
struct stack32 {
    uint32_t sp;
    int32_t flags;
    uint32_t size;
};
#define GUEST_MINSIGSTKSZ 2048U

static long guest_sigaltstack(struct sr_hle_frame *frame, uint32_t next, uint32_t previous) {
    struct sr_thread_context *context = frame->context;
    struct stack32 staged = {0};
    if (next != 0) {
        const struct stack32 *input = sr_hle_guest(frame, next, sizeof(*input), false);
        if (input == NULL) return -1;
        staged = *input;
    }
    if (previous != 0) {
        struct stack32 *output = sr_hle_guest(frame, previous, sizeof(*output), true);
        if (output == NULL) return -1;
        *output = (struct stack32){.sp = context->guest_altstack,
            .flags = context->guest_altstack_size == 0 ? SS_DISABLE : 0,
            .size = context->guest_altstack_size};
    }
    if (next == 0) return 0;
    if (staged.flags == SS_DISABLE) staged.sp = staged.size = 0;
    else if (staged.flags != 0 && staged.flags != SS_ONSTACK) { errno = EINVAL; return -1; }
    else if (staged.size < GUEST_MINSIGSTKSZ) { errno = ENOMEM; return -1; }
    context->guest_altstack = staged.sp;
    context->guest_altstack_size = staged.size;
    return 0;
}

long sr_hle_syscall_words(struct sr_hle_frame *frame, uint32_t number,
                          struct sr_hle_cursor *cursor) {
    long result;
    switch (number) {
    case ARM_NR_READ: {
        int fd = (int)sr_hle_cursor_u32(cursor);
        uint32_t guest = sr_hle_cursor_u32(cursor), size = sr_hle_cursor_u32(cursor);
        void *buffer = size == 0 ? NULL : sr_hle_guest(frame, guest, size, true);
        if (size != 0 && buffer == NULL) return -1;
        result = read(fd, buffer, size); break;
    }
    case ARM_NR_WRITE: {
        int fd = (int)sr_hle_cursor_u32(cursor);
        uint32_t guest = sr_hle_cursor_u32(cursor), size = sr_hle_cursor_u32(cursor);
        void *buffer = size == 0 ? NULL : sr_hle_guest(frame, guest, size, false);
        if (size != 0 && buffer == NULL) return -1;
        result = write(fd, buffer, size); break;
    }
    case ARM_NR_CLOSE: result = close((int)sr_hle_cursor_u32(cursor)); break;
    case ARM_NR_GETPID: result = getpid(); break;
    case ARM_NR_KILL: {
        pid_t pid = (pid_t)sr_hle_cursor_u32(cursor);
        int signal_number = (int)sr_hle_cursor_u32(cursor);
        if (frame->status != SR_HLE_OK) return -1;
        result = kill(pid, signal_number);
        break;
    }
    case ARM_NR_DUP: result = dup((int)sr_hle_cursor_u32(cursor)); break;
    case ARM_NR_GETPPID: result = getppid(); break;
    case ARM_NR_FSYNC: result = fsync((int)sr_hle_cursor_u32(cursor)); break;
    case ARM_NR_SCHED_YIELD: result = sched_yield(); break;
    case ARM_NR_SIGALTSTACK: {
        uint32_t next = sr_hle_cursor_u32(cursor), previous = sr_hle_cursor_u32(cursor);
        if (frame->status != SR_HLE_OK) return -1;
        result = guest_sigaltstack(frame, next, previous);
        break;
    }
    case ARM_NR_GETUID32: result = getuid(); break;
    case ARM_NR_GETGID32: result = getgid(); break;
    case ARM_NR_GETEUID32: result = geteuid(); break;
    case ARM_NR_GETEGID32: result = getegid(); break;
    case ARM_NR_GETTID: result = syscall(SYS_gettid); break;
    case ARM_NR_TKILL: {
        int thread = (int)sr_hle_cursor_u32(cursor), signal_number = (int)sr_hle_cursor_u32(cursor);
        if (frame->status != SR_HLE_OK) return -1;
        result = syscall(SYS_tkill, thread, signal_number);
        break;
    }
    case ARM_NR_TGKILL: {
        int process = (int)sr_hle_cursor_u32(cursor), thread = (int)sr_hle_cursor_u32(cursor);
        int signal_number = (int)sr_hle_cursor_u32(cursor);
        if (frame->status != SR_HLE_OK) return -1;
        result = syscall(SYS_tgkill, process, thread, signal_number);
        break;
    }
    case ARM_NR_FUTEX: {
        uint32_t address = sr_hle_cursor_u32(cursor);
        int operation = (int)sr_hle_cursor_u32(cursor);
        uint32_t value = sr_hle_cursor_u32(cursor);
        bool has_timeout = false, has_count = false, has_second_word = false, has_value3 = false;
        switch (operation & FUTEX_CMD_MASK) {
        case FUTEX_WAIT:
        case FUTEX_LOCK_PI:
            has_timeout = true;
            break;
        case FUTEX_WAIT_BITSET:
            has_timeout = has_value3 = true;
            break;
        case FUTEX_WAIT_REQUEUE_PI:
            has_timeout = has_second_word = true;
            break;
        case FUTEX_REQUEUE:
            has_count = has_second_word = true;
            break;
        case FUTEX_CMP_REQUEUE:
        case FUTEX_CMP_REQUEUE_PI:
        case FUTEX_WAKE_OP:
            has_count = has_second_word = has_value3 = true;
            break;
        case FUTEX_WAKE_BITSET:
            has_value3 = true;
            break;
        case FUTEX_WAKE:
        case FUTEX_UNLOCK_PI:
        case FUTEX_TRYLOCK_PI:
            break;
        default:
            sr_hle_fail(frame, SR_TRAP_SYSCALL_UNSUPPORTED);
            return -1;
        }
        uint32_t fourth = has_timeout || has_count ? sr_hle_cursor_u32(cursor) : 0;
        uint32_t address2 = 0, value3 = 0;
        if (has_second_word || has_value3) {
            if (!has_timeout && !has_count) ++cursor->word;
            if (has_second_word) address2 = sr_hle_cursor_u32(cursor);
            else ++cursor->word;
            if (has_value3) value3 = sr_hle_cursor_u32(cursor);
        }
        if (frame->status != SR_HLE_OK) return -1;
        uint32_t *word = sr_hle_guest(frame, address, 4, true);
        if (word == NULL) return -1;
        struct timespec timeout;
        uintptr_t argument4 = has_count ? fourth : 0;
        if (has_timeout && fourth != 0) {
            if (sr_hle_timespec_to_host(frame, fourth, &timeout) != 0) return -1;
            argument4 = (uintptr_t)&timeout;
        }
        uint32_t *word2 = NULL;
        if (has_second_word) {
            word2 = sr_hle_guest(frame, address2, 4, true);
            if (word2 == NULL) return -1;
        }
        result = syscall(SYS_futex, word, operation, value, argument4, word2, value3);
        break;
    }
    case ARM_NR_EXIT:
        /* Exiting a host process from an imported syscall is never admitted. */
        sr_hle_fail(frame, SR_TRAP_SYSCALL_UNSUPPORTED); return -1;
    /* Events read from the descriptor have the same layout in both ABIs. */
    case ARM_NR_INOTIFY_INIT: result = inotify_init1(0); break;
    case ARM_NR_INOTIFY_INIT1: result = inotify_init1((int)sr_hle_cursor_u32(cursor)); break;
    case ARM_NR_INOTIFY_ADD_WATCH: {
        int fd = (int)sr_hle_cursor_u32(cursor);
        const char *path = sr_hle_string(frame, sr_hle_cursor_u32(cursor));
        uint32_t mask = sr_hle_cursor_u32(cursor);
        if (frame->status != SR_HLE_OK) return -1;
        if (path == NULL) { errno = EFAULT; return -1; }
        result = inotify_add_watch(fd, path, mask);
        break;
    }
    case ARM_NR_INOTIFY_RM_WATCH: {
        int fd = (int)sr_hle_cursor_u32(cursor);
        result = inotify_rm_watch(fd, (int)sr_hle_cursor_u32(cursor));
        break;
    }
    default:
        /* What a kernel without the call answers; callers must expect it. */
        sr_hle_log(SR_LOG_ERROR, "HLE system call %u is not supported", number);
        errno = ENOSYS;
        return -1;
    }
    return result;
}

void sr_hle_syscall(struct sr_hle_frame *frame) {
    struct sr_hle_cursor cursor = {.frame = frame, .word = 1};
    long result = sr_hle_syscall_words(frame, frame->core[0], &cursor);
    if (frame->status == SR_HLE_OK) {
        sr_hle_finish(frame, (uint32_t)result);
        if (result == -1) sr_hle_sync_errno(frame, errno);
    }
}

static uint32_t spill_register(const struct sr_guest_spill *spill, unsigned reg) {
    if (reg < 4) return (uint32_t)spill->x[reg];
    if (reg < 12) return (uint32_t)spill->x19_x28[reg - 4];
    return 0;
}

int sr_hle_svc_handler(struct sr_thread_context *context, uint32_t immediate,
                       struct sr_guest_spill *spill) {
    if (context == NULL || spill == NULL || immediate != 0) return 1;
    struct sr_hle_frame frame = {.context = context, .window = sr_rt_window_base()};
    uint32_t registers[7];
    for (unsigned index = 0; index < 7; ++index) registers[index] = spill_register(spill, index);
    struct sr_hle_cursor cursor = {.frame = &frame, .svc_words = registers};
    const int incoming_errno = errno;
    long result = sr_hle_syscall_words(&frame, spill_register(spill, 7), &cursor);
    const int error = errno;
    errno = incoming_errno;
    if (frame.status != SR_HLE_OK) return 1;
    spill->x[0] = (uint32_t)(result == -1 ? -error : result);
    return 0;
}

int sr_hle_install_svc(void) {
    sr_rt_set_svc_handler(sr_hle_svc_handler);
    return 0;
}
