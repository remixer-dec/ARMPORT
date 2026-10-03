#include "sr_hle.h"

#include <errno.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifdef __ANDROID__
#include <android/log.h>
#endif

#define MEMORY_SIZE (2U * 1024U * 1024U)
#define CHECK(value) do { if (!(value)) { \
    fprintf(stderr, "CHECK failed line %d: %s\n", __LINE__, #value); return 1; \
} } while (0)

static uint8_t memory[MEMORY_SIZE];
static uint32_t heap_next = 0x100000;
static struct sr_thread_context context;
static sr_svc_handler installed_svc;
static pthread_mutex_t heap_lock = PTHREAD_MUTEX_INITIALIZER;

int sr_rt_window_readable(uint32_t address, uint32_t size) {
    return address != 0 && address <= MEMORY_SIZE && size <= MEMORY_SIZE - address;
}
int sr_rt_window_writable(uint32_t address, uint32_t size) {
    return sr_rt_window_readable(address, size);
}
void *sr_rt_window_base(void) { return memory; }
uint32_t sr_rt_host_to_guest(const void *host) { return host != NULL ? 0x12340000 : 0; }
void sr_rt_set_svc_handler(sr_svc_handler handler) { installed_svc = handler; }
__attribute__((noreturn)) void sr_rt_signal_unsupported(uint32_t signal_number) {
    (void)signal_number; abort();
}
struct sr_thread_context *sr_rt_thread_context_current(void) { return &context; }

uint32_t sr_rt_heap_malloc(uint64_t size) {
    if (size == 0) size = 1;
    if (size > 0x10000) { errno = ENOMEM; return 0; }
    pthread_mutex_lock(&heap_lock);
    uint32_t result = (heap_next + 15U) & ~15U;
    heap_next = result + (uint32_t)size;
    pthread_mutex_unlock(&heap_lock);
    return heap_next <= MEMORY_SIZE ? result : 0;
}
uint32_t sr_rt_heap_calloc(uint64_t count, uint64_t size) {
    if (count != 0 && size > UINT32_MAX / count) { errno = ENOMEM; return 0; }
    uint32_t result = sr_rt_heap_malloc(count * size);
    if (result != 0) memset(memory + result, 0, (size_t)(count * size));
    return result;
}
uint32_t sr_rt_heap_realloc(uint32_t guest, uint64_t size) {
    if (guest == 0) return sr_rt_heap_malloc(size);
    if (size == 0) return 0;
    uint32_t result = sr_rt_heap_malloc(size);
    if (result != 0) memcpy(memory + result, memory + guest, size < 64 ? (size_t)size : 64);
    return result;
}
void sr_rt_heap_free(uint32_t guest) { (void)guest; }

static uint32_t shadow_pushes;
static uint32_t shadow_pops;
static uint32_t shadow_kind;
static uint32_t calls_while_signal_marked;
void sr_rt_shadow_push(struct sr_thread_context *owner, struct sr_shadow_record *record) {
    if (owner == &context && record != NULL) { ++shadow_pushes; shadow_kind = record->kind; }
}
void sr_rt_shadow_pop(struct sr_thread_context *owner, struct sr_shadow_record *record) {
    if (owner == &context && record != NULL && record->kind == shadow_kind) ++shadow_pops;
}

static sigjmp_buf longjmp_return;
static struct sr_thread_context *longjmp_context;
static uint32_t longjmp_env;
static uint32_t longjmp_value;
void sr_rt_longjmp(struct sr_thread_context *owner, uint32_t env, uint32_t value) {
    longjmp_context = owner; longjmp_env = env; longjmp_value = value;
    siglongjmp(longjmp_return, 1);
}

int sr_rt_call_guest(struct sr_guest_call *call) {
    if (shadow_pushes != shadow_pops && shadow_kind == SR_SHADOW_SIGNAL) {
        ++calls_while_signal_marked;
    }
    if (call == NULL || call->target == 0) return SR_CALL_INDIRECT_MISS;
    call->result[0] = call->target == 0x10003 ? sr_rt_hle_pthread_self() : call->arguments[0] + 1;
    call->result[1] = 0;
    return SR_CALL_OK;
}

static struct sr_hle_frame frame(void) {
    struct sr_hle_frame value;
    memset(&value, 0, sizeof(value));
    value.guest_sp = 0x8000;
    value.context = &context;
    value.window = memory;
    return value;
}

static uint32_t put_string(uint32_t at, const char *value) {
    memcpy(memory + at, value, strlen(value) + 1); return at;
}
static void put_u32(uint32_t at, uint32_t value) { memcpy(memory + at, &value, 4); }
static void put_u64(uint32_t at, uint64_t value) { memcpy(memory + at, &value, 8); }

static int test_allocator_errno(void) {
    struct sr_hle_frame f = frame();
    f.core[0] = 48; sr_hle_malloc(&f);
    CHECK(f.status == 0 && f.result[0] >= 0x100000);
    uint32_t first = f.result[0]; memset(memory + first, 0xa5, 48);
    f = frame(); f.core[0] = first; f.core[1] = 80; sr_hle_realloc(&f);
    CHECK(f.status == 0 && memory[f.result[0]] == 0xa5);
    f = frame(); f.core[0] = 4; f.core[1] = 16; sr_hle_calloc(&f);
    CHECK(f.result[0] != 0 && memory[f.result[0] + 63] == 0);
    f = frame(); sr_hle___errno(&f);
    CHECK(f.result[0] == context.errno_slot_address);
    return 0;
}

static int test_format_register_stack(void) {
    put_string(0x1000, "%d %s %p %lld"); put_string(0x1100, "guest");
    struct sr_hle_frame f = frame();
    f.core[0] = 0x1200; f.core[1] = 128; f.core[2] = 0x1000; f.core[3] = (uint32_t)-7;
    put_u32(0x8000, 0x1100); put_u32(0x8004, 0x00abcdef);
    put_u64(0x8008, UINT64_C(1234567890123));
    sr_hle_snprintf(&f);
    CHECK(f.status == 0);
    char expected[128];
    CHECK(snprintf(expected,sizeof(expected),"%d %s %p %lld",-7,"guest",(void *)(uintptr_t)0x00abcdef,
                   1234567890123LL)>0);
    CHECK(strcmp((char *)memory + 0x1200, expected) == 0);
    return 0;
}

static int test_format_n_rejected(void) {
    put_string(0x1300, "bad%n");
    struct sr_hle_frame f = frame();
    f.core[0] = 0x1400; f.core[1] = 32; f.core[2] = 0x1300; f.core[3] = 0x1500;
    sr_hle_snprintf(&f);
    CHECK(f.status == SR_TRAP_IMPORT_UNIMPLEMENTED);
    const char *unsupported[]={"%ls","%9999999999999999999999999999999999999999999999999999999999999999999999999999999d"};
    for(size_t i=0;i<sizeof(unsupported)/sizeof(*unsupported);++i) {
        put_string(0x1300,unsupported[i]);memory[0x1400]=0xa5;f=frame();
        f.core[0]=0x1400;f.core[1]=32;f.core[2]=0x1300;f.core[3]=0x1500;
        sr_hle_snprintf(&f);
        CHECK(f.status!=0 && memory[0x1400]==0xa5);
    }
    return 0;
}
#ifdef __ANDROID__
static int test_android_logging(void) {
    put_string(0x1300,"armport-sr-e2-format");put_string(0x1400,"%d %.1f %s");put_string(0x1500,"message");
    const unsigned priorities[]={ANDROID_LOG_INFO,ANDROID_LOG_DEBUG};
    for(unsigned i=0;i<2;++i) {
        errno=EDOM;int expected=__android_log_print(priorities[i],"armport-sr-e2-format","%d %.1f %s",9,1.25,"message");
        int expected_errno=errno;struct sr_hle_frame f=frame();
        f.core[0]=priorities[i];f.core[1]=0x1300;f.core[2]=0x1400;f.core[3]=9;
        uint64_t bits;double real=1.25;memcpy(&bits,&real,8);put_u64(0x8000,bits);put_u32(0x8008,0x1500);
        errno=EDOM;sr_hle___android_log_print(&f);
        CHECK(!f.status && (int32_t)f.result[0]==expected && errno==expected_errno);
    }
    puts("native-HLE actual_liblog=PASS filtering_return_errno=2");return 0;
}
#endif

static int test_va_list_forwarding(void) {
    put_string(0x1600, "%d %.1f %s"); put_string(0x1700, "forwarded");
    put_u32(0x1800, 9);
    double number = 2.5; uint64_t bits; memcpy(&bits, &number, 8);
    put_u64(0x1808, bits); put_u32(0x1810, 0x1700);
    struct sr_hle_frame f = frame();
    f.core[0] = 0x1900; f.core[1] = 64; f.core[2] = 0x1600; f.core[3] = 0x1800;
    sr_hle_vsnprintf(&f);
    CHECK(f.status == 0 && strcmp((char *)memory + 0x1900, "9 2.5 forwarded") == 0);
    return 0;
}

static int test_scan(void) {
    put_string(0x1a00, "-12 feed value 2.5"); put_string(0x1b00, "%d %x %s %f");
    struct sr_hle_frame f = frame();
    f.core[0] = 0x1a00; f.core[1] = 0x1b00; f.core[2] = 0x1c00; f.core[3] = 0x1c04;
    put_u32(0x8000, 0x1d00); put_u32(0x8004, 0x1e00); sr_hle_sscanf(&f);
    int32_t signed_value; uint32_t hex_value;
    memcpy(&signed_value, memory + 0x1c00, 4); memcpy(&hex_value, memory + 0x1c04, 4);
    float floating; memcpy(&floating, memory + 0x1e00, 4);
    CHECK(f.status == 0 && f.result[0] == 4 && signed_value == -12 && hex_value == 0xfeed);
    CHECK(strcmp((char *)memory + 0x1d00, "value") == 0);
    CHECK(floating == 2.5f);
    const struct { const char *input,*guest_format,*host_format;unsigned bytes; } vectors[]={
        {" x","%c","%c",1},{"ab cd","%3c","%3c",3},{"ab","%3c","%3c",2},
        {"12345","%2u","%2u",4},{" -12","%hhd","%hhd",1},{"257","%hu","%hu",2},
        {"4294967305","%lld","%lld",8},{"42","%ld","%d",4},{"42","%zu","%u",4},
        {"012","%i","%i",4},{"feed","%x","%x",4},{"1.25tail","%3lf","%3lf",8},
        {"1.25tail","%f","%f",4},{"0x1.4p0","%la","%la",8},
        {" abcdef","%3s","%3s",4},{"abc123","%[a-z]","%[a-z]",4},
        {"abc xyz","%3[^ ]","%3[^ ]",4},{"]]x","%[]]","%[]]",3},
        {"8 42","%*u %u","%*u %u",4},{"abcZ","%*3c%c","%*3c%c",1},
        {"","%u","%u",0},{"bad","%u","%u",0},{"   ","%u","%u",0},
        {"","X","X",0},{"8","%*u%u","%*u%u",0}};
    for(size_t i=0;i<sizeof(vectors)/sizeof(*vectors);++i) {
        union { uint64_t alignment;unsigned char bytes[32]; } expected;
        memset(expected.bytes,0xa5,sizeof(expected.bytes));memset(memory+0x1c00,0xa5,sizeof(expected.bytes));
        errno=E2BIG;
        int count=sscanf(vectors[i].input,vectors[i].host_format,expected.bytes),expected_errno=errno;
        put_string(0x1a00,vectors[i].input);put_string(0x1b00,vectors[i].guest_format);
        f=frame();f.core[0]=0x1a00;f.core[1]=0x1b00;f.core[2]=0x1c00;errno=E2BIG;
        sr_hle_sscanf(&f);
        if (f.status || (int32_t)f.result[0]!=count || errno!=expected_errno) {
            fprintf(stderr,"scanf-vector=%zu status=%u result=%d/%d errno=%d/%d\n",i,f.status,(int32_t)f.result[0],count,
                    errno,expected_errno);return 1;
        }
        if (memcmp(memory+0x1c00,expected.bytes,vectors[i].bytes)) {
            fprintf(stderr,"scanf-vector=%zu format=%s bytes=%u first=%u/%u second=%u/%u\n",i,vectors[i].guest_format,
                    vectors[i].bytes,memory[0x1c00],expected.bytes[0],memory[0x1c01],expected.bytes[1]);return 1;
        }
        CHECK(memory[0x1c00+vectors[i].bytes]==0xa5);
    }
    const char *unsupported[]={"%n","%ls","%ms","%Lf","%0d","%9999999999d","%[abc"};
    for(size_t i=0;i<sizeof(unsupported)/sizeof(*unsupported);++i) {
        put_string(0x1a00,"42");put_string(0x1b00,unsupported[i]);memory[0x1c00]=0xa5;
        f=frame();f.core[0]=0x1a00;f.core[1]=0x1b00;f.core[2]=0x1c00;sr_hle_sscanf(&f);
        CHECK(f.status==SR_TRAP_IMPORT_UNIMPLEMENTED && memory[0x1c00]==0xa5);
    }
    return 0;
}

static int test_strtol_overflow(void) {
    put_string(0x2000, "2147483648tail");
    struct sr_hle_frame f = frame();
    int32_t result = sr_hle_strtol32(&f, 0x2000, 0x2100, 10, 0);
    int32_t guest_errno; uint32_t end;
    memcpy(&guest_errno, memory + context.errno_slot_address, 4); memcpy(&end, memory + 0x2100, 4);
    CHECK(result == INT32_MAX && guest_errno == ERANGE && end == 0x200a);
    put_string(0x2000, " -1");
    memset(memory + context.errno_slot_address, 0, 4);
    f = frame();
    result = sr_hle_strtol32(&f, 0x2000, 0x2100, 10, 1);
    memcpy(&guest_errno, memory + context.errno_slot_address, 4); memcpy(&end, memory + 0x2100, 4);
    CHECK((uint32_t)result == UINT32_MAX && guest_errno == 0 && end == 0x2003);
    put_string(0x2000, "-4294967296");
    f = frame();
    result = sr_hle_strtol32(&f, 0x2000, 0, 10, 1);
    memcpy(&guest_errno, memory + context.errno_slot_address, 4);
    CHECK((uint32_t)result == UINT32_MAX && guest_errno == ERANGE);
    return 0;
}

static int test_mutex_recursive_and_near_miss(void) {
    CHECK(sr_hle_mutex_lock(0x2200, 0x4000) == 0);
    CHECK(sr_hle_mutex_lock(0x2200, 0x4000) == 0);
    CHECK(sr_hle_mutex_unlock(0x2200, 0x4000) == 0);
    CHECK(sr_hle_mutex_unlock(0x2200, 0x4000) == 0);
    CHECK(sr_hle_mutex_destroy(0x2200) == 0);
    CHECK(sr_hle_mutex_lock(0x2204, 0x4001) == EINVAL);
    return 0;
}

static int test_tls_values(void) {
    uint32_t key = 0;
    CHECK(sr_hle_pthread_key_create(&key, 0) == 0 && key != 0);
    CHECK(sr_hle_pthread_setspecific(key, 0xdeadbeef) == 0);
    CHECK(sr_hle_pthread_getspecific(key) == 0xdeadbeef);
    CHECK(sr_hle_pthread_setspecific(key, 0) == 0);
    CHECK(sr_hle_pthread_key_delete(key) == 0);
    return 0;
}

static void *foreign_thread_identity(void *opaque) {
    uint32_t *token = opaque;
    errno = EDOM;
    *token = sr_rt_hle_pthread_self();
    return (void *)(uintptr_t)(*token && *token == sr_rt_hle_pthread_self() && errno == EDOM);
}

static int test_pthread_create(void) {
    errno = EDOM;
    uint32_t self = sr_rt_hle_pthread_self();
    CHECK(self && self == sr_rt_hle_pthread_self() && errno == EDOM);
    CHECK(sr_rt_hle_thread_current(self) != NULL);
    struct sr_hle_frame f = frame();
    f.core[0] = 0x2300; f.core[2] = 0x10001; f.core[3] = 41;
    sr_hle_pthread_create(&f);
    uint32_t handle; memcpy(&handle, memory + 0x2300, 4);
    CHECK(f.status == 0 && f.result[0] == 0 && handle != 0);
    uint32_t result = 0;
    CHECK(sr_hle_pthread_kill(handle, 0) == 0);
    CHECK(sr_hle_pthread_join(handle, &result) == 0 && result == 42);
    CHECK(sr_hle_pthread_join(handle, &result) == ESRCH);
    f = frame(); f.core[0] = 0x2300; f.core[2] = 0x10003;
    sr_hle_pthread_create(&f);
    uint32_t next; memcpy(&next, memory + 0x2300, 4);
    CHECK(f.result[0] == 0 && next && next != handle && next != self);
    CHECK(sr_hle_pthread_join(next, &result) == 0 && result == next);
    CHECK(sr_hle_pthread_kill(handle, 0) == ESRCH);
    CHECK(sr_rt_hle_thread_current(next) == NULL);
    pthread_t foreign; uint32_t foreign_token = 0; void *foreign_result;
    CHECK(pthread_create(&foreign, NULL, foreign_thread_identity, &foreign_token) == 0);
    CHECK(pthread_join(foreign, &foreign_result) == 0 && foreign_result != NULL);
    CHECK(foreign_token != self && sr_rt_hle_thread_current(foreign_token) == NULL);
    CHECK(sr_hle_cond_init(0x2310, 1) == ENOTSUP);
    CHECK(sr_hle_cond_init(0x2310, 0) == 0);
    CHECK(sr_hle_cond_destroy(0x2310) == 0);
    CHECK(sr_hle_sem_init(0x2320, 0, 1) == 0);
    CHECK(sr_hle_sem_wait(0x2320) == 0);
    CHECK(sr_hle_sem_post(0x2320) == 0);
    CHECK(sr_hle_sem_destroy(0x2320) == 0);
    CHECK(sr_hle_sem_wait(0x2320) == EINVAL);
    CHECK(sr_hle_sem_init(0x2320, 1, 1) == ENOTSUP);
    return 0;
}

static int test_syscall_table(void) {
    struct sr_hle_frame f = frame(); f.core[0] = 20; sr_hle_syscall(&f);
    CHECK(f.status == 0 && f.result[0] == (uint32_t)getpid());
    f = frame(); f.core[0] = 9999; sr_hle_syscall(&f);
    CHECK(f.status == SR_TRAP_SYSCALL_UNSUPPORTED);
    f = frame(); f.core[0] = 240; f.core[1] = 0x2310; f.core[2] = 1; f.core[3] = 1;
    put_u32(0x2310, 0); put_u32(0x8000, 0); put_u32(0x8004, 0); put_u32(0x8008, 0);
    sr_hle_syscall(&f);
    CHECK(f.status == 0 && (int32_t)f.result[0] >= 0);
    CHECK(sr_hle_install_svc() == 0 && installed_svc == sr_hle_svc_handler);
    return 0;
}

static int test_width_structs(void) {
    struct sr_hle_frame f = frame();
    int32_t timeval[2] = {123, 999999}; memcpy(memory + 0x2400, timeval, 8);
    int64_t seconds, micros;
    CHECK(sr_hle_timeval_to_host(&f, 0x2400, &seconds, &micros) == 0);
    CHECK(seconds == 123 && micros == 999999);
    CHECK(sr_hle_timeval_from_host(&f, 0x2410, INT64_C(2147483648), 0) == EOVERFLOW);
    struct timespec time = {.tv_sec = 5, .tv_nsec = 7};
    CHECK(sr_hle_timespec_from_host(&f, 0x2420, &time) == 0);
    struct timespec roundtrip;
    CHECK(sr_hle_timespec_to_host(&f, 0x2420, &roundtrip) == 0);
    CHECK(roundtrip.tv_sec == 5 && roundtrip.tv_nsec == 7);
    return 0;
}

static int test_width_functions(void) {
    struct sr_hle_frame f = frame();
    int32_t now;
    CHECK(sr_hle_time32(&f, 0x2600, &now) == 0 && now > 0);
    CHECK(sr_hle_difftime32(20, 3) == 17.0);
    CHECK(sr_hle_clock_gettime32(&f, CLOCK_MONOTONIC, 0x2610) == 0);
    CHECK(sr_hle_gettimeofday32(&f, 0x2620) == 0);
    put_u32(0x2630, 0); put_string(0x2700, "%Y-%m-%d");
    CHECK(sr_hle_gmtime_r32(&f, 0x2630, 0x2640) == 0);
    CHECK(sr_hle_strftime32(&f, 0x2800, 32, 0x2700, 0x2640) == 10);
    CHECK(strcmp((char *)memory + 0x2800, "1970-01-01") == 0);
    int32_t invalid_timeval[2] = {0, 1000000}; memcpy(memory + 0x2900, invalid_timeval, 8);
    CHECK(sr_hle_select32(&f, 0, 0, 0, 0, 0x2900) == -1);
    return 0;
}

static int test_attr_cond_side_tables(void) {
    CHECK(sr_hle_attr_init(0x2a00) == 0);
    CHECK(sr_hle_attr_setstacksize(0x2a00, SR_THREAD_STACK_DEFAULT) == 0);
    CHECK(sr_hle_attr_setdetachstate(0x2a00, PTHREAD_CREATE_DETACHED) == 0);
    CHECK(sr_hle_attr_destroy(0x2a00) == 0);
    CHECK(sr_hle_mutexattr_init(0x2a10) == 0);
    CHECK(sr_hle_mutexattr_settype(0x2a10, PTHREAD_MUTEX_RECURSIVE) == 0);
    CHECK(sr_hle_mutex_init(0x2a20, 0x2a10) == 0);
    CHECK(sr_hle_mutex_lock(0x2a20, 0) == 0);
    CHECK(sr_hle_mutex_unlock(0x2a20, 0) == 0);
    CHECK(sr_hle_mutex_destroy(0x2a20) == 0);
    CHECK(sr_hle_mutexattr_destroy(0x2a10) == 0);
    CHECK(sr_hle_cond_signal(0x2a30, 0, 0) == 0);
    CHECK(sr_hle_cond_signal(0x2a30, 0, 1) == 0);
    CHECK(sr_hle_cond_destroy(0x2a30) == 0);
    return 0;
}

static int test_dispatch_near_miss(void) {
    struct sr_hle_frame f = frame();
    sr_rt_hle_dispatch(&f, 999);
    CHECK(f.status == SR_TRAP_IMPORT_UNIMPLEMENTED);
    return 0;
}

static int test_signal_and_handle_near_misses(void) {
    uint32_t ignored[5] = {1, 0, 0, 0, 0}; memcpy(memory + 0x2500, ignored, sizeof(ignored));
    struct sr_hle_frame f = frame();
    f.core[0] = SIGUSR1; f.core[1] = 0x2500; sr_hle_sigaction(&f);
    CHECK(f.status == 0 && f.result[0] == 0);
    f = frame(); f.core[0] = 99; sr_hle_dlclose(&f);
    CHECK(f.status == SR_TRAP_HANDLE_INVALID);
    /* A guest handler runs under a host-signal shadow marker (SR-C4). */
    uint32_t handler[5] = {0x2000, 0, 0, 0, 0}; memcpy(memory + 0x2540, handler, sizeof(handler));
    f = frame(); f.core[0] = SIGUSR2; f.core[1] = 0x2540; sr_hle_sigaction(&f);
    CHECK(f.status == 0 && f.result[0] == 0);
    context.guest_sp = 0x9000; context.stack_low = 0x1000;
    CHECK(raise(SIGUSR2) == 0);
    CHECK(shadow_pushes == 1 && shadow_pops == 1 && shadow_kind == SR_SHADOW_SIGNAL);
    CHECK(calls_while_signal_marked == 1);
    /* siglongjmp hands the guest buffer to the runtime resume. */
    if (sigsetjmp(longjmp_return, 1) == 0) {
        f = frame(); f.core[0] = 0x2600; f.core[1] = 5; sr_hle_siglongjmp(&f);
        return 1;
    }
    CHECK(longjmp_context == &context && longjmp_env == 0x2600 && longjmp_value == 5);
    return 0;
}

int main(void) {
    memset(memory, 0, sizeof(memory)); memset(&context, 0, sizeof(context));
    context.errno_slot_address = 0x100;
    int (*tests[])(void) = {test_allocator_errno, test_format_register_stack,
        test_format_n_rejected, test_va_list_forwarding, test_scan,
        test_strtol_overflow, test_mutex_recursive_and_near_miss, test_tls_values,
        test_pthread_create, test_syscall_table, test_width_structs,
        test_width_functions, test_attr_cond_side_tables, test_dispatch_near_miss,
        test_signal_and_handle_near_misses};
    for (size_t index = 0; index < sizeof(tests) / sizeof(tests[0]); ++index)
        if (tests[index]() != 0) return 1;
#ifdef __ANDROID__
    if (test_android_logging()) return 1;
#endif
    puts("SR-D3 Linux HLE gate PASS cases=15");
    return 0;
}
