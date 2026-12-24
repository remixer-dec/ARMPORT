#include "sr_hle_internal.h"

#include <errno.h>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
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

/* Deliberately clobber errno: HLE diagnostic calls must preserve it. */
void sr_rt_log(int level, const char *format, ...) {
    (void)level;(void)format;errno=EBUSY;
}

/* Reproduce an app sandbox denying anonymous-fd reopening, without changing
 * the HLE implementation or the kernel's permissions during the test. */
static int test_reject_proc_fd;
int open(const char *path,int flags,...) {
    mode_t mode=0;
    if ((flags&O_CREAT) || (flags&O_TMPFILE)==O_TMPFILE) {
        va_list args;va_start(args,flags);mode=va_arg(args,mode_t);va_end(args);
    }
    if (test_reject_proc_fd && strncmp(path,"/proc/self/fd/",14)==0) {
        errno=EACCES;return -1;
    }
    return (int)syscall(SYS_openat,AT_FDCWD,path,flags,mode);
}
#if defined(__GLIBC__)
/* glibc fortifies two-argument open calls through a separate entry. */
int __open_2(const char *path,int flags) { return open(path,flags); }
#endif

int sr_rt_window_readable(uint32_t address, uint32_t size) {
    return address != 0 && address <= MEMORY_SIZE && size <= MEMORY_SIZE - address;
}
int sr_rt_window_writable(uint32_t address, uint32_t size) {
    return sr_rt_window_readable(address, size);
}
void *sr_rt_window_base(void) { return memory; }
static const void *test_unmapped_host;
uint32_t sr_rt_host_to_guest(const void *host) {
    return host != NULL && host != test_unmapped_host ? 0x12340000 : 0;
}
static void test_bridge(void) {}
const struct sr_hle_touch_drag sr_hle_touch_drag = {0, 0x1400, 0x1500, 0x1600, 0x1700, 4, 12, 1, 2.0F, test_bridge};
static const struct sr_hle_text_function test_text_functions[] = {
    {0, 0x1800, 1, 6, SR_HLE_TEXT_CONTENT, test_bridge}, {0, 0x1804, 1, 2, SR_HLE_TEXT_STRING, test_bridge},
    {0, 0x1808, 0, 1, SR_HLE_TEXT_RESULT, test_bridge}};
const struct sr_hle_game_text sr_hle_game_text = {test_text_functions, 3, 0x1900, 0x1904, 0x1908, 0x190C};
static uint32_t test_strings = 0x60000, test_kept, test_released, test_drawn, test_drawn_words[6];
static struct { uint32_t id; float position[2], delta[2], duration; uint32_t taps, phase; } test_touch;
static float test_clock, test_delta_time;
static uint32_t float_bits(float value) { uint32_t bits; memcpy(&bits, &value, 4); return bits; }
int sr_rt_replace_engine_function(const struct sr_runtime_tables *tables, uint32_t slot, uint32_t original, uint32_t replacement) {
    (void)tables; (void)slot; (void)original; (void)replacement; return 0;
}
const struct sr_hle_host_lookup sr_hle_host_lookups[] = {{"cos", test_bridge}, {0, 0}};
static void test_missing_library(void) {}
static void test_missing_function(void) { (void)memory; }
static const char *const test_managed_libraries[] = {"advapi32.dll", 0}, *const test_managed_functions[] = {
    "RegOpenKey", "kqueue", 0};
const struct sr_hle_managed_code sr_hle_managed_code = {test_managed_libraries, test_managed_functions,
    0x1100, 0x1200, 0x3000, test_missing_library, test_missing_function};
static char test_exception[64];
static struct { uint32_t guest; void (*adapter)(void); } test_hostcalls[80];
uint32_t sr_rt_register_hostcall(void (*adapter)(void)) {
    size_t slot = 0;
    while (slot < 80 && test_hostcalls[slot].guest != 0 && test_hostcalls[slot].adapter != adapter) ++slot;
    if (adapter == NULL || slot == 80) return 0;
    if (test_hostcalls[slot].guest == 0) {
        test_hostcalls[slot].guest = sr_rt_heap_calloc(1,4); test_hostcalls[slot].adapter = adapter;
    }
    return test_hostcalls[slot].guest;
}
void *sr_rt_guest_entry(uint32_t guest) {
    return guest == 0x2000 || guest == 0x2004 || guest == 0x10001 ? (void *)(uintptr_t)guest : NULL;
}
void sr_rt_set_svc_handler(sr_svc_handler handler) { installed_svc = handler; }
__attribute__((noreturn)) void sr_rt_signal_unsupported(uint32_t signal_number) {
    (void)signal_number; abort();
}
struct sr_thread_context *sr_rt_thread_context_current(void) { return &context; }
static uint32_t thread_stack_requested;
static int thread_context_failure;
struct sr_thread_context *sr_rt_thread_context_create(uint32_t size) {
    if (thread_context_failure) { errno = ENOMEM; return NULL; }
    thread_stack_requested = size;
    return &context;
}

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
/* Written from the signal handler. */
static volatile uint32_t calls_while_signal_marked;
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

static void test_observe_callback(const struct sr_guest_call *call);
static int test_callback_failure;
static volatile uint32_t signal_call_sp, signal_call_info;
int sr_rt_call_guest(struct sr_guest_call *call) {
    if (shadow_pushes != shadow_pops && shadow_kind == SR_SHADOW_SIGNAL) {
        ++calls_while_signal_marked;
        signal_call_sp = context.guest_sp;
        signal_call_info = call != NULL ? call->arguments[1] : 0;
    }
    if (call == NULL || call->target == 0) return SR_CALL_INDIRECT_MISS;
    if (call->target==0x2000 || call->target==0x2004) {
        if (test_callback_failure) return test_callback_failure;
        test_observe_callback(call);
    }
    if (call->target == 0x1900) { call->result[0] = 0x77; return SR_CALL_OK; }
    if (call->target == 0x1904) {
        if (call->arguments[0] != 0x77) return SR_CALL_INDIRECT_MISS;
        call->result[0] = test_strings;
        memcpy(memory + test_strings + 8, &call->arguments[1], 4);
        test_strings += 16 + 2 * call->arguments[1] + (call->arguments[1] & 1) * 2;
        return SR_CALL_OK;
    }
    if (call->target == 0x1908) { call->result[0] = ++test_kept; return SR_CALL_OK; }
    if (call->target == 0x190C) { ++test_released; return SR_CALL_OK; }
    if (call->target >= 0x1800 && call->target <= 0x1808) {
        memcpy(test_drawn_words, call->arguments, 16);
        if (call->stack_argument_count == 2) memcpy(test_drawn_words + 4, call->stack_arguments, 8);
        if (call->target == 0x1800) memcpy(&test_drawn, memory + call->arguments[1] + 8, 4);
        if (call->target == 0x1804) test_drawn = call->arguments[1];
        call->result[0] = call->target == 0x1808 ? test_drawn : 0x55;
        call->result[1] = 0x66;
        return SR_CALL_OK;
    }
    if (call->target == 0x1400) { memcpy(memory + call->arguments[0], &test_touch, sizeof(test_touch)); return SR_CALL_OK; }
    if (call->target == 0x1500) { call->result[0] = float_bits(test_delta_time); return SR_CALL_OK; }
    if (call->target == 0x1600) { call->result[0] = float_bits(0.02F); return SR_CALL_OK; }
    if (call->target == 0x1700) { call->result[0] = float_bits(test_clock); return SR_CALL_OK; }
    if (call->target == 0x1100) { call->result[0] = 0x4000; return SR_CALL_OK; }
    if (call->target == 0x1200) {
        snprintf(test_exception, sizeof(test_exception), "%s.%s", (char *)memory + call->arguments[1],
                 (char *)memory + call->arguments[2]);
        call->result[0] = call->arguments[0] == 0x4000 ? 0x5000 : 0;
        return SR_CALL_OK;
    }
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
static uint32_t get_u32(uint32_t at) { uint32_t value; memcpy(&value, memory + at, 4); return value; }
static void put_u32(uint32_t at, uint32_t value) { memcpy(memory + at, &value, 4); }
static void put_u64(uint32_t at, uint64_t value) { memcpy(memory + at, &value, 8); }

static int test_allocator_errno(void) {
    errno=EDOM;
    sr_hle_log(SR_LOG_ERROR,"diagnostic errno preservation: %u",7U);
    CHECK(errno==EDOM);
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

/* Game text used as a format (skill descriptions): a stray '%' behaves like bionic,
   printing the next character as %c, or nothing at the end. */
static int test_format_stray_percent(void) {
    const struct { const char *format, *expected; } vectors[]={
        {"up 5%","up 5"},{"5%\xe7\x9a\x84 %d","5\xe7\x9a\x84 7"},{"10%) %d","10) 7"},{"%3)","  )"},
    };
    for(size_t i=0;i<sizeof(vectors)/sizeof(*vectors);++i) {
        put_string(0x1300,vectors[i].format);struct sr_hle_frame f=frame();
        f.core[0]=0x1400;f.core[1]=64;f.core[2]=0x1300;f.core[3]=7;
        sr_hle_snprintf(&f);
        CHECK(f.status==0 && strcmp((char *)memory+0x1400,vectors[i].expected)==0);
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
    CHECK(sr_hle_attr_init(0x2330) == 0);
    CHECK(sr_hle_attr_setstacksize(0x2330, 8192) == 0);
    struct sr_hle_frame f = frame();
    f.core[0] = 0x2300; f.core[1] = 0x2330;
    f.core[2] = 0x10001; f.core[3] = 41;
    sr_hle_pthread_create(&f);
    uint32_t handle; memcpy(&handle, memory + 0x2300, 4);
    CHECK(f.status == 0 && f.result[0] == 0 && handle != 0);
    uint32_t result = 0;
    CHECK(sr_hle_pthread_kill(handle, 0) == 0);
    CHECK(sr_hle_pthread_join(handle, &result) == 0 && result == 42);
    CHECK(thread_stack_requested == 8192 + SR_GUEST_TLS_BYTES);
    CHECK(sr_hle_attr_setstacksize(0x2330, 8U * 1024U * 1024U) == 0);
    f = frame(); f.core[0] = 0x2300; f.core[1] = 0x2330;
    f.core[2] = 0x10001; f.core[3] = 41;
    sr_hle_pthread_create(&f);
    uint32_t sized; memcpy(&sized, memory + 0x2300, 4);
    CHECK(f.result[0] == 0 && sr_hle_pthread_join(sized, &result) == 0);
    CHECK(thread_stack_requested == 8U * 1024U * 1024U + SR_GUEST_TLS_BYTES);
    uint32_t service_token = 0;
    CHECK(sr_rt_hle_thread_create(&service_token, 0x10001, 8U * 1024U * 1024U, 41) == 0);
    CHECK(sr_hle_pthread_join(service_token, &result) == 0 && result == 42);
    CHECK(thread_stack_requested == 8U * 1024U * 1024U + SR_GUEST_TLS_BYTES);
    CHECK(sr_rt_hle_thread_create(&service_token, 0xdeadbeef, 0, 41) == EINVAL);
    CHECK(sr_rt_hle_thread_create(&service_token, 0x10001, UINT32_MAX, 41) == EINVAL);
    thread_context_failure = 1;
    service_token = 0xabcdef;
    CHECK(sr_rt_hle_thread_create(&service_token, 0x10001, 0, 41) == ENOMEM);
    CHECK(service_token == 0xabcdef);
    thread_context_failure = 0;
    CHECK(sr_hle_attr_destroy(0x2330) == 0);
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
    CHECK(sr_hle_sem_trywait(0x2320) == EINVAL);
    CHECK(sr_hle_sem_init(0x2320, 0, 1) == 0);
    int count = 0;
    struct timespec past = {.tv_sec = 1};
    CHECK(sr_hle_sem_getvalue(0x2320, &count) == 0 && count == 1);
    CHECK(sr_hle_sem_trywait(0x2320) == 0);
    CHECK(sr_hle_sem_trywait(0x2320) == EAGAIN);
    CHECK(sr_hle_sem_timedwait(0x2320, &past) == ETIMEDOUT);
    CHECK(sr_hle_sem_destroy(0x2320) == 0);
    /* A thread sees its own guest stack, never the host one. */
    uint32_t low = 0, size = 0;
    int state = -1;
    context.stack_low = 0x1000; context.stack_high = 0x9000;
    CHECK(sr_hle_getattr_np(0xdead, 0x2340) == ESRCH);
    CHECK(sr_hle_getattr_np(self, 0x2340) == 0);
    CHECK(sr_hle_attr_getstack(0x2340, &low, &size) == 0);
    CHECK(low == 0x1000 && size == 0x8000);
    CHECK(sr_hle_attr_getdetachstate(0x2340, &state) == 0 && state == PTHREAD_CREATE_DETACHED);
    CHECK(sr_hle_attr_destroy(0x2340) == 0);
    CHECK(sr_hle_sem_init(0x2320, 1, 1) == ENOTSUP);
    return 0;
}

static int test_syscall_table(void) {
    struct sr_hle_frame f = frame(); f.core[0] = 20; sr_hle_syscall(&f);
    CHECK(f.status == 0 && f.result[0] == (uint32_t)getpid());
    f = frame(); f.core[0] = 9999; sr_hle_syscall(&f);
    CHECK(f.status == 0 && f.result[0] == UINT32_MAX && errno == ENOSYS);
    f = frame(); f.core[0] = 1; sr_hle_syscall(&f);
    CHECK(f.status == SR_TRAP_SYSCALL_UNSUPPORTED);
    f = frame(); f.core[0] = 316; sr_hle_syscall(&f);
    CHECK(f.status == 0 && (int32_t)f.result[0] >= 0);
    uint32_t watcher = f.result[0];
    put_string(0x2400, "/tmp");
    f = frame(); f.core[0] = 317; f.core[1] = watcher; f.core[2] = 0x2400; f.core[3] = 0x100;
    sr_hle_syscall(&f); CHECK(f.status == 0 && (int32_t)f.result[0] > 0);
    uint32_t watch = f.result[0];
    f = frame(); f.core[0] = 318; f.core[1] = watcher; f.core[2] = watch;
    sr_hle_syscall(&f); CHECK(f.status == 0 && f.result[0] == 0);
    close((int)watcher);
    f = frame(); f.core[0] = 240; f.core[1] = 0x2310; f.core[2] = 1; f.core[3] = 1;
    put_u32(0x2310, 0); put_u32(0x8000, 0); put_u32(0x8004, 0); put_u32(0x8008, 0);
    sr_hle_syscall(&f);
    CHECK(f.status == 0 && (int32_t)f.result[0] >= 0);
    CHECK(sr_hle_install_svc() == 0 && installed_svc == sr_hle_svc_handler);
    struct sr_guest_spill spill = {0};
    spill.x19_x28[3] = 224; /* r7: gettid */
    CHECK(installed_svc(&context, 0, &spill) == 0 && spill.x[0] == (uint64_t)syscall(SYS_gettid));
    spill.x19_x28[3] = 268; /* tgkill, signal 0 */
    spill.x[0] = (uint64_t)getpid(); spill.x[1] = (uint64_t)syscall(SYS_gettid); spill.x[2] = 0;
    CHECK(installed_svc(&context, 0, &spill) == 0 && spill.x[0] == 0);
    spill.x19_x28[3] = 199;
    CHECK(installed_svc(&context, 0, &spill) == 0 && spill.x[0] == getuid());
    /* sigaltstack, as a crash reporter sets it up: none, set, replaced through
       aliased records, rejected without a change, disabled. */
    const uint32_t next = 0x2320, old = 0x2330;
#define ALTSTACK(a, b) (spill.x19_x28[3] = 186, spill.x[0] = (a), spill.x[1] = (b), \
                        installed_svc(&context, 0, &spill) == 0 ? (int32_t)spill.x[0] : INT32_MIN)
#define STACK32(at, s, f, z) (get_u32(at) == (s) && get_u32((at) + 4) == (f) && get_u32((at) + 8) == (z))
    put_u32(old + 12, 0x5a5a5a5a);
    CHECK(ALTSTACK(0, old) == 0 && STACK32(old, 0, SS_DISABLE, 0) && get_u32(old + 12) == 0x5a5a5a5a);
    put_u32(next, 0x6000); put_u32(next + 4, 0); put_u32(next + 8, 0x4000);
    CHECK(ALTSTACK(next, 0) == 0 && ALTSTACK(0, old) == 0 && STACK32(old, 0x6000, 0, 0x4000));
    put_u32(next, 0x7000);
    CHECK(ALTSTACK(next, next) == 0 && STACK32(next, 0x6000, 0, 0x4000));
    put_u32(next + 8, 2047);
    CHECK(ALTSTACK(next, 0) == -ENOMEM);
    put_u32(next + 4, 4); put_u32(next + 8, 0x4000);
    CHECK(ALTSTACK(next, 0) == -EINVAL);
    CHECK(ALTSTACK(0, old) == 0 && STACK32(old, 0x7000, 0, 0x4000));
    put_u32(next + 4, SS_DISABLE);
    CHECK(ALTSTACK(next, 0) == 0 && ALTSTACK(0, old) == 0 && STACK32(old, 0, SS_DISABLE, 0));
    spill.x19_x28[3] = 120;
    CHECK(installed_svc(&context, 0, &spill) == 0 && (uint32_t)spill.x[0] == (uint32_t)-ENOSYS);
#undef STACK32
#undef ALTSTACK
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
    CHECK(sr_hle_attr_setstacksize(0x2a00, 8192) == 0);
    CHECK(sr_hle_attr_setstacksize(0x2a00, 12288) == 0);
    CHECK(sr_hle_attr_setstacksize(0x2a00, 16384) == 0);
    CHECK(sr_hle_attr_setstacksize(0x2a00, 0) == EINVAL);
    CHECK(sr_hle_attr_setstacksize(0x2a00, 8191) == EINVAL);
    CHECK(sr_hle_attr_setstacksize(0, 8192) == EINVAL);
    CHECK(sr_hle_attr_setstacksize(0x2a00, SR_THREAD_STACK_DEFAULT) == 0);
    CHECK(sr_hle_attr_setdetachstate(0x2a00, PTHREAD_CREATE_DETACHED) == 0);
    CHECK(sr_hle_attr_destroy(0x2a00) == 0);
    CHECK(sr_hle_mutexattr_init(0x2a10) == 0);
    CHECK(sr_hle_mutexattr_settype(0x2a10, PTHREAD_MUTEX_RECURSIVE) == 0);
    CHECK(sr_hle_mutex_init(0x2a20, 0) == 0);
    CHECK(sr_hle_mutex_init(0x2a20, 0x2a10) == 0);
    CHECK(sr_hle_mutex_lock(0x2a20, 0) == 0);
    CHECK(sr_hle_mutex_trylock(0x2a20, 0) == 0);
    CHECK(sr_hle_mutex_unlock(0x2a20, 0) == 0);
    CHECK(sr_hle_mutex_unlock(0x2a20, 0) == 0);
    CHECK(sr_hle_mutex_destroy(0x2a20) == 0);
    CHECK(sr_hle_mutexattr_destroy(0x2a10) == 0);
    CHECK(sr_hle_cond_signal(0x2a30, 0, 0) == 0);
    CHECK(sr_hle_cond_signal(0x2a30, 0, 1) == 0);
    CHECK(sr_hle_cond_destroy(0x2a30) == 0);
    for (uint32_t i = 0; i < 10000; ++i)
        CHECK(sr_hle_mutex_init(0x10000 + i * 4, 0) == 0);
    for (uint32_t i = 0; i < 10000; ++i) {
        uint32_t guest = 0x10000 + i * 4;
        CHECK(sr_hle_mutex_lock(guest, 0) == 0);
        CHECK(sr_hle_mutex_unlock(guest, 0) == 0);
        CHECK(sr_hle_mutex_destroy(guest) == 0);
    }
    return 0;
}

static int test_dispatch_near_miss(void) {
    struct sr_hle_frame f = frame();
    sr_rt_hle_dispatch(&f, 999);
    CHECK(f.status == SR_TRAP_IMPORT_UNIMPLEMENTED);
    return 0;
}

/* SIGUSR2 sent to this thread from an svc with x27 = sp, so the handler
   sees what it sees when it interrupts translated code whose ARM32 sp is sp. */
static long raise_holding(uint32_t sp, uint64_t held) {
    const long pid = getpid(), tid = syscall(SYS_gettid);
    register long x0 __asm__("x0") = pid;
    register long x1 __asm__("x1") = tid;
    register long x2 __asm__("x2") = SIGUSR2;
    register long x8 __asm__("x8") = SYS_tgkill;
    register uint64_t x9 __asm__("x9") = sp;
    register uint64_t x10 __asm__("x10") = held;
    __asm__ volatile("mov x16, x27\n\tmov x27, x9\n\tsvc #0\n\tmov x27, x16"
                     : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8), "r"(x9), "r"(x10) : "x16", "memory");
    return x0;
}
static long raise_with_guest_sp(uint32_t sp) { return raise_holding(sp, 0); }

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
    CHECK(signal_call_sp == signal_call_info && context.guest_sp == 0x9000);
    /* Interrupted translated code can be below the published sp, mid-push:
       the handler builds below its w27 and a red zone, its frame below the
       siginfo block, and the published sp comes back. */
    context.guest_sp = 0x40000;
    CHECK(raise_with_guest_sp(0x30000) == 0);
    CHECK(calls_while_signal_marked == 2 && signal_call_info != 0 &&
          signal_call_info + 128 <= 0x30000 - 4096 && signal_call_sp == signal_call_info);
    int32_t delivered = 0; memcpy(&delivered, memory + signal_call_info, 4);
    CHECK(delivered == SIGUSR2 && context.guest_sp == 0x40000);
    /* A w27 above the published sp is host code's own: the published sp wins. */
    CHECK(raise_with_guest_sp(0x50000) == 0);
    CHECK(calls_while_signal_marked == 3 && signal_call_info + 128 <= 0x40000 - 4096 &&
          signal_call_info > 0x30000 && context.guest_sp == 0x40000);
    /* A collector scanning up from the handler's frame meets heap pointers held
       in registers and in the native frames below the oldest entry record. */
    struct {
        volatile uint64_t native_frame[4];
        struct sr_shadow_record boundary;
        volatile uint16_t outside[4];
    } stack = {.native_frame = {0, UINT64_C(0x28001230), UINT64_C(0x7100000000), 5},
               .boundary = {.kind = SR_SHADOW_BOUNDARY}};
    /* Stored in halves so that no register holds the whole value. */
    stack.outside[0] = 0x7890;
    stack.outside[1] = 0x2800;
    context.shadow_stack_pointer = (uint64_t)(uintptr_t)&stack.boundary;
    CHECK(raise_holding(0x30000, 0x28004560) == 0);
    context.shadow_stack_pointer = 0;
    unsigned found = 0, others = 0;
    for (uint32_t at = signal_call_info + 128; at < 0x30000; at += 4) {
        const uint32_t word = get_u32(at);
        found |= word == 0x28001230 ? 1U : word == 0x28004560 ? 2U : 0U;
        others += word == 5 || word == 0x71 || word == 0x28007890;
    }
    if (found != 3 || others != 0) fprintf(stderr, "registers found=%u others=%u\n", found, others);
    CHECK(found == 3 && others == 0 && context.guest_sp == 0x40000);
    /* bsd_signal replacing a sigaction handler is what sigaction reports next. */
    f = frame(); f.core[0] = SIGUSR1; f.core[1] = 0x2540; sr_hle_sigaction(&f);
    CHECK(f.status == 0 && f.result[0] == 0);
    uint32_t bsd_previous = 0;
    CHECK(sr_hle_bsd_signal(SIGUSR1, 1, &bsd_previous) == 0 && bsd_previous == 0x2000);
    memset(memory + 0x2580, 0xff, 20);
    f = frame(); f.core[0] = SIGUSR1; f.core[2] = 0x2580; sr_hle_sigaction(&f);
    uint32_t reported = 0; memcpy(&reported, memory + 0x2580, 4);
    CHECK(f.status == 0 && f.result[0] == 0 && reported == 1);
    memcpy(&reported, memory + 0x2580 + SR_G32_SIGACTION_SIZE, 4);
    CHECK(reported == 0xffffffffU);
    /* siglongjmp hands the guest buffer to the runtime resume. */
    if (sigsetjmp(longjmp_return, 1) == 0) {
        f = frame(); f.core[0] = 0x2600; f.core[1] = 5; sr_hle_siglongjmp(&f);
        return 1;
    }
    CHECK(longjmp_context == &context && longjmp_env == 0x2600 && longjmp_value == 5);
    return 0;
}


/* ARM32 Bionic struct sigaction is {handler, sa_mask, sa_flags, sa_restorer}
 * (16 bytes): mask and flags reach the host action and come back exactly. */
static int test_sigaction_bionic_layout(void) {
    uint32_t action[4] = {0x2000, UINT32_C(1) << (SIGUSR2 - 1),
                          (uint32_t)(SA_RESTART | SA_NODEFER), 0};
    memcpy(memory + 0x2700, action, sizeof(action));
    struct sr_hle_frame f = frame();
    f.core[0] = SIGALRM; f.core[1] = 0x2700; sr_hle_sigaction(&f);
    CHECK(f.status == 0 && f.result[0] == 0);
    struct sigaction host;
    CHECK(sigaction(SIGALRM, NULL, &host) == 0);
    CHECK((host.sa_flags & SA_SIGINFO) && (host.sa_flags & SA_RESTART) &&
          (host.sa_flags & SA_NODEFER));
    CHECK(sigismember(&host.sa_mask, SIGUSR2) == 1 && sigismember(&host.sa_mask, SIGUSR1) == 0);
    memset(memory + 0x2740, 0xee, 24);
    f = frame(); f.core[0] = SIGALRM; f.core[2] = 0x2740; sr_hle_sigaction(&f);
    CHECK(f.status == 0 && f.result[0] == 0);
    CHECK(get_u32(0x2740) == 0x2000 && get_u32(0x2744) == action[1] &&
          get_u32(0x2748) == (uint32_t)(SA_RESTART | SA_NODEFER) && get_u32(0x274c) == 0);
    CHECK(get_u32(0x2750) == 0xeeeeeeeeU && get_u32(0x2754) == 0xeeeeeeeeU); /* 16 bytes only */
    /* libcurl's alarm pattern: install SIG_DFL without SA_RESTART, read old. */
    memset(memory + 0x2700, 0, 16);
    f = frame(); f.core[0] = SIGALRM; f.core[1] = 0x2700; f.core[2] = 0x2740; sr_hle_sigaction(&f);
    CHECK(f.status == 0 && f.result[0] == 0 && get_u32(0x2740) == 0x2000);
    CHECK(sigaction(SIGALRM, NULL, &host) == 0 && host.sa_handler == SIG_DFL &&
          !(host.sa_flags & SA_RESTART));
    return 0;
}

/* Socket ioctls take ARM32 payloads: int, struct ifreq (32 bytes) and struct
 * ifconf (8 bytes) pointing at an ARM32 ifreq array. */
static int test_ioctl_payloads(void) {
    int pair[2]; CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    CHECK(write(pair[1], "abc", 3) == 3);
    put_u32(0x2800, 0xdeadbeefU);
    struct sr_hle_frame f = frame();
    f.core[0] = (uint32_t)pair[0]; f.core[1] = FIONREAD; f.core[2] = 0x2800; sr_hle_ioctl(&f);
    CHECK(f.status == 0 && f.result[0] == 0 && get_u32(0x2800) == 3);
    close(pair[0]); close(pair[1]);

    int inet = socket(AF_INET, SOCK_DGRAM, 0); CHECK(inet >= 0);
    struct ifreq native[16]; struct ifconf query = {.ifc_len = sizeof(native), .ifc_req = native};
    CHECK(ioctl(inet, SIOCGIFCONF, &query) == 0);
    uint32_t count = (uint32_t)query.ifc_len / sizeof(struct ifreq);
    CHECK(count >= 1 && count < 16);
    put_u32(0x2900 + SR_G32_IFCONF_LEN, 16 * SR_G32_IFREQ_SIZE);
    put_u32(0x2900 + SR_G32_IFCONF_BUF, 0x3000);
    memset(memory + 0x3000, 0xcc, 17 * SR_G32_IFREQ_SIZE);
    f = frame(); f.core[0] = (uint32_t)inet; f.core[1] = SIOCGIFCONF; f.core[2] = 0x2900;
    sr_hle_ioctl(&f);
    CHECK(f.status == 0 && f.result[0] == 0 && get_u32(0x2900) == count * SR_G32_IFREQ_SIZE);
    uint32_t loopback = UINT32_MAX;
    for (uint32_t index = 0; index < count; ++index) {
        uint8_t *record = memory + 0x3000 + index * SR_G32_IFREQ_SIZE;
        CHECK(memcmp(record, native[index].ifr_name, IFNAMSIZ) == 0);
        CHECK(memcmp(record + SR_G32_IFREQ_UNION, &native[index].ifr_addr, 16) == 0);
        if (strcmp(native[index].ifr_name, "lo") == 0) loopback = index;
    }
    CHECK(memory[0x3000 + count * SR_G32_IFREQ_SIZE] == 0xcc);
    /* A NULL buffer asks for the ARM32 byte length. */
    put_u32(0x2900, 0); put_u32(0x2904, 0);
    f = frame(); f.core[0] = (uint32_t)inet; f.core[1] = SIOCGIFCONF; f.core[2] = 0x2900;
    sr_hle_ioctl(&f);
    CHECK(f.status == 0 && f.result[0] == 0 && get_u32(0x2900) == count * SR_G32_IFREQ_SIZE);
    /* One 32-byte ifreq in, the same 32 bytes out (libcurl Curl_if2ip). */
    if (loopback != UINT32_MAX) {
        memset(memory + 0x2a00, 0, SR_G32_IFREQ_SIZE); memset(memory + 0x2a20, 0xcc, 8);
        strcpy((char *)memory + 0x2a00, "lo");
        f = frame(); f.core[0] = (uint32_t)inet; f.core[1] = SIOCGIFADDR; f.core[2] = 0x2a00;
        sr_hle_ioctl(&f);
        struct sockaddr_in address; memcpy(&address, memory + 0x2a00 + SR_G32_IFREQ_UNION, 16);
        CHECK(f.status == 0 && f.result[0] == 0 && address.sin_family == AF_INET &&
              address.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
        CHECK(get_u32(0x2a20) == 0xccccccccU && get_u32(0x2a24) == 0xccccccccU);
    }
    close(inet);
    /* A request without a declared payload is never handed a guest pointer. */
    f = frame(); f.core[0] = 0; f.core[1] = TIOCSTI; f.core[2] = 0x2800; sr_hle_ioctl(&f);
    CHECK(f.status == 0 && f.result[0] == UINT32_MAX && errno == ENOTTY);
    return 0;
}

static int test_guest_cpuinfo(void) {
    struct sr_hle_frame f = frame();
    f.core[0] = put_string(0x2800, "/proc/cpuinfo");
    f.core[1] = O_RDONLY | O_CLOEXEC;
    sr_hle_open(&f);
    CHECK(f.status == 0 && (int32_t)f.result[0] >= 0);
    int fd = (int)f.result[0];
    CHECK(fcntl(fd, F_GETFD) & FD_CLOEXEC);
    CHECK((fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDONLY);
    char text[4096] = {0};
    CHECK(read(fd, text, 9) == 9);
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    CHECK(read(fd, text, sizeof(text)-1) > 0);
#if SR_ARM32_CPU_IDENTITY
    CHECK(strstr(text, "CPU architecture: ") && strstr(text, " neon ") && strstr(text, " vfpv4 "));
#else
    CHECK(strstr(text, "CPU architecture: 7\n") && strstr(text, "Features\t: vfp vfpv3 neon\n"));
#endif
    CHECK(!strstr(text, "asimd") && !strstr(text, " fp ") && !strstr(text, " aes"));
    int alias = dup(fd); CHECK(alias >= 0); close(fd);
    CHECK(lseek(alias, 0, SEEK_SET) == 0 && read(alias, text, 9) == 9); close(alias);
    test_reject_proc_fd=1;
    f=frame();f.core[0]=0x2800;f.core[1]=O_RDONLY;
    sr_hle_open(&f);
    CHECK(f.status==0 && (int32_t)f.result[0]>=0);
    fd=(int)f.result[0];
    CHECK(!(fcntl(fd,F_GETFD)&FD_CLOEXEC));
    memset(text,0,sizeof(text));CHECK(read(fd,text,sizeof(text)-1)>0);
    CHECK(strstr(text,"CPU architecture: ") && strstr(text," neon") && !strstr(text,"asimd"));
    CHECK(write(fd,"x",1)==-1 && errno==EPERM);close(fd);
    char directory[]="/tmp/sr-cpuinfo-XXXXXX";
    CHECK(mkdtemp(directory)!=NULL);
    CHECK(sr_rt_hle_set_private_directory(directory)==0);
    CHECK(sr_rt_hle_set_private_directory(directory)==0);
    CHECK(sr_rt_hle_set_private_directory("relative/path")==EINVAL);
    for (unsigned i=0;i<2;i++) {
        int flags=O_RDONLY | (i ? O_CLOEXEC : 0);
        f=frame();f.core[0]=0x2800;f.core[1]=(uint32_t)flags;
        sr_hle_open(&f);CHECK(f.status==0 && (int32_t)f.result[0]>=0);
        fd=(int)f.result[0];
        CHECK((fcntl(fd,F_GETFL)&O_ACCMODE)==O_RDONLY);
        CHECK(!!(fcntl(fd,F_GETFD)&FD_CLOEXEC)==!!i);
        struct stat info;CHECK(fstat(fd,&info)==0 && S_ISREG(info.st_mode) && info.st_nlink==0);
        CHECK(write(fd,"x",1)==-1 && errno==EBADF);
        memset(text,0,sizeof(text));CHECK(read(fd,text,sizeof(text)-1)>0);
        CHECK(strstr(text,"CPU architecture: ") && strstr(text," neon") && !strstr(text,"asimd"));
        alias=dup(fd);CHECK(alias>=0);close(fd);
        CHECK(lseek(alias,0,SEEK_SET)==0 && read(alias,text,9)==9);close(alias);
    }
    DIR *entries=opendir(directory);CHECK(entries!=NULL);
    struct dirent *item;
    while ((item=readdir(entries))!=NULL) CHECK(!strcmp(item->d_name,".") || !strcmp(item->d_name,".."));
    closedir(entries);CHECK(rmdir(directory)==0);
    test_reject_proc_fd=0;
    f = frame(); f.core[0] = 0x2800; f.core[1] = O_WRONLY;
    sr_hle_open(&f); CHECK((int32_t)f.result[0] == -1 && errno == EACCES);
    f = frame(); f.core[0] = 0x2800; f.core[1] = O_RDONLY | O_DIRECTORY;
    sr_hle_open(&f); CHECK((int32_t)f.result[0] == -1 && errno == ENOTDIR);
    FILE *file = NULL;
    CHECK(!sr_hle_open_cpu_file("/dev/null", "r", &file) && !sr_hle_open_cpu_file(NULL, "r", &file));
#if SR_ARM32_CPU_IDENTITY
    CHECK(sr_hle_open_cpu_file("/proc/cpuinfo", "r", &file) && file != NULL);
    memset(text, 0, sizeof(text)); CHECK(fread(text, 1, sizeof(text) - 1, file) > 0); fclose(file);
    CHECK(strstr(text, " vfpv4 ") && !strstr(text, "asimd"));
    CHECK(sr_hle_open_cpu_file("/proc/cpuinfo", "r+", &file) && file == NULL && errno == EACCES);
    uint32_t vector[7];
    CHECK(sr_hle_open_cpu_file("/proc/self/auxv", "rb", &file) && file != NULL);
    CHECK(fread(vector, 1, sizeof(vector), file) == 24 && vector[0] == 16 && (vector[1] & 1U << 12)); fclose(file);
#else
    CHECK(!sr_hle_open_cpu_file("/proc/cpuinfo", "r", &file) && !sr_hle_open_cpu_file("/proc/self/auxv", "rb", &file));
#endif
    f = frame(); f.core[0] = put_string(0x2800, "/proc/cpuinfo/sr-near-miss");
    sr_hle_open(&f); CHECK((int32_t)f.result[0] == -1 && errno == ENOTDIR);
    f = frame(); f.core[0] = put_string(0x2800, "/dev/null");
    sr_hle_open(&f); CHECK((int32_t)f.result[0] >= 0);
    CHECK(read((int)f.result[0], text, sizeof(text)) == 0); close((int)f.result[0]);
    return 0;
}

static bool test_real_dlopen;
void *__real_dlopen(const char *path, int mode);
/* A system function has no address in game code: dlsym returns its bridge, or
 * null when there is none, as for any function Android does not have. */
static int test_dlsym_bridges(void) {
    struct sr_hle_frame f = frame();
    test_real_dlopen = true;
    f.core[0] = put_string(0x2800, "libm.so.6"); sr_hle_dlopen(&f);
    const uint32_t library = f.result[0];
    CHECK(f.status == 0 && library != 0);
    void *host = dlopen("libm.so.6", RTLD_NOW);
    const char *const names[] = {"cos", "sin"};
    uint32_t found[2];
    for (unsigned i = 0; i < 2; ++i) {
        test_unmapped_host = dlsym(host, names[i]);
        CHECK(test_unmapped_host != NULL);
        f = frame(); f.core[0] = library; f.core[1] = put_string(0x2800, names[i]); sr_hle_dlsym(&f);
        CHECK(f.status == 0);
        found[i] = f.result[0];
    }
    test_unmapped_host = NULL;
    CHECK(found[0] != 0 && found[0] == sr_rt_register_hostcall(test_bridge) && found[1] == 0);
    f = frame(); f.core[0] = 0; f.core[1] = put_string(0x2800, "cos"); f.result[0] = 7; sr_hle_dlsym(&f);
    CHECK(f.status == 0 && f.result[0] == 0);
    dlclose(host);
    test_real_dlopen = false;
    return 0;
}

/* Interposes the host loader to observe what the guest's arguments become. */
static char test_dl_path[128];
static int test_dl_mode;
static bool test_egl;
void *__wrap_dlopen(const char *path, int mode) {
    if (test_real_dlopen) return __real_dlopen(path, mode);
    if (test_egl && strcmp(path, "libEGL.so") == 0) return __real_dlopen(NULL, mode);
    test_dl_path[0] = 0; strncat(test_dl_path, path, sizeof(test_dl_path) - 1); test_dl_mode = mode;
    errno = ENOENT; return NULL;
}
__attribute__((visibility("default"))) void *eglGetProcAddress(const char *name) {
    return strcmp(name, "glUnsupportedEXT") == 0 ? NULL : (void *)test_bridge;
}
/* The driver says which functions exist, and only a bridge is callable. */
static int test_egl_functions(void) {
    static const struct { const char *name; bool egl, found; } cases[] = {
        {"cos", true, true}, {"glUnknownEXT", true, false}, {"glUnsupportedEXT", true, false}, {"cos", false, false}};
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        test_egl = cases[i].egl;
        struct sr_hle_frame f = frame(); f.core[0] = put_string(0x2800, cases[i].name); f.result[0] = 7;
        sr_rt_hle_dispatch(&f, SR_HLE_OP_EGLGETPROCADDRESS);
        CHECK(f.status == 0 && f.result[0] == (cases[i].found ? sr_rt_register_hostcall(test_bridge) : 0));
    }
    test_egl = false;
    return 0;
}
/* C# names of other systems get something that raises Mono's exception. */
static int test_managed_imports(void) {
    static const char *const paths[] = {"libadvapi32.dll.so", "advapi32.dll", "/data/lib/libgpg.so"};
    for (size_t i = 0; i < 3; ++i) {
        struct sr_hle_frame f = frame(); f.core[0] = put_string(0x2800, paths[i]); sr_hle_dlopen(&f);
        CHECK(f.status == 0 && (f.result[0] != 0) == (i < 2));
        const uint32_t library = f.result[0];
        if (library == 0) continue;
        f = frame(); f.core[0] = library; f.core[1] = put_string(0x2800, "RegOpenKey"); sr_hle_dlsym(&f);
        CHECK(f.status == 0 && f.result[0] == sr_rt_register_hostcall(test_missing_library));
        f = frame(); f.core[0] = library; f.core[1] = put_string(0x2800, "unlisted"); f.result[0] = 7; sr_hle_dlsym(&f);
        CHECK(f.status == 0 && f.result[0] == 0);
        f = frame(); f.core[0] = library; sr_hle_dlclose(&f); CHECK(f.status == 0 && f.result[0] == 0);
    }
    struct sr_hle_frame f = frame();
    test_real_dlopen = true;
    f.core[0] = put_string(0x2800, "libm.so.6"); sr_hle_dlopen(&f);
    const uint32_t library = f.result[0];
    f = frame(); f.core[0] = library; f.core[1] = put_string(0x2800, "kqueue"); sr_hle_dlsym(&f);
    CHECK(f.status == 0 && f.result[0] == sr_rt_register_hostcall(test_missing_function));
    test_real_dlopen = false;
    for (uint32_t kind = 0; kind < 2; ++kind) {
        f = frame(); sr_rt_hle_missing_import(&f, kind);
        CHECK(f.status == 0 && f.result[0] == 0x5000 && f.result[1] == 0x3000);
        CHECK(strcmp(test_exception, kind ? "System.DllNotFoundException" : "System.EntryPointNotFoundException") == 0);
    }
    return 0;
}
/* Each step's movement counts once, whatever the frame rate; drawn frames keep Unity's value. */
static int test_touch_drag(void) {
    static const struct { float time, x; uint32_t phase; bool drawn; float moved; uint32_t reported; } steps[] = {
        {1.00F, 100, 0, false, 0, 0}, {1.02F, 103.25F, 1, false, 6, 1}, {1.02F, 103.25F, 1, false, 6, 1},
        {1.03F, 110, 1, true, 77, 1}, {1.04F, 110, 2, false, 14, 1}, {1.06F, 110, 2, false, 0, 2},
        {1.50F, 300, 1, false, 0, 1}, {1.52F, 290, 1, false, -20, 1}};
    for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); ++i) {
        test_clock = steps[i].time; test_delta_time = steps[i].drawn ? 0.01F : 0.02F;
        test_touch.id = 3; test_touch.position[0] = steps[i].x; test_touch.delta[0] = 77; test_touch.phase = steps[i].phase;
        struct sr_hle_frame f = frame(); f.core[0] = 0x2800;
        sr_rt_hle_unity_touch(&f);
        float moved; uint32_t phase;
        memcpy(&moved, memory + 0x2800 + 12, 4); memcpy(&phase, memory + 0x2800 + 28, 4);
        CHECK(f.status == 0 && moved == steps[i].moved && phase == steps[i].reported);
    }
    return 0;
}
static uint32_t mono_string(uint32_t at, const char *text) {
    const uint32_t length = (uint32_t)strlen(text);
    memcpy(memory + at + 8, &length, 4);
    for (uint32_t i = 0; i < length; ++i) { memory[at + 12 + 2 * i] = (uint8_t)text[i]; memory[at + 13 + 2 * i] = 0; }
    return at;
}
static bool is_text(uint32_t string, const char *text) {
    uint32_t length; memcpy(&length, memory + string + 8, 4);
    if (length != strlen(text)) return false;
    for (uint32_t i = 0; i < length; ++i) if (memory[string + 12 + 2 * i] != (uint8_t)text[i]) return false;
    return true;
}
static void put_entry(FILE *file, const char *source, const char *text) {
    const uint16_t sizes[2] = {(uint16_t)strlen(source), (uint16_t)strlen(text)};
    fwrite(sizes, 2, 2, file);
    for (; *source != 0; ++source) { fputc(*source, file); fputc(0, file); }
    for (; *text != 0; ++text) { fputc(*text, file); fputc(0, file); }
}
/* The game's strings stay; only what the engine gets for drawing changes. */
static int test_game_text(void) {
    char path[] = "/tmp/sr-text-XXXXXX";
    FILE *file = fdopen(mkstemp(path), "wb");
    CHECK(file != NULL);
    const uint32_t header[3] = {0x58545241, 0, 3};
    fwrite(header, 4, 3, file);
    put_entry(file, "Pay ", "Bezahle "); put_entry(file, "Ring", " Ringe"); put_entry(file, "Yes", "Ja");
    fclose(file);
    setenv("ARMPORT_LANGUAGE_TEXTS", "", 1); CHECK(sr_rt_hle_game_text(NULL) == 0);
    setenv("ARMPORT_LANGUAGE_TEXTS", "/tmp/no-such-file", 1); CHECK(sr_rt_hle_game_text(NULL) == ENOENT);
    setenv("ARMPORT_LANGUAGE_TEXTS", path, 1); CHECK(sr_rt_hle_game_text(NULL) == 0);
    unlink(path);
    const uint32_t content = 0x3000, own = mono_string(0x3100, "Pay 100Ring");
    put_u32(content + 8, own); put_u32(0x8000, 0x44); put_u32(0x8004, 0x45);
    for (int turn = 0; turn < 2; ++turn) {  /* The second one comes from the table. */
        struct sr_hle_frame f = frame(); f.core[0] = 0x40; f.core[1] = content; f.core[3] = 0x43;
        sr_rt_hle_unity_text(&f, 0);
        CHECK(f.status == 0 && f.result[0] == 0x55 && f.result[1] == 0x66 && is_text(test_drawn, "Bezahle 100 Ringe"));
        CHECK(get_u32(content + 8) == own && is_text(own, "Pay 100Ring") && test_kept == 1);
        CHECK(test_drawn_words[0] == 0x40 && test_drawn_words[3] == 0x43 && test_drawn_words[4] == 0x44 && test_drawn_words[5] == 0x45);
    }
    struct sr_hle_frame f = frame(); f.core[1] = mono_string(0x3200, "Yes"); sr_rt_hle_unity_text(&f, 1);
    CHECK(f.status == 0 && is_text(test_drawn, "Ja"));
    f = frame(); sr_rt_hle_unity_text(&f, 2);  /* The game reads back what it wrote. */
    CHECK(f.status == 0 && is_text(f.result[0], "Yes"));
    f = frame(); f.core[1] = mono_string(0x3200, "Unknown name"); sr_rt_hle_unity_text(&f, 1);
    CHECK(f.status == 0 && test_drawn == 0x3200 && test_released == 0);
    f = frame(); sr_rt_hle_unity_text(&f, 1); CHECK(f.status == 0 && test_drawn == 0);
    f = frame(); sr_rt_hle_unity_text(&f, 0); CHECK(f.status == 0);
    /* Enough other texts push the first ones out of the table. */
    for (uint32_t i = 0; i < 3000; ++i) {
        char text[32]; snprintf(text, sizeof(text), "Pay %u", i);
        test_strings = 0x60000;
        f = frame(); f.core[1] = mono_string(0x3200, text); sr_rt_hle_unity_text(&f, 1);
        snprintf(text, sizeof(text), "Bezahle %u", i);
        CHECK(f.status == 0 && is_text(test_drawn, text));
    }
    CHECK(test_released > 0 && test_released < test_kept);
    return 0;
}
static int test_dlopen_arguments(void) {
    static const struct { const char *guest, *host; } paths[] = {
        {"/system/lib/libOpenSLES.so", "libOpenSLES.so"}, {"/vendor/lib/libGLESv2.so", "libGLESv2.so"},
        {"/system/vendor/lib/libGLESv2.so", "libGLESv2.so"}, {"libOpenSLES.so", "libOpenSLES.so"},
        {"/system/lib/hw/audio.so", "/system/lib/hw/audio.so"},
        {"/system/lib64/libOpenSLES.so", "/system/lib64/libOpenSLES.so"},
        {"/data/data/app/lib/libgame.so", "/data/data/app/lib/libgame.so"}};
    static const struct { uint32_t guest; int host; } modes[] = {
        {0, RTLD_NOW}, {1, RTLD_LAZY}, {2, RTLD_NOW | RTLD_GLOBAL}, {3, RTLD_LAZY | RTLD_GLOBAL},
        {4, RTLD_NOW | RTLD_NOLOAD}, {0x1000, RTLD_NOW | RTLD_NODELETE}};
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
        struct sr_hle_frame f = frame(); f.core[0] = put_string(0x2800, paths[i].guest);
        sr_hle_dlopen(&f);
        CHECK(f.status == 0 && f.result[0] == 0 && strcmp(test_dl_path, paths[i].host) == 0);
    }
    for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); ++i) {
        struct sr_hle_frame f = frame(); f.core[0] = put_string(0x2800, "libm.so"); f.core[1] = modes[i].guest;
        sr_hle_dlopen(&f); CHECK(f.status == 0 && test_dl_mode == modes[i].host);
    }
    return 0;
}

#include "opensl_contract_tests.inc"

int main(void) {
    memset(memory, 0, sizeof(memory)); memset(&context, 0, sizeof(context));
    context.errno_slot_address = 0x100;
    int (*tests[])(void) = {test_allocator_errno, test_format_register_stack,
        test_format_n_rejected, test_format_stray_percent, test_va_list_forwarding, test_scan,
        test_strtol_overflow, test_mutex_recursive_and_near_miss, test_tls_values,
        test_pthread_create, test_syscall_table, test_width_structs,
        test_width_functions, test_attr_cond_side_tables, test_dispatch_near_miss,
        test_signal_and_handle_near_misses, test_sigaction_bionic_layout, test_ioctl_payloads,
        test_guest_cpuinfo, test_dlsym_bridges, test_managed_imports, test_egl_functions, test_touch_drag, test_game_text, test_dlopen_arguments, test_opensl_contract};
    for (size_t index = 0; index < sizeof(tests) / sizeof(tests[0]); ++index)
        if (tests[index]() != 0) return 1;
#ifdef __ANDROID__
    if (test_android_logging()) return 1;
#endif
    puts("SR-D3 Linux HLE gate PASS cases=22");
    return 0;
}
