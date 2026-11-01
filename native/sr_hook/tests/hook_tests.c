/* SR-M1 linux-flavor gate on synthetic recompiled functions. */

#include "sr_hook.h"
#include "sr_runtime.h"

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "CHECK failed: %s:%d: %s\n", __FILE__, __LINE__, #condition); \
        return 1; \
    } \
} while (0)

#define IMAGE_BASE UINT32_C(0x10000000)
#define SUM5 UINT32_C(0x10001000)
#define CALLER UINT32_C(0x10002000)
#define THROWER UINT32_C(0x10003000)
#define CATCHER UINT32_C(0x10004000)
#define LOOP UINT32_C(0x10005000)
#define STATUS_CALLER UINT32_C(0x10006000)
#define STATUS_WORKER UINT32_C(0x10007000)
#define SUM8 UINT32_C(0x10008000)
#define DRAW UINT32_C(0x10009000)
#define FLUSH UINT32_C(0x1000A000)

extern const uint8_t hook_guest_text_begin[];
extern const uint8_t hook_guest_text_end[];
#define DECLARE_GUEST(name) extern const uint8_t name[]; extern const uint8_t name##_end[]
DECLARE_GUEST(hook_guest_sum5);
DECLARE_GUEST(hook_guest_caller);
DECLARE_GUEST(hook_guest_thrower);
DECLARE_GUEST(hook_guest_catcher);
DECLARE_GUEST(hook_guest_loop);
DECLARE_GUEST(hook_guest_status_caller);
DECLARE_GUEST(hook_guest_status_worker);
DECLARE_GUEST(hook_guest_sum8);
DECLARE_GUEST(hook_guest_draw);
DECLARE_GUEST(hook_guest_flush);
extern const uint8_t hook_direct_status[];
uint32_t hook_status_seen[2];
extern const uint8_t hook_direct_target[];
extern const uint8_t hook_direct_far[];
extern const uint8_t hook_direct_far_end[];
void *hook_direct_original;

static const struct {
    uint32_t guest;
    const uint8_t *start;
    const uint8_t *end;
} definitions[] = {
    {SUM5, hook_guest_sum5, hook_guest_sum5_end},
    {CALLER, hook_guest_caller, hook_guest_caller_end},
    {THROWER, hook_guest_thrower, hook_guest_thrower_end},
    {CATCHER, hook_guest_catcher, hook_guest_catcher_end},
    {LOOP, hook_guest_loop, hook_guest_loop_end},
    {STATUS_CALLER, hook_guest_status_caller, hook_guest_status_caller_end},
    {STATUS_WORKER, hook_guest_status_worker, hook_guest_status_worker_end},
    {SUM8, hook_guest_sum8, hook_guest_sum8_end},
    {DRAW, hook_guest_draw, hook_guest_draw_end},
    {FLUSH, hook_guest_flush, hook_guest_flush_end},
};
#define DEFINITIONS (sizeof(definitions) / sizeof(definitions[0]))

static uint8_t image[SR_WINDOW_GRANULE];
static struct sr_dispatch_entry dispatch[DEFINITIONS];
static struct sr_function_map_entry functions[DEFINITIONS];
static struct sr_image_descriptor descriptor;
static struct sr_runtime_tables tables;
static const char *const libraries[] = {"sr-hook-test.so"};
static const struct sr_guest_range ranges[] = {{IMAGE_BASE, IMAGE_BASE + SR_WINDOW_GRANULE}};

static int setup(void) {
    for (uint32_t index = 0; index < DEFINITIONS; ++index) {
        const intptr_t offset = (intptr_t)definitions[index].start -
                                (intptr_t)hook_guest_text_begin;
        dispatch[index] = (struct sr_dispatch_entry){
            definitions[index].guest, SR_ISA_ARM, SR_DISPATCH_FUNCTION, (int32_t)offset};
        functions[index] = (struct sr_function_map_entry){
            (int32_t)offset, (uint32_t)(definitions[index].end - definitions[index].start),
            definitions[index].guest, 0};
    }
    descriptor = (struct sr_image_descriptor){
        .name = "hook-image", .bytes = image, .byte_count = sizeof(image),
        .guest_base = IMAGE_BASE, .span = sizeof(image)};
    tables = (struct sr_runtime_tables){
        .abi_version = SR_RUNTIME_ABI_VERSION,
        .library_name = libraries[0],
        .build_id = "sr-m1-hook-test",
        .expected_library_count = 1,
        .expected_libraries = libraries,
        .guest_range_count = 1,
        .guest_ranges = ranges,
        .image_count = 1,
        .images = &descriptor,
        .dispatch_count = DEFINITIONS,
        .dispatch = dispatch,
        .function_map = functions,
        .function_map_count = DEFINITIONS,
        .translated_text_offset = 0,
        .translated_text_size = (uint32_t)(hook_guest_text_end - hook_guest_text_begin),
        .host_anchor = hook_guest_text_begin,
        .contract_id = "sr-m1-hook-test-v1",
    };
    sr_rt_log_set_level(SR_LOG_ERROR);
    return sr_rt_register(&tables);
}

static int call(uint32_t target, uint32_t a, uint32_t b, uint32_t c, uint32_t d,
                uint32_t result[2]) {
    struct sr_guest_call guest_call = {.target = target, .arguments = {a, b, c, d}};
    const int status = sr_rt_call_guest(&guest_call);
    result[0] = guest_call.result[0];
    result[1] = guest_call.result[1];
    return status;
}

/* A hook may freely use AArch64 caller-saved registers, including the
   ones that carry ARM32 state (x15, V4-V7). */
static void clobber_caller_saved(void) {
    __asm__ volatile(
        "mov x15, #0x5a5a\n"
        "movi v4.16b, #0xa4\n"
        "movi v5.16b, #0xa5\n"
        "movi v6.16b, #0xa6\n"
        "movi v7.16b, #0xa7\n"
        ::: "x15", "v4", "v5", "v6", "v7");
}

static sr_hook_function original_a;
static sr_hook_function original_b;
static _Atomic uint32_t calls_a;
static _Atomic uint32_t calls_b;
static _Atomic uint32_t fifth_seen;

static uint64_t replace_hook(uint32_t r0, uint32_t r1, uint32_t r2, uint32_t r3) {
    clobber_caller_saved();
    return (uint64_t)(r0 + r1 + r2 + r3 + sr_hook_stack_argument(0) + 1000U);
}

static uint64_t chain_hook_a(uint32_t r0, uint32_t r1, uint32_t r2, uint32_t r3) {
    ++calls_a;
    const uint32_t fifth_local = sr_hook_stack_argument(0);
    fifth_seen = fifth_local;
    uint32_t checked = 0;
    if (!sr_hook_stack_read(0, &checked) || checked != fifth_local ||
        !sr_hook_stack_write(0, fifth_local) ||
        sr_hook_stack_read(UINT32_MAX, &checked) || sr_hook_stack_read(0, NULL) ||
        sr_hook_stack_write(UINT32_MAX, 0)) return UINT64_MAX;
    uint32_t saved = 0, replacement = fifth_local + 17;
    if (!sr_hook_stack_exchange_words(0, &replacement, &saved, 1) || saved != fifth_local ||
        !sr_hook_stack_read_words(0, &checked, 1) || checked != replacement ||
        !sr_hook_stack_write_words(0, &saved, 1)) return UINT64_MAX;
    clobber_caller_saved();
    const uint64_t result = original_a(r0, r1, r2, r3);
    clobber_caller_saved();
    return result;
}

/* Real runtime permissions and shadow traversal; no service mocks. */
static int test_stack_spans(void) {
    CHECK(setup() == 0);
    uint32_t words[60], saved[60], output[60];
    for (unsigned i = 0; i < 60; ++i) words[i] = i + 31;
    memset(saved, 0xa5, sizeof(saved));
    CHECK(!sr_hook_stack_read_words(0, output, 1));
    struct sr_thread_context *context = sr_rt_thread_context_current();
    CHECK(context != NULL);
    const uint32_t low = 0x30000000, high = low + SR_WINDOW_GRANULE;
    CHECK(sr_window_commit(low, high, SR_PROT_READ_WRITE) == 0);
    uint32_t *guest = (uint32_t *)((uint8_t *)sr_rt_window_base() + high - 240);
    memcpy(guest, words, sizeof(words));
    struct sr_shadow_record outer = {.kind = SR_SHADOW_HOOK, .guest_sp_high = high - 240};
    struct sr_shadow_record other = {.kind = SR_SHADOW_BOUNDARY};
    sr_shadow_push(context, &outer);
    sr_shadow_push(context, &other);
    CHECK(sr_hook_stack_read_words(0, output, 60) && !memcmp(output, words, sizeof(words)));
    CHECK(sr_hook_stack_read_words(59, output, 1) && output[0] == words[59]);
    CHECK(!sr_hook_stack_read_words(60, output, 1));
    CHECK(!sr_hook_stack_read_words(UINT32_MAX, output, 1));
    CHECK(!sr_hook_stack_read_words(0, output, 0));
    CHECK(!sr_hook_stack_read_words(0, output, 61));
    CHECK(!sr_hook_stack_read_words(0, NULL, 1));
    CHECK(!sr_hook_stack_write_words(0, NULL, 1));
    CHECK(!sr_hook_stack_exchange_words(0, words, NULL, 1));
    CHECK(!sr_hook_stack_exchange_words(0, NULL, saved, 1));
    /* The view is the span read_words copies, under the same checks. */
    CHECK(sr_hook_stack_view(0, 60) == guest && sr_hook_stack_view(59, 1) == guest + 59);
    CHECK(!sr_hook_stack_view(60, 1) && !sr_hook_stack_view(UINT32_MAX, 1));
    CHECK(!sr_hook_stack_view(0, 0) && !sr_hook_stack_view(0, 61) && !sr_hook_stack_view(1, 60));
    CHECK(sr_window_commit(low, high, SR_PROT_READ) == 0);
    CHECK(sr_hook_stack_read_words(0, output, 60));
    CHECK(sr_hook_stack_view(0, 60) == guest);  /* read-only suffices */
    CHECK(!sr_hook_stack_exchange_words(0, words, saved, 60));
    CHECK(saved[0] == 0xa5a5a5a5 && !memcmp(guest, words, sizeof(words)));
    CHECK(!sr_hook_stack_write_words(0, words, 60));
    CHECK(sr_window_commit(low, high, SR_PROT_READ_WRITE) == 0);
    /* Cross into an uncommitted granule: neither prefix nor saved changes. */
    outer.guest_sp_high = high - 4;
    CHECK(!sr_hook_stack_exchange_words(0, words, saved, 2));
    CHECK(guest[59] == words[59] && saved[0] == 0xa5a5a5a5);
    CHECK(!sr_hook_stack_read_words(0, output, 2));
    CHECK(sr_hook_stack_view(0, 1) != NULL && !sr_hook_stack_view(0, 2));
    CHECK(sr_window_commit(high, high + SR_WINDOW_GRANULE, SR_PROT_READ_WRITE) == 0);
    CHECK(sr_hook_stack_exchange_words(0, words, saved, 2));
    CHECK(sr_hook_stack_write_words(0, saved, 2));
    /* A nearer hook wins; a rejected inner extent never falls back outward. */
    struct sr_shadow_record inner = {.kind = SR_SHADOW_HOOK, .guest_sp_high = 0xfffffffcu};
    sr_shadow_push(context, &inner);
    CHECK(!sr_hook_stack_read_words(0, output, 2));
    CHECK(!sr_hook_stack_read_words(1, output, 1));
    sr_shadow_pop(context, &inner);
    CHECK(sr_hook_stack_read_words(0, output, 2));
    CHECK(sr_window_commit(high, high + SR_WINDOW_GRANULE, SR_PROT_NONE) == 0);
    CHECK(!sr_hook_stack_write_words(0, words, 2));
    CHECK(guest[59] == words[59]);
    sr_shadow_pop(context, &other);
    sr_shadow_pop(context, &outer);
    CHECK(!sr_hook_stack_write_words(0, words, 1));
    CHECK(sr_window_release(low, high + SR_WINDOW_GRANULE) == 0);
    return 0;
}

/* Identical work through existing word services and new span services. */
static int bench_stack_spans(void) {
    CHECK(setup() == 0);
    struct sr_thread_context *context = sr_rt_thread_context_current();
    const uint32_t low = 0x30000000;
    CHECK(context != NULL && sr_window_commit(low, low + SR_WINDOW_GRANULE, SR_PROT_READ_WRITE) == 0);
    struct sr_shadow_record record = {.kind = SR_SHADOW_HOOK, .guest_sp_high = low};
    sr_shadow_push(context, &record);
    const uint32_t iterations = 20000;
    for (uint32_t count = 1; count <= 60; count = count == 1 ? 4 : count == 4 ? 12 : count == 12 ? 60 : 61) {
        double best[2] = {1e30,1e30};
        uint64_t sums[2] = {0,0};
        uint32_t words[60], saved[60], replacement[60];
        for (unsigned round = 0; round < 5; ++round) for (unsigned pass = 0; pass < 2; ++pass) {
            const unsigned batch = (pass + round) % 2;
            uint64_t sum = 0;
            struct timespec start, end;
            clock_gettime(CLOCK_MONOTONIC, &start);
            for (uint32_t i = 0; i < iterations; ++i) {
                if (batch) CHECK(sr_hook_stack_read_words(0, words, count));
                else for (uint32_t j = 0; j < count; ++j) CHECK(sr_hook_stack_read(j, words+j));
                for (uint32_t j = 0; j < count; ++j) replacement[j] = words[j] + i + j;
                if (batch) CHECK(sr_hook_stack_exchange_words(0, replacement, saved, count));
                else for (uint32_t j = 0; j < count; ++j) {
                    CHECK(sr_hook_stack_read(j, saved+j));
                    CHECK(sr_hook_stack_write(j, replacement[j]));
                }
                if (batch) CHECK(sr_hook_stack_write_words(0, saved, count));
                else for (uint32_t j = 0; j < count; ++j) CHECK(sr_hook_stack_write(j, saved[j]));
                sum += saved[i % count] + replacement[i % count];
            }
            clock_gettime(CLOCK_MONOTONIC, &end);
            const double ns = ((double)(end.tv_sec-start.tv_sec)*1e9+end.tv_nsec-start.tv_nsec)/iterations;
            if (ns < best[batch]) best[batch] = ns;
            sums[batch] = sum;
        }
        CHECK(sums[0] == sums[1]);
        printf("stack words=%u before_ns=%.2f after_ns=%.2f speedup=%.3f checksum_match=1\n",
               count,best[0],best[1],best[0]/best[1]);
    }
    sr_shadow_pop(context, &record);
    return 0;
}

extern int hook_typed_stack_test(int revoke);
static int test_typed_stack(int revoke) {
    CHECK(setup() == 0);
    return hook_typed_stack_test(revoke);
}

extern int hook_detached_original_test(void);
static int test_detached_original(void) {
    CHECK(setup() == 0);
    return hook_detached_original_test();
}

static uint64_t chain_hook_b(uint32_t r0, uint32_t r1, uint32_t r2, uint32_t r3) {
    ++calls_b;
    clobber_caller_saved();
    return original_b(r0, r1, r2, r3);
}

static int test_hooks(void) {
    CHECK(setup() == 0);
    uint8_t *entry = sr_rt_guest_entry(SUM5);
    CHECK(entry == hook_guest_sum5);
    CHECK(sr_rt_guest_entry(SUM5 | 1U) == NULL);
    CHECK(sr_rt_guest_entry(SUM5 + 4U) == NULL);
    uint32_t nop;
    memcpy(&nop, entry, 4);
    CHECK(nop == 0xD503201FU);

    uint32_t base[2];
    CHECK(call(CALLER, 1, 2, 3, 4, base) == SR_CALL_OK);
    CHECK(base[0] == 11);

    /* replace */
    struct sr_hook *replace = NULL;
    sr_hook_function ignored = NULL;
    CHECK(sr_hook_install_guest(SUM5, replace_hook, &ignored, &replace) == 0);
    uint32_t value[2];
    CHECK(call(CALLER, 1, 2, 3, 4, value) == SR_CALL_OK);
    CHECK(value[0] == 1011 && value[1] == base[1]);
    CHECK(sr_hook_uninstall(replace) == 0);
    memcpy(&nop, entry, 4);
    CHECK(nop == 0xD503201FU);
    CHECK(sr_hook_uninstall(replace) == EINVAL);

    /* chain, then a nested chain */
    struct sr_hook *hook_a = NULL;
    struct sr_hook *hook_b = NULL;
    CHECK(sr_hook_install_guest(SUM5, chain_hook_a, &original_a, &hook_a) == 0);
    CHECK(call(CALLER, 1, 2, 3, 4, value) == SR_CALL_OK);
    CHECK(value[0] == base[0] && value[1] == base[1]);
    CHECK(calls_a == 1 && fifth_seen == 1);
    CHECK(sr_hook_install(entry, chain_hook_b, &original_b, &hook_b) == 0);
    CHECK(call(CALLER, 5, 6, 7, 8, value) == SR_CALL_OK);
    CHECK(value[0] == 31 && calls_a == 2 && calls_b == 1 && fifth_seen == 5);
    uint32_t again[2];
    CHECK(call(CALLER, 1, 2, 3, 4, again) == SR_CALL_OK);
    CHECK(again[0] == base[0] && again[1] == base[1] && calls_a == 3 && calls_b == 2);
    /* Uninstall the older hook first: the newer one now reaches the
       original directly. */
    CHECK(sr_hook_uninstall(hook_a) == 0);
    CHECK(call(CALLER, 1, 2, 3, 4, value) == SR_CALL_OK);
    CHECK(value[0] == base[0] && value[1] == base[1] && calls_a == 3 && calls_b == 3);
    CHECK(sr_hook_uninstall(hook_b) == 0);
    memcpy(&nop, entry, 4);
    CHECK(nop == 0xD503201FU);
    CHECK(call(CALLER, 1, 2, 3, 4, value) == SR_CALL_OK);
    CHECK(value[0] == base[0] && value[1] == base[1] && calls_b == 3);

    /* A mod may call the original outside a hooked call. */
    CHECK(sr_hook_install_guest(SUM5, chain_hook_a, &original_a, &hook_a) == 0);
    struct sr_thread_context *context = sr_rt_thread_context_current();
    CHECK(context != NULL && context->shadow_stack_pointer == 0);
    CHECK(sr_hook_uninstall(hook_a) == 0);

    /* Not an entry: rejected without touching code. */
    CHECK(sr_hook_install(entry + 4, replace_hook, &ignored, &replace) == EINVAL);
    CHECK(sr_hook_install_guest(CALLER + 8U, replace_hook, &ignored, &replace) == ENOENT);
    return 0;
}

static void *thread_main(void *opaque) {
    uintptr_t failures = 0;
    for (uint32_t index = 0; index < 2000; ++index) {
        uint32_t value[2];
        if (call(CALLER, index, 1, 2, 3, value) != SR_CALL_OK || value[0] != 2 * index + 6) {
            ++failures;
        }
    }
    (void)opaque;
    return (void *)failures;
}

static int test_threads(void) {
    CHECK(setup() == 0);
    struct sr_hook *hook_a = NULL;
    struct sr_hook *hook_b = NULL;
    CHECK(sr_hook_install_guest(SUM5, chain_hook_a, &original_a, &hook_a) == 0);
    CHECK(sr_hook_install_guest(SUM5, chain_hook_b, &original_b, &hook_b) == 0);
    pthread_t threads[4];
    for (uint32_t index = 0; index < 4; ++index) {
        CHECK(pthread_create(&threads[index], NULL, thread_main, NULL) == 0);
    }
    for (uint32_t index = 0; index < 4; ++index) {
        void *failures = NULL;
        CHECK(pthread_join(threads[index], &failures) == 0 && failures == NULL);
    }
    CHECK(calls_a == 8000 && calls_b == 8000);
    return 0;
}

static int test_eh_through_hook(int hooked) {
    CHECK(setup() == 0);
    uint32_t value[2];
    if (!hooked) {
        CHECK(call(CATCHER, 0, 0, 0, 0, value) == SR_CALL_OK && value[0] == 99);
        return 0;
    }
    struct sr_hook *hook = NULL;
    CHECK(sr_hook_install_guest(THROWER, chain_hook_a, &original_a, &hook) == 0);
    (void)call(CATCHER, 0, 0, 0, 0, value);
    return 2;
}

/* Independent minimal backend: it knows only native entry patching, not
   ARM32 arguments/state. That ABI adaptation belongs to the shared bridge. */
static uint8_t *backend_entry;
static int backend_uninstall_error;
static uint8_t backend_saved[16];
static int backend_patch(const void *bytes) {
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    void *low = (void *)((uintptr_t)backend_entry & ~(uintptr_t)(page - 1));
    if (mprotect(low, page, PROT_READ | PROT_WRITE | PROT_EXEC)) return errno;
    memcpy(backend_entry, bytes, sizeof(backend_saved));
    __builtin___clear_cache((char *)backend_entry, (char *)backend_entry + sizeof(backend_saved));
    return mprotect(low, page, PROT_READ | PROT_EXEC) ? errno : 0;
}
static void *backend_install(void *entry, void *bridge, void **original) {
    backend_entry = entry;
    /* Independent absolute native patch and relocated entry frame. It has
       no ARM32 ABI knowledge and does not need a nearby bridge. */
    uint32_t jump[4] = {0x58000051U, 0xd61f0220U, 0, 0}; /* ldr x17,#8; br x17 */
    memcpy(jump + 2, &bridge, sizeof(bridge));
    memcpy(backend_saved, entry, sizeof(backend_saved));
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    uint8_t *relocated = mmap(NULL, page, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (relocated == MAP_FAILED) return NULL;
    memcpy(relocated, backend_saved, sizeof(backend_saved));
    void *continuation = backend_entry + sizeof(backend_saved);
    uint32_t back[4] = {0x58000051U, 0xd61f0220U, 0, 0};
    memcpy(back + 2, &continuation, sizeof(continuation));
    memcpy(relocated + sizeof(backend_saved), back, sizeof(back));
    __builtin___clear_cache((char *)relocated, (char *)relocated + 32);
    if (mprotect(relocated, page, PROT_READ | PROT_EXEC)) return NULL;
    *original = relocated;
    if (backend_patch(jump)) return NULL;
    return backend_entry;
}
static int backend_uninstall(void *handle) {
    if (handle != backend_entry) return EINVAL;
    return backend_uninstall_error ? backend_uninstall_error : backend_patch(backend_saved);
}

/* Fill only unmapped gaps in the direct B's neighborhood. PROT_NONE and
   NORESERVE consume no physical memory; existing VMAs remain untouched. */
static int reserve_branch_neighborhood(const uint8_t *entry) {
    const uintptr_t page = (uintptr_t)sysconf(_SC_PAGESIZE);
    const uintptr_t reach = 128U * 1024U * 1024U;
    const uintptr_t low = ((uintptr_t)entry - reach) & ~(page - 1);
    const uintptr_t high = ((uintptr_t)entry + reach + page) & ~(page - 1);
    uintptr_t occupied[512][2];
    size_t count = 0;
    FILE *maps = fopen("/proc/self/maps", "r");
    CHECK(maps != NULL);
    char line[512];
    while (fgets(line, sizeof(line), maps)) {
        unsigned long begin, end;
        if (sscanf(line, "%lx-%lx", &begin, &end) != 2) continue;
        if (end <= low || begin >= high) continue;
        CHECK(count < 512);
        occupied[count][0] = begin < low ? low : begin;
        occupied[count++][1] = end > high ? high : end;
    }
    fclose(maps);
    uintptr_t cursor = low;
    for (size_t i = 0; i <= count; ++i) {
        uintptr_t end = i < count ? occupied[i][0] : high;
        if (end > cursor) {
            void *mapped = mmap((void *)cursor, end - cursor, PROT_NONE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);
            CHECK(mapped == (void *)cursor);
        }
        if (i < count && occupied[i][1] > cursor) cursor = occupied[i][1];
    }
    return 0;
}

static int test_external_backend(int blocked_near) {
    CHECK(setup() == 0);
    uint8_t *entry = sr_rt_guest_entry(SUM5);
    uint32_t base[2], value[2];
    CHECK(call(CALLER, 1, 2, 3, 4, base) == SR_CALL_OK);
    if (blocked_near) CHECK(reserve_branch_neighborhood(entry) == 0);
    struct sr_hook *handle = NULL;
    CHECK(sr_hook_install_backend(entry + 4, chain_hook_a, &original_a, &handle,
                                  backend_install, backend_uninstall) == EINVAL);
    CHECK(handle == NULL);
    CHECK(sr_hook_install_backend(entry, chain_hook_a, &original_a, &handle,
                                  backend_install, backend_uninstall) == 0);
    CHECK(call(CALLER, 1, 2, 3, 4, value) == SR_CALL_OK);
    CHECK(value[0] == base[0] && value[1] == base[1]);
    CHECK(calls_a == 1 && fifth_seen == 1);
    backend_uninstall_error = EBUSY;
    CHECK(sr_hook_uninstall(handle) == EBUSY);
    CHECK(call(CALLER, 5, 6, 7, 8, value) == SR_CALL_OK && value[0] == 31);
    backend_uninstall_error = 0;
    CHECK(sr_hook_uninstall(handle) == 0);
    CHECK(sr_hook_uninstall(handle) == EINVAL);
    uint32_t nop;
    memcpy(&nop, entry, 4);
    CHECK(nop == 0xd503201fU);
    sr_hook_function unused;
    CHECK(sr_hook_install_backend(entry, replace_hook, &unused, &handle,
                                  backend_install, backend_uninstall) == 0);
    CHECK(call(CALLER, 1, 2, 3, 4, value) == SR_CALL_OK);
    CHECK(value[0] == 1011 && value[1] == base[1]);
    CHECK(sr_hook_uninstall(handle) == 0);
    return 0;
}

/* Executable copy of position-independent code out of branch range of
   `entry`, or NULL. */
static uint8_t *map_far_code(const uint8_t *entry, const uint8_t *code, size_t size) {
    const size_t page = (size_t)sysconf(_SC_PAGESIZE);
    const uintptr_t origin = (uintptr_t)entry & ~(uintptr_t)(page - 1);
    for (uintptr_t distance = (uintptr_t)1 << 30; distance < ((uintptr_t)1 << 40); distance <<= 1) {
        for (int side = 0; side < 2; ++side) {
            if (side == 0 && origin < distance) continue;
            const uintptr_t hint = side == 0 ? origin - distance : origin + distance;
            uint8_t *mapped = mmap((void *)hint, page, PROT_READ | PROT_WRITE,
                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (mapped == MAP_FAILED) continue;
            const intptr_t delta = (intptr_t)mapped - (intptr_t)entry;
            if (delta > -((intptr_t)1 << 28) && delta < ((intptr_t)1 << 28)) {
                munmap(mapped, page);
                continue;
            }
            memcpy(mapped, code, size);
            __builtin___clear_cache((char *)mapped, (char *)mapped + size);
            if (mprotect(mapped, page, PROT_READ | PROT_EXEC) == 0) return mapped;
            munmap(mapped, page);
        }
    }
    return NULL;
}

static int test_direct(void) {
    CHECK(setup() == 0);
    uint8_t *entry = sr_rt_guest_entry(SUM5);
    CHECK(entry == hook_guest_sum5);
    uint32_t base[2], value[2], nop;
    CHECK(call(CALLER, 1, 2, 3, 4, base) == SR_CALL_OK && base[0] == 11);

    struct sr_hook *direct = NULL, *other = NULL;
    void *original = NULL, *ignored = NULL;
    CHECK(sr_hook_install_direct(entry, (void *)hook_direct_target, &original, &direct) == 0);
    CHECK(original != NULL && original != entry);
    hook_direct_original = original;
    /* Handled in the hook; the caller's ARM32 state survives. */
    CHECK(call(CALLER, 7, 2, 3, 4, value) == SR_CALL_OK);
    CHECK(value[0] == 1002 && value[1] == base[1]);
    /* Declined: the tail branch runs the original with the same registers. */
    CHECK(call(CALLER, 1, 2, 3, 4, value) == SR_CALL_OK);
    CHECK(value[0] == base[0] && value[1] == base[1]);

    /* One direct hook per entry, and only on an unhooked entry. */
    CHECK(sr_hook_install_direct(entry, (void *)hook_direct_target, &ignored, &other) == EINVAL);
    CHECK(sr_hook_install_direct(entry + 4, (void *)hook_direct_target, &ignored, &other) == EINVAL);
    CHECK(sr_hook_install_direct(entry, (void *)(hook_direct_target + 2), &ignored, &other) == EINVAL);

    /* An ordinary hook may chain above it and reaches it as its original. */
    struct sr_hook *hook_b = NULL;
    calls_b = 0;
    CHECK(sr_hook_install(entry, chain_hook_b, &original_b, &hook_b) == 0);
    CHECK(call(CALLER, 7, 2, 3, 4, value) == SR_CALL_OK);
    CHECK(value[0] == 1002 && value[1] == base[1] && calls_b == 1);
    /* Removing the direct hook underneath: the newer hook reaches the original. */
    CHECK(sr_hook_uninstall(direct) == 0);
    CHECK(call(CALLER, 7, 2, 3, 4, value) == SR_CALL_OK);
    CHECK(value[0] == 23 && value[1] == base[1] && calls_b == 2);
    CHECK(sr_hook_uninstall(hook_b) == 0);
    memcpy(&nop, entry, 4);
    CHECK(nop == 0xD503201FU);

    /* Another hook holds the entry: refused without touching code. */
    struct sr_hook *replace = NULL;
    sr_hook_function unused = NULL;
    CHECK(sr_hook_install_guest(SUM5, replace_hook, &unused, &replace) == 0);
    CHECK(sr_hook_install_direct(entry, (void *)hook_direct_target, &ignored, &other) == EINVAL);
    CHECK(sr_hook_uninstall(replace) == 0);

    /* Out of branch range: through an island. */
    uint8_t *far = map_far_code(entry, hook_direct_far, (size_t)(hook_direct_far_end - hook_direct_far));
    CHECK(far != NULL);
    CHECK(sr_hook_install_direct(entry, far, &original, &direct) == 0);
    /* The guest text is declared const: read the patched site as volatile. */
    const uint32_t branch = *(const volatile uint32_t *)(const void *)entry;
    CHECK((branch & 0xFC000000U) == 0x14000000U);
    CHECK(call(CALLER, 1, 2, 3, 4, value) == SR_CALL_OK);
    CHECK(value[0] == 2001 && value[1] == base[1]);
    CHECK(sr_hook_uninstall(direct) == 0);
    memcpy(&nop, entry, 4);
    CHECK(nop == 0xD503201FU);
    CHECK(call(CALLER, 1, 2, 3, 4, value) == SR_CALL_OK && value[0] == base[0]);
    return 0;
}

/* A leaf kernel: AAPCS64 code that uses FP and clobbers x15 and V4-V7.
   Returns 3000 + r0 + r1 + the fifth argument, read from the ARM32 stack. */
static uint32_t leaf_kernel(uint32_t r0, uint32_t r1, uint32_t r2, uint32_t r3,
                            uint32_t sp, uintptr_t window) {
    (void)r2;
    (void)r3;
    clobber_caller_saved();
    uint32_t fifth;
    memcpy(&fifth, (const void *)(window + sp), sizeof(fifth));
    volatile float half = (float)r1 * 0.5f;
    return 3000U + r0 + (uint32_t)(half * 2.0f) + fifth;
}

static uint32_t leaf_bench_kernel(uint32_t r0, uint32_t r1, uint32_t r2, uint32_t r3,
                                  uint32_t sp, uintptr_t window) {
    (void)r2; (void)r3; (void)sp; (void)window;
    return r0 == 7 ? 1000U + r1 : r0;
}

void *leaf_adapter_five(void);

static int test_leaf(void) {
    CHECK(setup() == 0);
    uint8_t *entry = sr_rt_guest_entry(SUM5);
    uint32_t base[2], value[2], nop;
    CHECK(call(CALLER, 1, 2, 3, 4, base) == SR_CALL_OK && base[0] == 11);
    struct sr_hook *leaf = NULL, *other = NULL;
    void *ignored = NULL;
    CHECK(sr_hook_install_leaf(entry, (void *)leaf_kernel, &leaf) == 0);
    /* The caller passes r0 again as the fifth argument; its ARM32 state survives. */
    CHECK(call(CALLER, 7, 2, 3, 4, value) == SR_CALL_OK);
    CHECK(value[0] == 3016 && value[1] == base[1]);
    CHECK(call(CALLER, 1, 9, 3, 4, value) == SR_CALL_OK);
    CHECK(value[0] == 3011);
    /* One hook per entry: neither another leaf nor a direct hook. */
    CHECK(sr_hook_install_leaf(entry, (void *)leaf_kernel, &other) == EINVAL);
    CHECK(sr_hook_install_direct(entry, (void *)hook_direct_target, &ignored, &other) == EINVAL);
    CHECK(sr_hook_uninstall(leaf) == 0);
    memcpy(&nop, entry, 4);
    CHECK(nop == 0xD503201FU);
    CHECK(call(CALLER, 1, 2, 3, 4, value) == SR_CALL_OK && value[0] == base[0] && value[1] == base[1]);
    /* The launcher's typed adapter: the fifth word comes from the ARM32 stack. */
    CHECK(sr_hook_install_leaf(entry, leaf_adapter_five(), &leaf) == 0);
    CHECK(call(CALLER, 7, 2, 3, 4, value) == SR_CALL_OK);
    CHECK(value[0] == 5023 && value[1] == base[1]);
    CHECK(sr_hook_uninstall(leaf) == 0);
    return 0;
}

static sr_hook_function status_original;

static uint64_t status_hook(uint32_t r0, uint32_t r1, uint32_t r2, uint32_t r3) {
    struct sr_thread_context *context = sr_rt_thread_context_current();
    hook_status_seen[0] = context->fpscr_image;
    hook_status_seen[1] = context->reserved0;
    __asm__ volatile("msr fpsr, xzr");
    return status_original != NULL ? status_original(r0, r1, r2, r3) : 0;
}

static uint32_t status_leaf(uint32_t r0, uint32_t r1, uint32_t r2, uint32_t r3,
                             uint32_t sp, uintptr_t window) {
    (void)sp; (void)window;
    return (uint32_t)status_hook(r0, r1, r2, r3);
}

static int test_status_boundaries(void) {
    CHECK(setup() == 0);
    struct sr_thread_context *context = sr_rt_thread_context_current();
    CHECK(context != NULL);
    for (unsigned mode = 0; mode < 5; ++mode) {
        for (unsigned flags = 0; flags < 3; ++flags) {
            const uint32_t initial[] = {0, 0x80, 0x0800009f};
            context->fpscr_image = 0xa0000000U | initial[flags];
            context->reserved0 = 0;
            hook_status_seen[0] = hook_status_seen[1] = UINT32_MAX;
            status_original = NULL;
            struct sr_hook *hook = NULL;
            void *entry = sr_rt_guest_entry(STATUS_WORKER);
            if (mode == 1)
                CHECK(sr_hook_install(entry, status_hook, &status_original, &hook) == 0);
            if (mode == 2)
                CHECK(sr_hook_install_leaf(entry, (void *)status_leaf, &hook) == 0);
            if (mode >= 3)
                CHECK(sr_hook_install_direct(entry, (void *)hook_direct_status,
                                            &hook_direct_original, &hook) == 0);
            uint32_t result[2];
            CHECK(call(STATUS_CALLER, 0, 0, mode == 4, 0, result) == SR_CALL_OK);
            const uint32_t expected = initial[flags] | ((mode == 0 || mode == 1 || mode == 4) ? 3U : 2U);
            CHECK(context->fpscr_image == (0xa0000000U | expected));
            CHECK(context->reserved0 == 0);
            if (mode != 0) {
                CHECK(hook_status_seen[0] == (0xa0000002U | initial[flags]));
                CHECK(hook_status_seen[1] == 0);
                CHECK(result[0] == context->fpscr_image);
            } else {
                CHECK(result[0] == (0xa0000000U | initial[flags]));
            }
            CHECK(result[1] == expected);
            if (hook != NULL) CHECK(sr_hook_uninstall(hook) == 0);
        }
    }
    return 0;
}

static uint64_t pass_hook(uint32_t r0, uint32_t r1, uint32_t r2, uint32_t r3) {
    return original_a(r0, r1, r2, r3);
}

static uint64_t handle_hook(uint32_t r0, uint32_t r1, uint32_t r2, uint32_t r3) {
    return r0 == 7 ? 1000U + r1 : original_a(r0, r1, r2, r3);
}

/* Nanoseconds per hooked call of sum5 from recompiled code, or -1. */
static double loop_ns(uint32_t iterations, uint32_t value, uint32_t expected) {
    uint32_t result[2];
    struct timespec start, end;
    double best = -1;
    for (int round = 0; round < 5; ++round) {
        clock_gettime(CLOCK_MONOTONIC, &start);
        if (call(LOOP, iterations, value, 0, 0, result) != SR_CALL_OK || result[0] != expected) return -1;
        clock_gettime(CLOCK_MONOTONIC, &end);
        const double ns = ((double)(end.tv_sec - start.tv_sec) * 1e9 +
                           (double)(end.tv_nsec - start.tv_nsec)) / iterations;
        if (best < 0 || ns < best) best = ns;
    }
    return best;
}

/* sr_hook_call_guest4 is sr_rt_call_guest without stack words, by value. */
static int test_call_guest4(void) {
    CHECK(setup() == 0);
    uint32_t result[2];
    CHECK(call(SUM5, 1, 2, 3, 4, result) == SR_CALL_OK);
    const struct sr_hook_guest_result direct = sr_hook_call_guest4(SUM5, 1, 2, 3, 4);
    CHECK(direct.status == SR_CALL_OK);
    CHECK(direct.result == ((uint64_t)result[1] << 32 | result[0]));
    const struct sr_hook_guest_result miss = sr_hook_call_guest4(SUM5 + 4U, 1, 2, 3, 4);
    CHECK(miss.status == SR_CALL_INDIRECT_MISS && miss.result == 0);
    CHECK(call(SUM5 + 4U, 1, 2, 3, 4, result) == SR_CALL_INDIRECT_MISS);
    return 0;
}

/* Nanoseconds per native-to-guest call (sr_rt_call_guest of sum5), or -1. */
static double guest_call_ns(uint32_t iterations) {
    uint32_t result[2], first = 0;
    struct timespec start, end;
    double best = -1;
    for (int round = 0; round < 5; ++round) {
        clock_gettime(CLOCK_MONOTONIC, &start);
        for (uint32_t i = 0; i < iterations; ++i) {
            if (call(SUM5, 1, 2, 3, 4, result) != SR_CALL_OK) return -1;
            if (round == 0 && i == 0) first = result[0];
            else if (result[0] != first) return -1;
        }
        clock_gettime(CLOCK_MONOTONIC, &end);
        const double ns = ((double)(end.tv_sec - start.tv_sec) * 1e9 +
                           (double)(end.tv_nsec - start.tv_nsec)) / iterations;
        if (best < 0 || ns < best) best = ns;
    }
    return best;
}

/* Per-call cost of each hook kind; prints a table, checks only results. */
static int bench(void) {
    CHECK(setup() == 0);
    uint8_t *entry = sr_rt_guest_entry(SUM5);
    const uint32_t n = 2000000;
    const double plain_handled = loop_ns(n, 7, 7), plain_declined = loop_ns(n, 1, 1);
    CHECK(plain_handled > 0 && plain_declined > 0);

    struct sr_hook *hook = NULL;
    void *original = NULL;
    CHECK(sr_hook_install_direct(entry, (void *)hook_direct_target, &original, &hook) == 0);
    hook_direct_original = original;
    const double direct_handled = loop_ns(n, 7, 1000), direct_declined = loop_ns(n, 1, 1);
    CHECK(sr_hook_uninstall(hook) == 0);

    CHECK(sr_hook_install_leaf(entry, (void *)leaf_bench_kernel, &hook) == 0);
    const double leaf_handled = loop_ns(n, 7, 1000);
    CHECK(sr_hook_uninstall(hook) == 0);

    CHECK(sr_hook_install_guest(SUM5, handle_hook, &original_a, &hook) == 0);
    const double bridge_handled = loop_ns(n, 7, 1000), bridge_declined = loop_ns(n, 1, 1);
    CHECK(sr_hook_uninstall(hook) == 0);
    CHECK(sr_hook_install_guest(SUM5, pass_hook, &original_a, &hook) == 0);
    const double bridge_chain = loop_ns(n, 7, 7);
    CHECK(sr_hook_uninstall(hook) == 0);
    CHECK(direct_handled > 0 && direct_declined > 0 && bridge_handled > 0 &&
          bridge_declined > 0 && bridge_chain > 0);

    const double guest_call = guest_call_ns(n / 4);
    CHECK(guest_call > 0);
    printf("unhooked call      %6.2f ns\n", plain_declined);
    printf("native guest call  %6.2f ns\n", guest_call);
    printf("direct, handled    %6.2f ns (%+.2f)\n", direct_handled, direct_handled - plain_handled);
    printf("direct, declined   %6.2f ns (%+.2f)\n", direct_declined, direct_declined - plain_declined);
    printf("leaf, handled      %6.2f ns (%+.2f)\n", leaf_handled, leaf_handled - plain_handled);
    printf("bridge, handled    %6.2f ns (%+.2f)\n", bridge_handled, bridge_handled - plain_handled);
    printf("bridge, declined   %6.2f ns (%+.2f)\n", bridge_declined, bridge_declined - plain_declined);
    printf("bridge, chain      %6.2f ns (%+.2f)\n", bridge_chain, bridge_chain - plain_handled);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2) return 64;
    if (strcmp(argv[1], "hooks") == 0) return test_hooks();
    if (strcmp(argv[1], "stack_spans") == 0) return test_stack_spans();
    if (strcmp(argv[1], "stack_bench") == 0) return bench_stack_spans();
    if (strcmp(argv[1], "call_guest4") == 0) return test_call_guest4();
    if (strcmp(argv[1], "typed_stack") == 0) return test_typed_stack(0);
    if (strcmp(argv[1], "stack_restore_denied") == 0) return test_typed_stack(1);
    if (strcmp(argv[1], "detached_original") == 0) return test_detached_original();
    if (strcmp(argv[1], "direct") == 0) return test_direct();
    if (strcmp(argv[1], "status_boundaries") == 0) return test_status_boundaries();
    if (strcmp(argv[1], "leaf") == 0) return test_leaf();
    if (strcmp(argv[1], "bench") == 0) return bench();
    if (strcmp(argv[1], "threads") == 0) return test_threads();
    if (strcmp(argv[1], "external_backend") == 0) return test_external_backend(0);
    if (strcmp(argv[1], "external_backend_far") == 0) return test_external_backend(1);
    if (strcmp(argv[1], "eh_unhooked") == 0) return test_eh_through_hook(0);
    if (strcmp(argv[1], "trap_eh_hooked") == 0) return test_eh_through_hook(1);
    return 64;
}
