/* SR-M1 linux-flavor gate on synthetic recompiled functions. */

#include "sr_hook.h"
#include "sr_runtime.h"

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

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

extern const uint8_t hook_guest_text_begin[];
extern const uint8_t hook_guest_text_end[];
#define DECLARE_GUEST(name) extern const uint8_t name[]; extern const uint8_t name##_end[]
DECLARE_GUEST(hook_guest_sum5);
DECLARE_GUEST(hook_guest_caller);
DECLARE_GUEST(hook_guest_thrower);
DECLARE_GUEST(hook_guest_catcher);

static const struct {
    uint32_t guest;
    const uint8_t *start;
    const uint8_t *end;
} definitions[] = {
    {SUM5, hook_guest_sum5, hook_guest_sum5_end},
    {CALLER, hook_guest_caller, hook_guest_caller_end},
    {THROWER, hook_guest_thrower, hook_guest_thrower_end},
    {CATCHER, hook_guest_catcher, hook_guest_catcher_end},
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
    fifth_seen = sr_hook_stack_argument(0);
    clobber_caller_saved();
    const uint64_t result = original_a(r0, r1, r2, r3);
    clobber_caller_saved();
    return result;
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

int main(int argc, char **argv) {
    if (argc != 2) return 64;
    if (strcmp(argv[1], "hooks") == 0) return test_hooks();
    if (strcmp(argv[1], "threads") == 0) return test_threads();
    if (strcmp(argv[1], "eh_unhooked") == 0) return test_eh_through_hook(0);
    if (strcmp(argv[1], "trap_eh_hooked") == 0) return test_eh_through_hook(1);
    return 64;
}
