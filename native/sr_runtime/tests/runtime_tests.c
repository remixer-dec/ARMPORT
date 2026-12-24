#include "sr_runtime_internal.h"
#include "sr_variants.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <unistd.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "CHECK failed: %s:%d: %s\n", __FILE__, __LINE__, #condition); \
        return 1; \
    } \
} while (0)

#define IMAGE_BYTES SR_WINDOW_GRANULE
#define IMAGE1_BASE UINT32_C(0x10000000)
#define IMAGE2_BASE UINT32_C(0x10010000)
#define INIT_LOG (IMAGE1_BASE + UINT32_C(0x200))

int main(int argc, char **argv);
extern void runtime_test_invoke_native_thunk(uint32_t guest_lr);
static bool compact_map_test;
static uint8_t compact_map_bytes[8192];


extern const uint8_t runtime_guest_text_begin[];
extern const uint8_t runtime_guest_text_end[];
extern const uint8_t runtime_guest_flag_window[];
extern const uint8_t runtime_guest_library_b_begin[];

#define DECLARE_GUEST(name) \
    extern const uint8_t name[]; \
    extern const uint8_t name##_end[]
DECLARE_GUEST(runtime_guest_arm);
DECLARE_GUEST(runtime_guest_lazy_status);
DECLARE_GUEST(runtime_guest_flag_rebuild);
DECLARE_GUEST(runtime_guest_thumb);
DECLARE_GUEST(runtime_guest_trampoline);
DECLARE_GUEST(runtime_guest_import_native);
DECLARE_GUEST(runtime_guest_import_landing);
DECLARE_GUEST(runtime_guest_dispatch_caller);
DECLARE_GUEST(runtime_guest_hostcall_caller);
DECLARE_GUEST(runtime_guest_bad_return);
DECLARE_GUEST(runtime_guest_fault);
DECLARE_GUEST(runtime_guest_fault_caller);
DECLARE_GUEST(runtime_guest_alignment_fault);
DECLARE_GUEST(runtime_guest_undefined_fault);
DECLARE_GUEST(runtime_guest_mapped_alignment_fault);
DECLARE_GUEST(runtime_guest_dispatch_miss);
DECLARE_GUEST(runtime_guest_dispatch_mismatch);
DECLARE_GUEST(runtime_guest_svc);
DECLARE_GUEST(runtime_guest_resume_a);
DECLARE_GUEST(runtime_guest_resume_b);
DECLARE_GUEST(runtime_guest_eh_cross);
DECLARE_GUEST(runtime_guest_init1);
DECLARE_GUEST(runtime_guest_init2);
DECLARE_GUEST(runtime_guest_init3);
DECLARE_GUEST(runtime_guest_init4);
DECLARE_GUEST(runtime_guest_cross_to_b);
DECLARE_GUEST(runtime_guest_setjmp_owner);
DECLARE_GUEST(runtime_guest_setjmp_middle);
DECLARE_GUEST(runtime_guest_longjmp_caller);
DECLARE_GUEST(runtime_guest_eh_boundary);
DECLARE_GUEST(runtime_guest_b_add);
DECLARE_GUEST(runtime_guest_cross_to_a);
DECLARE_GUEST(runtime_guest_b_bad_return);
DECLARE_GUEST(runtime_guest_kuser_caller);
DECLARE_GUEST(runtime_guest_kuser_counter);

struct guest_definition {
    uint32_t guest;
    uint16_t isa;
    uint16_t kind;
    const uint8_t *start;
    const uint8_t *end;
};

static const struct guest_definition guest_definitions[] = {
    {0x10001000, SR_ISA_ARM, SR_DISPATCH_FUNCTION, runtime_guest_arm, runtime_guest_arm_end},
    {0x10001100, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_lazy_status, runtime_guest_lazy_status_end},
    {0x10001800, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_flag_rebuild, runtime_guest_flag_rebuild_end},
    {0x10002000, SR_ISA_THUMB, SR_DISPATCH_FUNCTION, runtime_guest_thumb, runtime_guest_thumb_end},
    {0x10003000, SR_ISA_ARM | SR_ISA_THUMB, SR_DISPATCH_TRAMPOLINE,
     runtime_guest_trampoline, runtime_guest_trampoline_end},
    {0x10004000, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_dispatch_caller, runtime_guest_dispatch_caller_end},
    {0x10005000, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_bad_return, runtime_guest_bad_return_end},
    {0x10005f00, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_fault_caller, runtime_guest_fault_caller_end},
    {0x10006000, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_fault, runtime_guest_fault_end},
    {0x10006040, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_alignment_fault, runtime_guest_alignment_fault_end},
    {0x10006080, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_undefined_fault, runtime_guest_undefined_fault_end},
    {0x100060c0, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_mapped_alignment_fault, runtime_guest_mapped_alignment_fault_end},
    {0x10007000, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_dispatch_miss, runtime_guest_dispatch_miss_end},
    {0x10008000, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_dispatch_mismatch, runtime_guest_dispatch_mismatch_end},
    {0x10009000, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_svc, runtime_guest_svc_end},
    {0x1000a000, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_resume_a, runtime_guest_resume_a_end},
    {0x1000b000, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_resume_b, runtime_guest_resume_b_end},
    {0x1000c000, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_eh_cross, runtime_guest_eh_cross_end},
    {0x1000d000, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_init1, runtime_guest_init1_end},
    {0x1000e000, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_init2, runtime_guest_init2_end},
    {0x1000f000, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_init3, runtime_guest_init3_end},
    {0x1000f800, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_cross_to_b, runtime_guest_cross_to_b_end},
    {0x1000f900, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_setjmp_owner, runtime_guest_setjmp_owner_end},
    {0x1000fa00, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_setjmp_middle, runtime_guest_setjmp_middle_end},
    {0x1000fb00, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_longjmp_caller, runtime_guest_longjmp_caller_end},
    {0x1000fc00, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_eh_boundary, runtime_guest_eh_boundary_end},
    {0x10011000, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_init4, runtime_guest_init4_end},
    {0x10012000, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_b_add, runtime_guest_b_add_end},
    {0x10013000, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_cross_to_a, runtime_guest_cross_to_a_end},
    {0x10014000, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_b_bad_return, runtime_guest_b_bad_return_end},
    {0x10015000, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_hostcall_caller, runtime_guest_hostcall_caller_end},
    {0x10015800, SR_ISA_ARM, SR_DISPATCH_TRAMPOLINE,
     runtime_guest_import_native, runtime_guest_import_native_end},
    {0x10015900, SR_ISA_ARM, SR_DISPATCH_LANDING,
     runtime_guest_import_landing, runtime_guest_import_landing_end},
    {0x10015a00, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_kuser_caller, runtime_guest_kuser_caller_end},
    {0x10015b00, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
     runtime_guest_kuser_counter, runtime_guest_kuser_counter_end},
};

static uint8_t image1[IMAGE_BYTES];
static uint8_t image2[IMAGE_BYTES];
/* image-two is sparse: two runs, stored back to back. */
static const struct sr_image_run image2_runs[] = {{0x100, 4}, {0x200, 4}};
static uint8_t image2_run_bytes[8];
static const uint8_t boundary_bytes[64] = {0x53, 0x52, 0x43, 0x33};
static struct sr_dispatch_entry dispatch_entries[sizeof(guest_definitions) /
                                                  sizeof(guest_definitions[0])];
static struct sr_host_map_entry host_map[sizeof(guest_definitions) /
                                         sizeof(guest_definitions[0])];
static struct sr_function_map_entry function_map[sizeof(guest_definitions) /
                                                  sizeof(guest_definitions[0])];
static struct sr_image_descriptor images[2];
static struct sr_runtime_tables tables;
static const char *const one_library[] = {"runtime-test.so"};
static const struct sr_guest_range one_ranges[] = {
    {SR_GUEST_BOUNDARY_LO, SR_GUEST_BOUNDARY_LO + SR_WINDOW_GRANULE},
    {IMAGE1_BASE, IMAGE2_BASE + IMAGE_BYTES},
};
static const char *const product_libraries[] = {"libMBExpMobile.so", "libfmodex.so"};
static const char *const mb_dependencies[] = {"libfmodex.so"};
static const struct sr_guest_range fmod_ranges[] = {
    {SR_GUEST_BOUNDARY_LO, SR_GUEST_BOUNDARY_LO + SR_WINDOW_GRANULE},
    {IMAGE1_BASE, IMAGE1_BASE + IMAGE_BYTES},
};
static const struct sr_guest_range mb_ranges[] = {
    {IMAGE2_BASE, IMAGE2_BASE + IMAGE_BYTES},
};
static struct sr_dispatch_entry fmod_dispatch[sizeof(guest_definitions) /
                                               sizeof(guest_definitions[0])];
static struct sr_dispatch_entry mb_dispatch[sizeof(guest_definitions) /
                                             sizeof(guest_definitions[0])];
static struct sr_host_map_entry fmod_host_map[sizeof(guest_definitions) /
                                              sizeof(guest_definitions[0])];
static struct sr_host_map_entry mb_host_map[sizeof(guest_definitions) /
                                            sizeof(guest_definitions[0])];
static struct sr_function_map_entry fmod_function_map[sizeof(guest_definitions) /
                                                       sizeof(guest_definitions[0])];
static struct sr_function_map_entry mb_function_map[sizeof(guest_definitions) /
                                                     sizeof(guest_definitions[0])];
static struct sr_runtime_tables fmod_tables;
static struct sr_runtime_tables mb_tables;

static void store_u32(uint8_t *bytes, uint32_t offset, uint32_t value) {
    memcpy(bytes + offset, &value, sizeof(value));
}

/* Independent fixture encoder: one checkpoint per existing flat range.
 * The Python delivery tests cover compressed multi-entry checkpoints. */
static int install_compact_test_map(void) {
    const uint32_t count=tables.host_map_count;
    uint32_t at=32U+24U*count;
    CHECK(at<sizeof(compact_map_bytes));
    for (uint32_t i=0;i<count;++i) {
        const struct sr_host_map_entry *e=&tables.host_map[i];
        uint32_t token=(e->host_size/4U)<<1U;
        CHECK(e->host_size%4U==0 && token);
        const uint32_t begin=at;
        do {
            CHECK(at<sizeof(compact_map_bytes));
            compact_map_bytes[at++]=(uint8_t)((token&127U)|(token>=128U?128U:0U));
            token>>=7U;
        } while (token);
        struct sr_pc_map_block block={e->host_offset,e->host_offset+(int32_t)e->host_size,
            e->guest_pc,begin,at-begin,1,e->isa,0};
        memcpy(compact_map_bytes+32U+24U*i,&block,sizeof(block));
    }
    const struct sr_pc_map_header header={UINT32_C(0x4d485253),1,count,count,at,32,{0,0}};
    memcpy(compact_map_bytes,&header,sizeof(header));
    tables.host_map=(const void *)compact_map_bytes;
    tables.host_map_format=SR_HOST_MAP_COMPACT;
    return 0;
}

static int configure_runtime(bool initializers, bool readonly_image) {
    memset(image1, 0, sizeof(image1));
    memset(image2, 0, sizeof(image2));
    memset(dispatch_entries, 0, sizeof(dispatch_entries));
    memset(host_map, 0, sizeof(host_map));
    memset(function_map, 0, sizeof(function_map));
    memset(images, 0, sizeof(images));
    memset(&tables, 0, sizeof(tables));
    const intptr_t anchor = (intptr_t)runtime_guest_text_begin;
    for (uint32_t index = 0; index < sizeof(guest_definitions) / sizeof(guest_definitions[0]);
         ++index) {
        const struct guest_definition *definition = &guest_definitions[index];
        const intptr_t offset = (intptr_t)definition->start - anchor;
        const uintptr_t size = (uintptr_t)(definition->end - definition->start);
        if (offset < INT32_MIN || offset > INT32_MAX || size == 0 || size > UINT32_MAX) return 1;
        dispatch_entries[index] = (struct sr_dispatch_entry){
            .guest = definition->guest,
            .isa_mask = definition->isa,
            .kind = definition->kind,
            .host_offset = (int32_t)offset,
        };
        host_map[index] = (struct sr_host_map_entry){
            .host_offset = (int32_t)offset,
            .host_size = (uint32_t)size,
            .guest_pc = definition->guest,
            .isa = definition->isa == SR_ISA_THUMB ? 2 : 1,
            .guest_size = 4,
        };
        function_map[index] = (struct sr_function_map_entry){
            .host_offset = (int32_t)offset,
            .host_size = (uint32_t)size,
            .guest_entry = definition->guest,
        };
        if (index != 0 && host_map[index - 1].host_offset >= host_map[index].host_offset) return 1;
    }
    if (initializers) {
        store_u32(image1, 0x100, 0);
        store_u32(image1, 0x104, 0x1000e000);
        store_u32(image1, 0x108, UINT32_MAX);
        store_u32(image1, 0x10c, 0x1000f000);
        store_u32(image2, 0x100, 0x10011000);
    }
    store_u32(image2, 0x200, 0x5352494dU);
    memcpy(image2_run_bytes, image2 + 0x100, 4);
    memcpy(image2_run_bytes + 4, image2 + 0x200, 4);
    images[0] = (struct sr_image_descriptor){
        .name = "image-one",
        .bytes = image1,
        .byte_count = sizeof(image1),
        .guest_base = IMAGE1_BASE,
        .span = IMAGE_BYTES,
        .init_function = initializers ? 0x1000d000 : 0,
        .init_array = initializers ? IMAGE1_BASE + 0x100 : 0,
        .init_array_count = initializers ? 4 : 0,
        .readonly_low = readonly_image ? IMAGE1_BASE : 0,
        .readonly_high = readonly_image ? IMAGE1_BASE + IMAGE_BYTES : 0,
    };
    images[1] = (struct sr_image_descriptor){
        .name = "image-two",
        .bytes = image2_run_bytes,
        .byte_count = sizeof(image2_run_bytes),
        .runs = image2_runs,
        .run_count = 2,
        .guest_base = IMAGE2_BASE,
        .span = IMAGE_BYTES,
        .init_array = initializers ? IMAGE2_BASE + 0x100 : 0,
        .init_array_count = initializers ? 1 : 0,
    };
    tables = (struct sr_runtime_tables){
        .abi_version = SR_RUNTIME_ABI_VERSION,
        .library_name = one_library[0],
        .build_id = "sr-c6-runtime-test",
        .expected_library_count = 1,
        .expected_libraries = one_library,
        .guest_range_count = sizeof(one_ranges) / sizeof(one_ranges[0]),
        .guest_ranges = one_ranges,
        .image_count = 2,
        .images = images,
        .boundary_bytes = boundary_bytes,
        .boundary_guest_base = SR_GUEST_BOUNDARY_LO,
        .boundary_size = sizeof(boundary_bytes),
        .dispatch_count = sizeof(dispatch_entries) / sizeof(dispatch_entries[0]),
        .dispatch = dispatch_entries,
        .host_map = host_map,
        .host_map_count = sizeof(host_map) / sizeof(host_map[0]),
        .function_map = function_map,
        .function_map_count = sizeof(function_map) / sizeof(function_map[0]),
        .translated_text_offset = 0,
        .translated_text_size = (uint32_t)(runtime_guest_text_end - runtime_guest_text_begin),
        .host_anchor = runtime_guest_text_begin,
        .contract_id = "sr-c3-test-v1",
    };
    return 0;
}

static int setup_runtime(bool signals, bool initializers, bool readonly_image) {
    (void)signals;
    if (configure_runtime(initializers, readonly_image) != 0) return 1;
    sr_log_set_level(SR_LOG_ERROR);
    if (compact_map_test && install_compact_test_map()!=0) return 1;
    return sr_rt_register(&tables);
}

static int configure_two_libraries(bool reverse_registration, bool build_mismatch) {
    if (configure_runtime(true, false) != 0) return 1;
    const intptr_t fmod_anchor = (intptr_t)runtime_guest_text_begin;
    const intptr_t mb_anchor = (intptr_t)runtime_guest_library_b_begin;
    uint32_t fmod_count = 0;
    uint32_t mb_count = 0;
    for (uint32_t index = 0; index < sizeof(guest_definitions) / sizeof(guest_definitions[0]);
         ++index) {
        const struct guest_definition *definition = &guest_definitions[index];
        const bool is_mb = definition->guest >= IMAGE2_BASE;
        struct sr_dispatch_entry *dispatch = is_mb ? &mb_dispatch[mb_count] :
                                                     &fmod_dispatch[fmod_count];
        struct sr_host_map_entry *map = is_mb ? &mb_host_map[mb_count] :
                                               &fmod_host_map[fmod_count];
        struct sr_function_map_entry *function = is_mb ? &mb_function_map[mb_count] :
                                                         &fmod_function_map[fmod_count];
        const intptr_t anchor = is_mb ? mb_anchor : fmod_anchor;
        const intptr_t offset = (intptr_t)definition->start - anchor;
        *dispatch = dispatch_entries[index];
        dispatch->host_offset = (int32_t)offset;
        *map = host_map[index];
        map->host_offset = (int32_t)offset;
        *function = function_map[index];
        function->host_offset = (int32_t)offset;
        if (is_mb) ++mb_count;
        else ++fmod_count;
    }
    fmod_tables = (struct sr_runtime_tables){
        .abi_version = SR_RUNTIME_ABI_VERSION,
        .library_name = "libfmodex.so",
        .build_id = "sr-c6-two-library",
        .expected_library_count = 2,
        .expected_libraries = product_libraries,
        .guest_range_count = sizeof(fmod_ranges) / sizeof(fmod_ranges[0]),
        .guest_ranges = fmod_ranges,
        .image_count = 1,
        .images = &images[0],
        .boundary_bytes = boundary_bytes,
        .boundary_guest_base = SR_GUEST_BOUNDARY_LO,
        .boundary_size = sizeof(boundary_bytes),
        .dispatch_count = fmod_count,
        .dispatch = fmod_dispatch,
        .host_map = fmod_host_map,
        .host_map_count = fmod_count,
        .function_map = fmod_function_map,
        .function_map_count = fmod_count,
        .translated_text_offset = 0,
        .translated_text_size = (uint32_t)(runtime_guest_library_b_begin -
                                           runtime_guest_text_begin),
        .host_anchor = runtime_guest_text_begin,
        .contract_id = "sr-c6-test-v2",
    };
    mb_tables = (struct sr_runtime_tables){
        .abi_version = SR_RUNTIME_ABI_VERSION,
        .library_name = "libMBExpMobile.so",
        .build_id = "sr-c6-two-library",
        .expected_library_count = 2,
        .expected_libraries = product_libraries,
        .dependency_count = 1,
        .dependencies = mb_dependencies,
        .guest_range_count = sizeof(mb_ranges) / sizeof(mb_ranges[0]),
        .guest_ranges = mb_ranges,
        .image_count = 1,
        .images = &images[1],
        .dispatch_count = mb_count,
        .dispatch = mb_dispatch,
        .host_map = mb_host_map,
        .host_map_count = mb_count,
        .function_map = mb_function_map,
        .function_map_count = mb_count,
        .translated_text_offset = 0,
        .translated_text_size = (uint32_t)(runtime_guest_text_end -
                                           runtime_guest_library_b_begin),
        .host_anchor = runtime_guest_library_b_begin,
        .contract_id = "sr-c6-test-v2",
    };
    if (build_mismatch) mb_tables.build_id = "sr-c6-wrong-build";
    sr_log_set_level(SR_LOG_ERROR);
    if (reverse_registration) {
        if (sr_rt_register(&mb_tables) != 0) return 1;
        if (sr_rt_enter(&mb_tables) != EAGAIN) return 1;
        return sr_rt_register(&fmod_tables);
    }
    if (sr_rt_register(&fmod_tables) != 0) return 1;
    return sr_rt_register(&mb_tables);
}

static int initialize_configured(bool signals) {
    (void)signals;
    sr_log_set_level(SR_LOG_ERROR);
    if (compact_map_test && install_compact_test_map()!=0) return 1;
    return sr_rt_register(&tables);
}

static int call_guest(uint32_t target, uint32_t first, uint32_t second, uint32_t *result) {
    struct sr_guest_call call = {.target = target, .arguments = {first, second, 0, 0}};
    const int status = sr_call_guest(&call);
    if (result != NULL) *result = call.result[0];
    return status;
}

static int test_window(void) {
    CHECK(configure_runtime(false, true) == 0);
    struct sr_runtime_tables invalid = tables;
    invalid.dispatch_count = 1;
    struct sr_dispatch_entry bad = dispatch_entries[0];
    bad.guest |= 1U;
    invalid.dispatch = &bad;
    CHECK(sr_validate_tables(&invalid) == EINVAL);
    struct sr_dispatch_entry trampoline = dispatch_entries[2];
    trampoline.kind = SR_DISPATCH_TRAMPOLINE;
    trampoline.host_offset = (int32_t)((intptr_t)&sr_validate_tables -
                                       (intptr_t)tables.host_anchor);
    invalid = tables;
    invalid.dispatch_count = 1;
    invalid.dispatch = &trampoline;
    CHECK(sr_validate_tables(&invalid) == 0);
    trampoline.kind = SR_DISPATCH_FUNCTION;
    CHECK(sr_validate_tables(&invalid) == EINVAL);
    CHECK(setup_runtime(false, false, true) == 0);
    CHECK(((uintptr_t)sr_window_base() & (SR_WINDOW_GRANULE - 1U)) == 0);
    CHECK(sr_guest_base("image-one") == IMAGE1_BASE);
    CHECK(sr_guest_base("missing") == 0);
    CHECK(*(uint8_t *)sr_guest_pointer(IMAGE1_BASE) == image1[0]);
    CHECK(*(uint32_t *)sr_guest_pointer(IMAGE2_BASE + 0x200) == 0x5352494dU);
    CHECK(*(uint32_t *)sr_guest_pointer(IMAGE2_BASE + 0x1fc) == 0);
    CHECK(*(uint32_t *)sr_guest_pointer(IMAGE2_BASE + 0x204) == 0);
    {
        struct sr_image_descriptor sparse = images[1];
        struct sr_image_run runs[2] = {{0x200, 4}, {0x100, 4}};
        CHECK(sr_image_runs_valid(&sparse));
        sparse.runs = runs;                      /* out of order */
        CHECK(!sr_image_runs_valid(&sparse));
        runs[0] = (struct sr_image_run){0x100, 4};
        runs[1] = (struct sr_image_run){0x102, 4};  /* overlapping */
        CHECK(!sr_image_runs_valid(&sparse));
        runs[1] = (struct sr_image_run){IMAGE_BYTES - 2, 4};  /* past span */
        CHECK(!sr_image_runs_valid(&sparse));
        runs[1] = (struct sr_image_run){0x200, 2};  /* sizes differ from byte_count */
        CHECK(!sr_image_runs_valid(&sparse));
        sparse.run_count = 0;                    /* runs without a count */
        CHECK(!sr_image_runs_valid(&sparse));
    }
    CHECK(*(uint8_t *)sr_guest_pointer(SR_GUEST_BOUNDARY_LO) == boundary_bytes[0]);
    CHECK(sr_window_readable(IMAGE1_BASE, IMAGE_BYTES));
    CHECK(!sr_window_writable(IMAGE1_BASE, IMAGE_BYTES));
    CHECK(sr_window_commit(SR_GUEST_STAGING_LO, SR_GUEST_STAGING_LO + SR_WINDOW_GRANULE,
                           SR_PROT_READ_WRITE) == 0);
    CHECK(sr_window_writable(SR_GUEST_STAGING_LO, SR_WINDOW_GRANULE));
    memset(sr_guest_pointer(SR_GUEST_STAGING_LO), 0xa5, SR_WINDOW_GRANULE);
    CHECK(sr_window_release(SR_GUEST_STAGING_LO,
                            SR_GUEST_STAGING_LO + SR_WINDOW_GRANULE) == 0);
    CHECK(!sr_window_readable(SR_GUEST_STAGING_LO, 1));
    CHECK(sr_window_commit(0, SR_WINDOW_GRANULE, SR_PROT_READ_WRITE) == EINVAL);
    CHECK(sr_window_commit(SR_GUEST_STAGING_LO + 1,
                           SR_GUEST_STAGING_LO + SR_WINDOW_GRANULE, SR_PROT_READ) == EINVAL);
    CHECK(sr_window_commit(SR_GUEST_HEAP_HI, SR_GUEST_HEAP_HI + SR_WINDOW_GRANULE,
                           SR_PROT_READ) == EINVAL);
    return 0;
}

static int test_heap_basic(void) {
    CHECK(setup_runtime(false, false, false) == 0);
    uint32_t zero1 = sr_heap_malloc(0);
    uint32_t zero2 = sr_heap_malloc(0);
    CHECK(zero1 != 0 && zero2 != 0 && zero1 != zero2);
    CHECK((zero1 & 15U) == 0 && zero1 >= SR_GUEST_HEAP_LO && zero1 < SR_GUEST_HEAP_HI);
    CHECK(sr_heap_usable_size(zero1) >= 16);
    uint32_t cleared = sr_heap_calloc(17, 31);
    CHECK(cleared != 0);
    const uint32_t cleared_size = sr_heap_usable_size(cleared);
    for (uint32_t index = 0; index < cleared_size; ++index) {
        CHECK(((uint8_t *)sr_guest_pointer(cleared))[index] == 0);
    }
    errno = 0;
    CHECK(sr_heap_calloc(UINT64_MAX, 2) == 0 && errno == ENOMEM);
    uint32_t value = sr_heap_malloc(100);
    CHECK(value != 0);
    memset(sr_guest_pointer(value), 0x5a, 100);
    uint32_t grown = sr_heap_realloc(value, 12000);
    CHECK(grown != 0);
    for (uint32_t index = 0; index < 100; ++index) {
        CHECK(((uint8_t *)sr_guest_pointer(grown))[index] == 0x5a);
    }
    const uint32_t before_shrink = grown;
    const uint32_t usable = sr_heap_usable_size(grown);
    grown = sr_heap_realloc(grown, usable / 2 + 1U);
    CHECK(grown == before_shrink);
    CHECK(sr_heap_realloc(grown, 0) == 0);
    uint32_t aligned = sr_heap_memalign(3000, 1000);
    CHECK(aligned != 0 && (aligned & 4095U) == 0);
    uint32_t page_aligned = sr_heap_memalign(65536, 1000000);
    CHECK(page_aligned != 0 && (page_aligned & 65535U) == 0);
    uint32_t result = 0xfeedface;
    CHECK(sr_heap_posix_memalign(&result, 0, 10) == EINVAL && result == 0xfeedface);
    CHECK(sr_heap_posix_memalign(&result, 3, 10) == EINVAL && result == 0xfeedface);
    CHECK(sr_heap_posix_memalign(&result, 2, 10) == EINVAL && result == 0xfeedface);
    CHECK(sr_heap_posix_memalign(&result, 4096, 123) == 0 && (result & 4095U) == 0);
    struct sr_heap_validation validation;
    CHECK(sr_heap_validate(&validation) == 0 && validation.failure == 0);
    sr_heap_free(zero1);
    sr_heap_free(zero2);
    sr_heap_free(cleared);
    sr_heap_free(aligned);
    sr_heap_free(page_aligned);
    sr_heap_free(result);
    struct sr_heap_stats stats;
    sr_heap_get_stats(&stats);
    CHECK(stats.live_allocations == 0);
    CHECK(sr_heap_validate(&validation) == 0);
    return 0;
}

struct stress_allocation {
    uint32_t address;
    uint32_t usable;
    uint8_t pattern;
};

struct registry_check {
    const struct stress_allocation *allocations;
    uint32_t capacity;
    uint32_t count;
    uint8_t *seen;
    int failure;
};

static void registry_visit(uint32_t address, uint32_t usable, void *opaque) {
    struct registry_check *check = opaque;
    for (uint32_t index = 0; index < check->capacity; ++index) {
        if (check->allocations[index].address == address) {
            if (check->allocations[index].usable != usable || check->seen[index]) check->failure = 1;
            check->seen[index] = 1;
            ++check->count;
            return;
        }
    }
    check->failure = 1;
}

static uint32_t random_next(uint32_t *state) {
    uint32_t value = *state;
    value ^= value << 13;
    value ^= value >> 17;
    value ^= value << 5;
    *state = value;
    return value;
}

static int verify_pattern(const struct stress_allocation *allocation, uint32_t limit) {
    const uint8_t *bytes = sr_guest_pointer(allocation->address);
    if (limit > allocation->usable) limit = allocation->usable;
    for (uint32_t index = 0; index < limit; ++index) {
        if (bytes[index] != allocation->pattern) return 1;
    }
    return 0;
}

static int validate_registry(struct stress_allocation *allocations, uint32_t capacity) {
    uint8_t seen[256] = {0};
    if (capacity > sizeof(seen)) return 1;
    struct registry_check check = {allocations, capacity, 0, seen, 0};
    uint32_t expected = 0;
    for (uint32_t index = 0; index < capacity; ++index) expected += allocations[index].address != 0;
    sr_heap_for_each(registry_visit, &check);
    if (check.failure || check.count != expected) return 1;
    for (uint32_t index = 0; index < capacity; ++index) {
        if ((allocations[index].address != 0) != (seen[index] != 0)) return 1;
    }
    return 0;
}

static uint32_t stress_size(uint32_t *random) {
    const uint32_t bucket = random_next(random) % 100U;
    if (bucket < 70) return random_next(random) % 8192U + 1U;
    if (bucket < 95) return random_next(random) % (256U * 1024U) + 1U;
    return random_next(random) % (512U * 1024U) + 1U;
}

static int test_heap_stress(void) {
    CHECK(setup_runtime(false, false, false) == 0);
    struct stress_allocation allocations[256] = {{0}};
    uint32_t random = 0x51a7c3d9U;
    uint32_t large = sr_heap_malloc(8U * 1024U * 1024U);
    CHECK(large != 0);
    memset(sr_guest_pointer(large), 0x9d, 8U * 1024U * 1024U);
    sr_heap_free(large);
    for (uint32_t operation = 1; operation <= 200000; ++operation) {
        const uint32_t slot = random_next(&random) % 256U;
        struct stress_allocation *allocation = &allocations[slot];
        if (allocation->address == 0) {
            const uint32_t size = stress_size(&random);
            const uint32_t selector = random_next(&random) % 4U;
            uint32_t address;
            if (selector == 0) address = sr_heap_calloc(1, size);
            else if (selector == 1) address = sr_heap_memalign(1U << (4U + random_next(&random) % 9U), size);
            else address = sr_heap_malloc(size);
            CHECK(address != 0);
            allocation->address = address;
            allocation->usable = sr_heap_usable_size(address);
            allocation->pattern = (uint8_t)(random_next(&random) | 1U);
            memset(sr_guest_pointer(address), allocation->pattern, allocation->usable);
        } else if ((random_next(&random) & 1U) == 0) {
            CHECK(verify_pattern(allocation, allocation->usable) == 0);
            sr_heap_free(allocation->address);
            memset(allocation, 0, sizeof(*allocation));
        } else {
            CHECK(verify_pattern(allocation, allocation->usable) == 0);
            const uint32_t size = stress_size(&random);
            const uint32_t preserved = size < allocation->usable ? size : allocation->usable;
            const uint32_t address = sr_heap_realloc(allocation->address, size);
            CHECK(address != 0);
            allocation->address = address;
            CHECK(verify_pattern(allocation, preserved) == 0);
            allocation->usable = sr_heap_usable_size(address);
            allocation->pattern = (uint8_t)(random_next(&random) | 1U);
            memset(sr_guest_pointer(address), allocation->pattern, allocation->usable);
        }
        if (operation % 5000U == 0) {
            struct sr_heap_validation validation;
            CHECK(sr_heap_validate(&validation) == 0);
            CHECK(validate_registry(allocations, 256) == 0);
        }
    }
    for (uint32_t index = 0; index < 256; ++index) {
        if (allocations[index].address != 0) {
            CHECK(verify_pattern(&allocations[index], allocations[index].usable) == 0);
            sr_heap_free(allocations[index].address);
        }
    }
    struct sr_heap_stats stats;
    struct sr_heap_validation validation;
    sr_heap_get_stats(&stats);
    CHECK(stats.live_allocations == 0);
    CHECK(sr_heap_validate(&validation) == 0);
    return 0;
}

static _Atomic int threaded_heap_failure;

static void *heap_thread(void *opaque) {
    uint32_t random = (uint32_t)(uintptr_t)opaque * UINT32_C(0x9e3779b9) + 1U;
    struct stress_allocation allocations[32] = {{0}};
    for (uint32_t operation = 0; operation < 25000; ++operation) {
        struct stress_allocation *allocation = &allocations[random_next(&random) % 32U];
        if (allocation->address == 0) {
            const uint32_t size = random_next(&random) % 8192U + 1U;
            allocation->address = sr_heap_malloc(size);
            if (allocation->address == 0) { atomic_store(&threaded_heap_failure, 1); break; }
            allocation->usable = sr_heap_usable_size(allocation->address);
            allocation->pattern = (uint8_t)(random_next(&random) | 1U);
            memset(sr_guest_pointer(allocation->address), allocation->pattern, allocation->usable);
        } else {
            if (verify_pattern(allocation, allocation->usable) != 0) {
                atomic_store(&threaded_heap_failure, 1);
                break;
            }
            sr_heap_free(allocation->address);
            memset(allocation, 0, sizeof(*allocation));
        }
    }
    for (uint32_t index = 0; index < 32; ++index) {
        if (allocations[index].address != 0) sr_heap_free(allocations[index].address);
    }
    return NULL;
}

static int test_heap_threads(void) {
    CHECK(setup_runtime(false, false, false) == 0);
    pthread_t threads[8];
    for (uintptr_t index = 0; index < 8; ++index) {
        CHECK(pthread_create(&threads[index], NULL, heap_thread, (void *)(index + 1U)) == 0);
    }
    for (uint32_t index = 0; index < 8; ++index) CHECK(pthread_join(threads[index], NULL) == 0);
    CHECK(atomic_load(&threaded_heap_failure) == 0);
    struct sr_heap_stats stats;
    struct sr_heap_validation validation;
    sr_heap_get_stats(&stats);
    CHECK(stats.live_allocations == 0);
    CHECK(sr_heap_validate(&validation) == 0);
    return 0;
}

struct context_result {
    pthread_barrier_t *barrier;
    uint32_t ordinal;
    uint32_t guard;
    uint32_t low;
    uint32_t high;
    uint32_t tls;
    uint64_t errno_slot;
    uint32_t fpscr;
    int failure;
};

static void *context_thread(void *opaque) {
    struct context_result *result = opaque;
    struct sr_thread_context *context = sr_thread_context_current();
    if (context == NULL) result->failure = 1;
    else {
        result->ordinal = context->thread_ordinal;
        result->guard = context->guard_low;
        result->low = context->stack_low;
        result->high = context->stack_high;
        result->tls = (uint32_t)context->tpidruro;
        result->errno_slot = context->errno_slot_address;
        result->fpscr = context->fpscr_image;
    }
    pthread_barrier_wait(result->barrier);
    pthread_barrier_wait(result->barrier);
    return NULL;
}

static int test_contexts(void) {
    CHECK(setup_runtime(false, false, false) == 0);
    pthread_barrier_t barrier;
    CHECK(pthread_barrier_init(&barrier, NULL, 9) == 0);
    pthread_t threads[8];
    struct context_result results[8] = {{0}};
    for (uint32_t index = 0; index < 8; ++index) {
        results[index].barrier = &barrier;
        CHECK(pthread_create(&threads[index], NULL, context_thread, &results[index]) == 0);
    }
    pthread_barrier_wait(&barrier);
    CHECK(sr_thread_context_live_count() == 8);
    CHECK(sr_thread_validate() == 0);
    for (uint32_t index = 0; index < 8; ++index) {
        CHECK(!results[index].failure);
        CHECK(results[index].guard + SR_WINDOW_GRANULE == results[index].low);
        CHECK(!sr_window_readable(results[index].guard, SR_WINDOW_GRANULE));
        CHECK(sr_window_writable(results[index].low, results[index].high - results[index].low));
        CHECK(results[index].tls == results[index].high);
        CHECK(results[index].errno_slot == (uint64_t)results[index].tls + 8U);
        CHECK(results[index].fpscr == SR_INITIAL_FPSCR);
        uint32_t self = 0;
        CHECK(sr_guest_read_u32(results[index].tls, &self) && self == results[index].tls);
        for (uint32_t other = 0; other < index; ++other) {
            CHECK(results[index].ordinal != results[other].ordinal);
            CHECK(results[index].guard != results[other].guard);
        }
    }
    pthread_barrier_wait(&barrier);
    for (uint32_t index = 0; index < 8; ++index) CHECK(pthread_join(threads[index], NULL) == 0);
    CHECK(sr_thread_context_live_count() == 0);
    struct sr_thread_context *explicit = sr_thread_context_create(256U * 1024U);
    CHECK(explicit != NULL && explicit->stack_granules == 4);
    sr_thread_context_release(explicit);
    CHECK(sr_thread_context_live_count() == 0);
    explicit = sr_thread_context_create(8U * 1024U * 1024U + SR_GUEST_TLS_BYTES);
    CHECK(explicit != NULL && explicit->stack_high - explicit->stack_low >= 8U * 1024U * 1024U);
    CHECK(!sr_window_readable(explicit->guard_low, SR_WINDOW_GRANULE));
    CHECK(sr_thread_validate() == 0);
    sr_thread_context_release(explicit);
    CHECK(sr_thread_context_live_count() == 0);
    pthread_barrier_destroy(&barrier);
    return 0;
}

static int test_dispatch(void) {
    CHECK(setup_runtime(false, false, false) == 0);
    uint32_t result = 0;
    CHECK(call_guest(0x10001000, 7, 11, &result) == SR_CALL_OK && result == 18);
    CHECK(call_guest(0x10002001, 0xf0, 0x5a, &result) == SR_CALL_OK && result == 0xaa);
    CHECK(call_guest(0x10002000, 0, 0, NULL) == SR_CALL_ISA_MISMATCH);
    CHECK(call_guest(0x12340000, 0, 0, NULL) == SR_CALL_INDIRECT_MISS);
    CHECK(call_guest(0x10003000, 13, 0, &result) == SR_CALL_OK && result == 20);
    CHECK(call_guest(0x10003001, 29, 0, &result) == SR_CALL_OK && result == 36);
    CHECK(sr_rt_guest_entry(0x10003000) == NULL); // callable import is not hookable
    CHECK(call_guest(0x10003004, 0, 0, NULL) == SR_CALL_INDIRECT_MISS);
    const uint32_t stack_arguments[]={5,6};
    struct sr_guest_call import_call={.target=0x10015800,.arguments={1,2,3,4},
        .stack_argument_count=2,.stack_arguments=stack_arguments};
    CHECK(sr_call_guest(&import_call)==SR_CALL_OK);
    CHECK(import_call.result[0]==21 && import_call.result[1]==0x5678);
    CHECK(call_guest(0x10015801,0,0,NULL)==SR_CALL_ISA_MISMATCH);
    CHECK(sr_guest_to_host(0x10015900)!=NULL); // lookup-only landing is never callable
    CHECK(call_guest(0x10015900,0,0,NULL)==SR_CALL_INDIRECT_MISS);
    CHECK(call_guest(0x10004000, 5, 0, &result) == SR_CALL_OK && result == 12);
    CHECK(call_guest(0x10004000, 9, 0, &result) == SR_CALL_OK && result == 16);
    /* Bound targets keep their results; rejected ones are never bound. */
    CHECK(sr_call_cached(0x10001000) == (uintptr_t)runtime_guest_arm);
    CHECK(call_guest(0x10001000, 1, 2, &result) == SR_CALL_OK && result == 3);
    CHECK(call_guest(0x10002001, 0x0f, 0xf0, &result) == SR_CALL_OK && result == 0xff);
    CHECK(sr_call_cached(0x10002000) == 0);
    CHECK(call_guest(0x10002000, 0, 0, NULL) == SR_CALL_ISA_MISMATCH);
    CHECK(sr_call_cached(0x10015900) == 0);
    CHECK(call_guest(0x10015900,0,0,NULL)==SR_CALL_INDIRECT_MISS);
    const uint32_t target = 0x10003000;
    const uint32_t cache_index = ((target >> 1) ^ (target >> 13)) & SR_DISPATCH_CACHE_MASK;
    const struct sr_dispatch_cache_record *cached =
        (const struct sr_dispatch_cache_record *)atomic_load(&sr_dispatch_cache[cache_index]);
    CHECK(cached != NULL && cached->guest == target);
    CHECK(cached->host == (uintptr_t)sr_guest_to_host(target));
    CHECK(sr_guest_to_host(0x10001000) == (void *)runtime_guest_arm);
    CHECK(sr_guest_to_host(0x10002000) == NULL);
    CHECK(sr_guest_to_host(0x10002001) == (void *)runtime_guest_thumb);
    CHECK(sr_guest_to_host(0x10003000) != NULL && sr_guest_to_host(0x10003001) != NULL);
    CHECK(sr_guest_to_host(0xdead0000) == NULL);
    CHECK(sr_host_to_guest(runtime_guest_arm + 4) == 0x10001000);
    CHECK(sr_host_to_guest((const void *)main) == 0);
    uint32_t adapter=sr_rt_register_hostcall((void (*)(void))runtime_guest_trampoline);
    CHECK(adapter!=0 && (adapter&3)==0);
    CHECK(sr_rt_register_hostcall((void (*)(void))runtime_guest_trampoline)==adapter);
    CHECK(sr_rt_register_hostcall(NULL)==0);
    CHECK(sr_guest_to_host(adapter)==(void *)runtime_guest_trampoline);
    CHECK(sr_guest_to_host(adapter|1)==NULL);
    CHECK(sr_rt_guest_entry(adapter)==NULL);
    CHECK(call_guest(adapter,1,2,NULL)==SR_CALL_INDIRECT_MISS);
    CHECK(call_guest(0x10015000,adapter,12,&result)==SR_CALL_OK && result==19);
    CHECK(call_guest(0x10015000,adapter,30,&result)==SR_CALL_OK && result==37);
    /* Library-stub probes (sr_stubs.S): ARM and Thumb forms of one target
       share a cache slot, so alternating them replaces the slot each time and
       a stale record of the other form must never be taken as a hit. */
    for (int round = 0; round < 3; ++round) {
        CHECK(call_guest(0x10015000,0x10003001,round,&result)==SR_CALL_OK && result==(uint32_t)round+7);
        CHECK(call_guest(0x10015000,0x10003000,round,&result)==SR_CALL_OK && result==(uint32_t)round+7);
    }
#ifdef SR_DISPATCH_PROFILE
    sr_rt_dispatch_profile_dump();
#endif
    return 0;
}

#ifdef SR_VARIANTS_TEST
extern unsigned long sr_variants_test_hwcap;

static int flag_rebuild_grid(uint32_t results[64][2]) {
    static const uint32_t operands[4][2] = {{0, 0}, {1, 1}, {0x80000000U, 0x80000000U}, {1, 2}};
    for (uint32_t nzcv = 0; nzcv < 16; ++nzcv) {
        for (uint32_t pair = 0; pair < 4; ++pair) {
            struct sr_guest_call call = {.target = 0x10001800,
                .arguments = {operands[pair][0], operands[pair][1], nzcv, 0}};
            CHECK(sr_call_guest(&call) == SR_CALL_OK);
            results[nzcv * 4 + pair][0] = call.result[0];
            results[nzcv * 4 + pair][1] = call.result[1];
        }
    }
    return 0;
}

/* sr_variants.c: binding words, all-or-nothing rejection, the HWCAP gate,
   identity tables, and the edited code's results (FlagM rule R1). */
static int test_feature_variants(void) {
    CHECK(setup_runtime(false, false, false) == 0);
    uint8_t *window = (uint8_t *)runtime_guest_flag_window;
    const uint32_t offset = (uint32_t)(window - runtime_guest_text_begin);
    uint32_t baseline[3];
    memcpy(baseline, window, sizeof(baseline));
    CHECK(baseline[0] == 0xd53b420dU && baseline[1] == 0xb34075cdU && baseline[2] == 0xd51b420dU);
    uint32_t before[64][2], after[64][2];
    CHECK(flag_rebuild_grid(before) == 0);
    for (uint32_t row = 0; row < 64; ++row) CHECK(before[row][0] == before[row][1]);
    const struct sr_fv_edit r1 = {.offset = offset, .words = 3,
        .expected = {baseline[0], baseline[1], baseline[2]},
        .variant = {0xba0e05c3U /* rmif x14, #28, #3 */, 0xd53b420dU, 0xd503201fU}};
    struct sr_fv_edit other = {.offset = (uint32_t)(runtime_guest_arm + 4 - runtime_guest_text_begin),
                               .words = 1, .variant = {0xd503201fU}};
    memcpy(other.expected, runtime_guest_arm + 4, 4);
    const uint32_t size = tables.translated_text_size;
    uint32_t applied = 0;
    size_t pages = 0;
    const char *reason;

    sr_variants_test_hwcap = 0;
    struct sr_fv_table table = {SR_FV_ABI, SR_FV_FEATURE_FLAGM, size, 1, &r1};
    reason = sr_variants_apply_table(&tables, &table, &applied, &pages);
    CHECK(reason != NULL && strcmp(reason, "CPU lacks FlagM") == 0 && applied == 0);
    sr_variants_test_hwcap = 1UL << 27;
    table.text_size = size + 4;
    reason = sr_variants_apply_table(&tables, &table, &applied, &pages);
    CHECK(reason != NULL && strcmp(reason, "text size differs") == 0);
    table.text_size = size;
    /* One stale word anywhere rejects every edit. */
    struct sr_fv_edit two[2] = {other, r1};
    two[0].expected[0] ^= 1U;
    table.edits = two;
    table.edit_count = 2;
    reason = sr_variants_apply_table(&tables, &table, &applied, &pages);
    CHECK(reason != NULL && strcmp(reason, "expected words differ") == 0 && applied == 0);
    CHECK(memcmp(window, baseline, sizeof(baseline)) == 0);
    two[0] = r1;
    reason = sr_variants_apply_table(&tables, &table, &applied, &pages);
    CHECK(reason != NULL && strcmp(reason, "edit outside text or unordered") == 0);
    struct sr_fv_edit outside = r1;
    outside.offset = size - 8;
    table.edits = &outside;
    table.edit_count = 1;
    reason = sr_variants_apply_table(&tables, &table, &applied, &pages);
    CHECK(reason != NULL && strcmp(reason, "edit outside text or unordered") == 0);
    table.feature = 7;
    table.edits = &r1;
    reason = sr_variants_apply_table(&tables, &table, &applied, &pages);
    CHECK(reason != NULL && strcmp(reason, "unknown feature") == 0);

    /* Identity: the full write path without a FlagM CPU, words unchanged. */
    sr_variants_test_hwcap = 0;
    struct sr_fv_edit identity[2] = {other, r1};
    memcpy(identity[0].variant, identity[0].expected, 4);
    memcpy(identity[1].variant, identity[1].expected, 12);
    table = (struct sr_fv_table){SR_FV_ABI, SR_FV_FEATURE_IDENTITY, size, 2, identity};
    CHECK(sr_variants_apply_table(&tables, &table, &applied, &pages) == NULL);
    CHECK(applied == 2 && pages >= 1 && memcmp(window, baseline, sizeof(baseline)) == 0);
    identity[1].variant[2] ^= 1U;
    reason = sr_variants_apply_table(&tables, &table, &applied, &pages);
    CHECK(reason != NULL && strcmp(reason, "identity table changes words") == 0);

    /* The real rule executes only on a FlagM CPU. */
    if ((getauxval(AT_HWCAP) & (1UL << 27)) == 0) return 0;
    sr_variants_test_hwcap = 1UL << 27;
    table = (struct sr_fv_table){SR_FV_ABI, SR_FV_FEATURE_FLAGM, size, 1, &r1};
    CHECK(sr_variants_apply_table(&tables, &table, &applied, &pages) == NULL && applied == 1);
    CHECK(memcmp(window, r1.variant, sizeof(baseline)) == 0);
    CHECK(flag_rebuild_grid(after) == 0);
    CHECK(memcmp(before, after, sizeof(before)) == 0);
    /* Applied once, the baseline no longer matches: a second load is refused. */
    reason = sr_variants_apply_table(&tables, &table, &applied, &pages);
    CHECK(reason != NULL && strcmp(reason, "expected words differ") == 0);
    return 0;
}
#endif

/* A computed transfer to address 0 misses in every probe and traps. */
static int trap_dispatch_zero(void) {
    CHECK(setup_runtime(true, false, false) == 0);
    uint32_t ignored = 0;
    (void)call_guest(0x10015000, 0, 0, &ignored);
    return 2;
}

static int test_ehabi(void) {
    CHECK(configure_runtime(false, false) == 0);
    const uint32_t exidx = IMAGE1_BASE + 0x400U;
    store_u32(image1, 0x400, (IMAGE1_BASE + 0x1000U) - exidx);
    store_u32(image1, 0x404, UINT32_C(0x80a8b0b0)); /* pop {r4, lr}; finish */
    store_u32(image1, 0x408, (IMAGE1_BASE + 0x1f00U) - (exidx + 8U));
    store_u32(image1, 0x40c, 1); /* EXIDX_CANTUNWIND */
    images[0].exidx = exidx;
    images[0].exidx_count = 2;
    CHECK(initialize_configured(false) == 0);
    CHECK(sr_window_commit(SR_GUEST_STAGING_LO, SR_GUEST_STAGING_LO + SR_WINDOW_GRANULE,
                           SR_PROT_READ_WRITE) == 0);
    uint32_t *stack = sr_guest_pointer(SR_GUEST_STAGING_LO);
    stack[0] = 0x44444444;
    stack[1] = IMAGE1_BASE + 0x2001U;
    uint32_t registers[16] = {0};
    registers[13] = SR_GUEST_STAGING_LO;
    registers[15] = IMAGE1_BASE + 0x1004U;
    uint32_t frames[4] = {0};
    CHECK(sr_ehabi_backtrace(registers, frames, 4) == 2);
    CHECK(frames[0] == IMAGE1_BASE + 0x1004U);
    CHECK(frames[1] == IMAGE1_BASE + 0x2001U);
    return 0;
}

static int test_resume(void) {
    CHECK(setup_runtime(false, false, false) == 0);
    uint32_t result = 0;
    CHECK(call_guest(0x1000a000, 0, 0, &result) == SR_CALL_OK);
    CHECK(result == 43);
    struct sr_thread_context *context = sr_thread_context_current();
    CHECK(context != NULL && context->shadow_stack_pointer == 0);
    return 0;
}

/* ---- SR-C4 non-local control --------------------------------------------- */

#define JMPBUF_GUEST SR_GUEST_STAGING_LO

void runtime_test_longjmp_c(struct sr_thread_context *context, uint32_t env, uint32_t value);
uint32_t runtime_test_reenter_c(uint32_t env, uint32_t mode);

/* Runs inside guest code (called from the stand-in thunk): mimic a handler
   that blocked SIGUSR1, then leave through the runtime longjmp. */
void runtime_test_longjmp_c(struct sr_thread_context *context, uint32_t env, uint32_t value) {
    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGUSR1);
    pthread_sigmask(SIG_BLOCK, &blocked, NULL);
    sr_rt_longjmp(context, env, value);
}

uint32_t runtime_test_reenter_c(uint32_t env, uint32_t mode) {
    struct sr_thread_context *context = sr_thread_context_current();
    struct sr_shadow_record delivery = {.kind = SR_SHADOW_SIGNAL};
    if (mode == 2) sr_shadow_push(context, &delivery);
    uint32_t ignored = 0;
    (void)call_guest(0x1000fb00, env, 0, &ignored);
    return ignored;
}

static int sigusr1_blocked(void) {
    sigset_t current;
    pthread_sigmask(SIG_SETMASK, NULL, &current);
    return sigismember(&current, SIGUSR1);
}

static int run_setjmp_case(uint32_t mode, uint32_t *value, uint32_t *checksum) {
    struct sr_guest_call call = {.target = 0x1000f900, .arguments = {JMPBUF_GUEST, mode, 0, 0}};
    const int status = sr_call_guest(&call);
    *value = call.result[0];
    *checksum = call.result[1];
    return status;
}

static int test_setjmp_longjmp(uint32_t mode) {
    CHECK(setup_runtime(false, false, false) == 0);
    CHECK(sr_window_commit(SR_GUEST_STAGING_LO, SR_GUEST_STAGING_LO + SR_WINDOW_GRANULE,
                           SR_PROT_READ_WRITE) == 0);
    sigset_t unblocked;
    sigemptyset(&unblocked);
    sigaddset(&unblocked, SIGUSR1);
    pthread_sigmask(SIG_UNBLOCK, &unblocked, NULL);
    uint32_t value = 0;
    uint32_t checksum = 0;
    CHECK(run_setjmp_case(mode, &value, &checksum) == SR_CALL_OK);
    CHECK(value == 7);
    CHECK(checksum == (0x11U ^ 0x22U ^ 0x33U ^ 0x44U ^ 0x55U ^ 0x88U ^ 0x1234U));
    CHECK(!sigusr1_blocked());
    const uint32_t *buffer = sr_guest_pointer(JMPBUF_GUEST);
    CHECK(buffer[0] == SR_JMPBUF_MAGIC && buffer[1] == 1U);
    CHECK(buffer[SR_JMPBUF_LR / 4] == 0x1000f980U);
    struct sr_thread_context *context = sr_thread_context_current();
    CHECK(context != NULL && context->shadow_stack_pointer == 0);
    CHECK(context->entry_depth == 0);
    /* The same buffer resumes again: setjmp's second return is repeatable. */
    CHECK(run_setjmp_case(mode, &value, &checksum) == SR_CALL_OK && value == 7);
    CHECK(context->shadow_stack_pointer == 0 && context->entry_depth == 0);
    return 0;
}

static int test_eh_boundary(void) {
    CHECK(setup_runtime(false, false, false) == 0);
    const uint32_t *words = sr_guest_pointer(SR_GUEST_RUNTIME_EH_BASE);
    CHECK(sr_window_readable(SR_GUEST_RUNTIME_EH_BASE, 16));
    CHECK(!sr_window_writable(SR_GUEST_RUNTIME_EH_BASE, 16));
    const uint32_t base = SR_GUEST_RUNTIME_EH_BASE;
    const uint32_t fnstart = base + (uint32_t)((int32_t)(words[0] << 1) >> 1);
    const uint32_t table = base + 4U + (uint32_t)((int32_t)(words[1] << 1) >> 1);
    const uint32_t personality = table + (uint32_t)((int32_t)(words[2] << 1) >> 1);
    CHECK(fnstart == SR_EH_BOUNDARY_RANGE_LO && table == base + 8U);
    CHECK(personality == SR_EH_BOUNDARY_PERSONALITY && (words[3] >> 24) == 0);
    /* A forced unwind (backtrace) ends at the boundary. */
    uint32_t result = 0;
    CHECK(call_guest(0x1000fc00, SR_EH_US_FORCE_UNWIND, 0, &result) == SR_CALL_OK);
    CHECK(result == SR_EH_URC_END_OF_STACK);
    return 0;
}

static int svc_handler(struct sr_thread_context *context, uint32_t immediate,
                       struct sr_guest_spill *spill) {
    if (context == NULL || immediate != 7) return 1;
    spill->x[0] = (uint32_t)spill->x19_x28[3] + 1U;
    return 0;
}

static int test_svc_handler(void) {
    CHECK(setup_runtime(false, false, false) == 0);
    sr_runtime_set_svc_handler(svc_handler);
    uint32_t result = 0;
    CHECK(call_guest(0x10009000, 0, 0, &result) == SR_CALL_OK && result == 42);
    return 0;
}

static int test_init_from_call(void) {
    CHECK(setup_runtime(false, true, false) == 0);
    uint32_t *log = sr_guest_pointer(INIT_LOG);
    CHECK(log[0] == 0);
    CHECK(sr_thread_context_current() != NULL);
    uint32_t result = 0;
    CHECK(call_guest(0x10001000, 5, 0, &result) == SR_CALL_OK);
    CHECK(log[0] == 4);
    for (uint32_t index = 0; index < 4; ++index) CHECK(log[index + 1] == index + 1);
    /* A mod's data written after this call must survive later reverse entry. */
    log[1] = 99;
    CHECK(sr_rt_enter(&tables) == 0 && log[0] == 4 && log[1] == 99);
    CHECK(call_guest(0x10001000, 7, 0, &result) == SR_CALL_OK);
    CHECK(log[0] == 4 && log[1] == 99);
    return 0;
}

static void *initializer_thread(void *opaque) {
    int *result = opaque;
    *result = sr_rt_enter(&tables);
    return NULL;
}

static int test_init(void) {
    CHECK(setup_runtime(false, true, false) == 0);
    pthread_t threads[4];
    int results[4] = {-1, -1, -1, -1};
    for (uint32_t index = 0; index < 4; ++index) {
        CHECK(pthread_create(&threads[index], NULL, initializer_thread, &results[index]) == 0);
    }
    for (uint32_t index = 0; index < 4; ++index) {
        CHECK(pthread_join(threads[index], NULL) == 0 && results[index] == 0);
    }
    uint32_t *log = sr_guest_pointer(INIT_LOG);
    CHECK(log[0] == 4);
    for (uint32_t index = 0; index < 4; ++index) CHECK(log[index + 1] == index + 1);
    CHECK(sr_rt_run_guest_initializers(&tables) == 0 && log[0] == 4);
    CHECK(sr_thread_context_live_count() == 0);
    return 0;
}

static int test_two_libraries(bool reverse_registration) {
    CHECK(configure_two_libraries(reverse_registration, false) == 0);
    CHECK(sr_rt_enter(&mb_tables) == 0);
    uint32_t *log = sr_guest_pointer(INIT_LOG);
    CHECK(log[0] == 4);
    for (uint32_t index = 0; index < 4; ++index) CHECK(log[index + 1] == index + 1);
    uint32_t result = 0;
    CHECK(call_guest(0x1000f800, 5, 0, &result) == SR_CALL_OK && result == 36);
    CHECK(call_guest(0x10013000, 5, 0, &result) == SR_CALL_OK && result == 12);
    CHECK(sr_guest_to_host(0x10012000) == (void *)runtime_guest_b_add);
    CHECK(sr_host_to_guest(runtime_guest_b_add + 4) == 0x10012000);
    return 0;
}

static int test_duplicate_registration(void) {
    CHECK(configure_runtime(false, false) == 0);
    sr_log_set_level(SR_LOG_ERROR);
    CHECK(sr_rt_register(&tables) == 0);
    (void)sr_rt_register(&tables);
    return 2;
}

static int test_build_mismatch(void) {
    (void)configure_two_libraries(false, true);
    return 2;
}

static int two_library_trap(uint32_t target) {
    CHECK(configure_two_libraries(false, false) == 0);
    uint32_t ignored = 0;
    (void)call_guest(target, 0, 0, &ignored);
    return 2;
}

/* ---- Kernel user helpers ---- */

struct kuser_record {
    uint32_t in[4], target, tail, out[4], nzcv, changed;
};

static uint32_t kuser_cells; /* record, then 64-bit cells at +64 */

static int kuser_call(uint32_t target, uint32_t tail, uint32_t r0, uint32_t r1, uint32_t r2,
                      struct kuser_record *out) {
    struct kuser_record *record = sr_guest_pointer(kuser_cells);
    *record = (struct kuser_record){.in = {r0, r1, r2, 0x333}, .target = target, .tail = tail};
    CHECK(call_guest(0x10015a00, kuser_cells, 0, NULL) == SR_CALL_OK);
    *out = *record;
    CHECK(out->changed == 0 && out->out[1] == r1 && out->out[2] == r2);
    return 0;
}

struct kuser_worker {
    uint32_t cell, rounds, target;
    int status;
};

static void *kuser_count(void *opaque) {
    struct kuser_worker *worker = opaque;
    struct sr_guest_call call = {.target = 0x10015b00,
        .arguments = {worker->cell, worker->rounds, worker->target, 0}};
    worker->status = sr_call_guest(&call);
    return NULL;
}

static void *kuser_thread_tls(void *opaque) {
    struct sr_guest_call call = {.target = 0x10015000, .arguments = {SR_KUSER_GET_TLS, 0, 0, 0}};
    if (sr_call_guest(&call) == SR_CALL_OK &&
        call.result[0] == (uint32_t)sr_thread_context_current()->tpidruro)
        *(uint32_t *)opaque = call.result[0];
    return NULL;
}

static int test_kuser_helpers(void) {
    CHECK(setup_runtime(true, false, false) == 0);
    kuser_cells = sr_heap_memalign(64, 128);
    CHECK(kuser_cells != 0);
    const uint32_t cell = kuser_cells + 64, wanted = cell + 8, value = cell + 16;
    uint32_t *word = sr_guest_pointer(cell);
    uint64_t *pair = sr_guest_pointer(cell), *expected = sr_guest_pointer(wanted),
             *replacement = sr_guest_pointer(value);
    struct sr_thread_context *context = sr_thread_context_current();
    struct kuser_record got;

    CHECK(*(uint32_t *)sr_guest_pointer(SR_KUSER_VERSION_WORD) == 5);
    CHECK(!sr_window_readable(SR_KUSER_VERSION_WORD, 4) && !sr_window_readable(UINT32_MAX, 1));
    CHECK(sr_guest_to_host(SR_KUSER_MEMORY_BARRIER) == (void *)sr_kuser_memory_barrier);
    CHECK(sr_guest_to_host(SR_KUSER_MEMORY_BARRIER | 1U) == NULL);
    CHECK(sr_guest_to_host(SR_KUSER_MEMORY_BARRIER + 4U) == NULL);

    /* Twice each: resolved, then from the cache; called, then tail-jumped to. */
    for (uint32_t round = 0; round < 4; ++round) {
        const uint32_t tail = round & 1U;
        /* The barrier changes nothing, flags included (Z and V are set). */
        CHECK(kuser_call(SR_KUSER_MEMORY_BARRIER, tail, 7, 8, 9, &got) == 0);
        CHECK(got.out[0] == 7 && got.out[3] == 0x333 && got.nzcv == 5);
        CHECK(kuser_call(SR_KUSER_GET_TLS, tail, 7, 8, 9, &got) == 0);
        CHECK(got.out[0] == (uint32_t)context->tpidruro && got.out[3] == 0x333 && got.nzcv == 5);

        *word = 5;
        context->exclusive_valid = 1;
        CHECK(kuser_call(SR_KUSER_CMPXCHG, tail, 5, 6, cell, &got) == 0);
        CHECK(*word == 6 && got.out[0] == 0 && got.nzcv == 6); /* Z and C */
        CHECK(context->exclusive_valid == 0);
        CHECK(kuser_call(SR_KUSER_CMPXCHG, tail, 5, 9, cell, &got) == 0);
        CHECK(*word == 6 && got.out[0] == UINT32_MAX && (got.nzcv & 2U) == 0);
        *word = 0;
        CHECK(kuser_call(SR_KUSER_CMPXCHG, tail, 0x80000000U, 9, cell, &got) == 0);
        CHECK(*word == 0 && got.out[0] != 0 && (got.nzcv & 2U) == 0);

        *replacement = UINT64_C(0x1122334455667788);
        *pair = *expected = UINT64_C(0xffffffff00000001);
        CHECK(kuser_call(SR_KUSER_CMPXCHG64, tail, wanted, value, cell, &got) == 0);
        CHECK(*pair == *replacement && got.out[0] == 0 && got.nzcv == 6);
        /* Either half alone must reject. */
        *expected = *pair ^ 1U;
        CHECK(kuser_call(SR_KUSER_CMPXCHG64, tail, wanted, value, cell, &got) == 0);
        CHECK(got.out[0] != 0 && (got.nzcv & 2U) == 0);
        *expected = *pair ^ (UINT64_C(1) << 63);
        *replacement = 0;
        CHECK(kuser_call(SR_KUSER_CMPXCHG64, tail, wanted, value, cell, &got) == 0);
        CHECK(*pair == UINT64_C(0x1122334455667788) && got.out[0] != 0 && (got.nzcv & 2U) == 0);
    }

    /* Helper calls and translated exclusives contend for one word. */
    *word = 0;
    pthread_t threads[8];
    struct kuser_worker workers[8];
    for (uint32_t i = 0; i < 8; ++i) {
        workers[i] = (struct kuser_worker){cell, 50000, i & 1U ? SR_KUSER_CMPXCHG : 0, -1};
        CHECK(pthread_create(&threads[i], NULL, kuser_count, &workers[i]) == 0);
    }
    for (uint32_t i = 0; i < 8; ++i) {
        CHECK(pthread_join(threads[i], NULL) == 0 && workers[i].status == SR_CALL_OK);
    }
    CHECK(*word == 8U * 50000U);

    uint32_t other = 0;
    CHECK(pthread_create(&threads[0], NULL, kuser_thread_tls, &other) == 0);
    CHECK(pthread_join(threads[0], NULL) == 0);
    CHECK(other != 0 && other != (uint32_t)context->tpidruro);
    sr_heap_free(kuser_cells);
    return 0;
}

/* A page address with no helper, and a helper given a bad pointer. */
static int trap_kuser(uint32_t target) {
    CHECK(setup_runtime(true, false, false) == 0);
    (void)call_guest(0x10015000, target, 0, NULL);
    return 2;
}

static int trap_case(uint32_t target) {
    CHECK(setup_runtime(true, false, false) == 0);
    uint32_t ignored = 0;
    (void)call_guest(target, 0, 0, &ignored);
    return 2;
}

/* A crash reporter's SIGABRT handler (Android's debuggerd) set before the
 * runtime starts must see a fatal trap; one set afterwards (as by guest code)
 * must not. */
static void crash_reporter_abort(int signal_number) {
    (void)signal_number;
    static const char line[] = "crash-reporter SIGABRT\n";
    if (write(STDERR_FILENO, line, sizeof(line) - 1) < 0) _exit(43);
    _exit(42);
}

static int trap_case_with_crash_reporter(bool before_runtime) {
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = crash_reporter_abort;
    sigemptyset(&action.sa_mask);
    if (before_runtime) CHECK(sigaction(SIGABRT, &action, NULL) == 0);
    CHECK(setup_runtime(true, false, false) == 0);
    if (!before_runtime) CHECK(sigaction(SIGABRT, &action, NULL) == 0);
    uint32_t ignored = 0;
    (void)call_guest(0x10006000, 0, 0, &ignored);
    return 2;
}

static int test_host_crash(void) {
    CHECK(setup_runtime(true, false, false) == 0);
    volatile uint32_t *null_pointer = (volatile uint32_t *)0;
    *null_pointer = 1;
    return 2;
}

static int test_native_thunk_trap(bool ambiguous) {
    CHECK((ambiguous ? configure_two_libraries(false, false) :
           setup_runtime(true, false, false)) == 0);
    CHECK(sr_host_to_guest((const void *)runtime_test_invoke_native_thunk) == 0);
    runtime_test_invoke_native_thunk(0x10004004);
    return 2;
}

static int test_native_image_bad_anchor(void) {
    CHECK(configure_runtime(false, false) == 0);
    const struct sr_runtime_tables invalid = {.host_anchor = &invalid};
    CHECK(sr_trap_register_native_image(&invalid) == EINVAL);
    return 0;
}

static int test_lazy_status_return(void) {
    CHECK(setup_runtime(false, false, false) == 0);
    struct sr_thread_context *context = sr_thread_context_current();
    CHECK(context != NULL);
    uint64_t saved, after;
    __asm__ volatile("mrs %0, fpsr" : "=r"(saved));
    for (unsigned i = 0; i < 3; ++i) {
        const uint32_t initial[] = {0, 0x80, 0x0800009f};
        context->fpscr_image = 0xa0000000U | initial[i];
        context->reserved0 = 0;
        uint64_t native = 0x08000001;
        __asm__ volatile("msr fpsr, %0" :: "r"(native));
        struct sr_guest_call call = {.target = 0x10001100};
        CHECK(sr_rt_call_guest(&call) == SR_CALL_OK);
        __asm__ volatile("mrs %0, fpsr" : "=r"(after));
        CHECK(after == native);
        CHECK(context->fpscr_image == (0xa0000002U | initial[i]));
        CHECK(context->reserved0 == 0);
    }
    __asm__ volatile("msr fpsr, %0" :: "r"(saved));
    return 0;
}

static int test_start_text(void) {
    const uint32_t buffer = IMAGE2_BASE + IMAGE_BYTES - 64U;
    CHECK(setup_runtime(false, false, false) == 0);
    uint8_t *bytes = (uint8_t *)sr_window_base() + buffer;
    memset(bytes - 1, 7, 34);
    CHECK(sr_rt_start_text(&tables, NULL, buffer, 32, 4) == 0 && bytes[0] == 7);
    CHECK(sr_rt_start_text(&tables, "-a", 0x40000000, 32, 4) == 0 && bytes[0] == 7);
    CHECK(sr_rt_start_text(&tables, "12345678", buffer, 32, 4) == E2BIG && bytes[0] == 7);
    CHECK(sr_rt_start_text(&tables, "-a", buffer, 32, 4) == 0);
    static const uint8_t expected[32] = {'-', 0, 0, 0, 'a'};
    CHECK(memcmp(bytes, expected, 32) == 0 && bytes[-1] == 7 && bytes[32] == 7);
    return 0;
}

static int test_frame_limit(void) {
    const uint32_t slot = IMAGE2_BASE + IMAGE_BYTES - 64U;
    CHECK(setup_runtime(false, false, false) == 0);
    uint32_t *word = (uint32_t *)((uint8_t *)sr_window_base() + slot);
    *word = 5;
    CHECK(sr_rt_lift_frame_limit(&tables, NULL, slot, 5, 9) == 0 && *word == 5);
    CHECK(sr_rt_lift_frame_limit(&tables, "", slot, 5, 9) == 0 && *word == 5);
    CHECK(sr_rt_lift_frame_limit(&tables, "off", 0x40000000, 5, 9) == 0 && *word == 5);
    CHECK(sr_rt_lift_frame_limit(&tables, "off", slot, 6, 9) == EFAULT && *word == 5);
    CHECK(sr_rt_lift_frame_limit(&tables, "off", slot, 5, 9) == 0 && *word == 9);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2) return 64;
    if (strcmp(argv[1], "compact_dispatch")==0) { compact_map_test=true; return test_dispatch(); }
    if (strcmp(argv[1], "compact_fault")==0) { compact_map_test=true; return trap_case(0x10006000); }
    if (strcmp(argv[1], "trap_native_thunk") == 0) return test_native_thunk_trap(false);
    if (strcmp(argv[1], "trap_native_thunk_ambiguous") == 0) return test_native_thunk_trap(true);
    if (strcmp(argv[1], "native_image_bad_anchor") == 0) return test_native_image_bad_anchor();
    if (strcmp(argv[1], "window") == 0) return test_window();
    if (strcmp(argv[1], "start_text") == 0) return test_start_text();
    if (strcmp(argv[1], "frame_limit") == 0) return test_frame_limit();
    if (strcmp(argv[1], "heap_basic") == 0) return test_heap_basic();
    if (strcmp(argv[1], "heap_stress") == 0) return test_heap_stress();
    if (strcmp(argv[1], "heap_threads") == 0) return test_heap_threads();
    if (strcmp(argv[1], "contexts") == 0) return test_contexts();
    if (strcmp(argv[1], "dispatch") == 0) return test_dispatch();
    if (strcmp(argv[1], "lazy_status_return") == 0) return test_lazy_status_return();
    if (strcmp(argv[1], "ehabi") == 0) return test_ehabi();
    if (strcmp(argv[1], "resume") == 0) return test_resume();
    if (strcmp(argv[1], "svc_handler") == 0) return test_svc_handler();
    if (strcmp(argv[1], "init") == 0) return test_init();
    if (strcmp(argv[1], "init_from_call") == 0) return test_init_from_call();
    if (strcmp(argv[1], "two_libraries_ab") == 0) return test_two_libraries(false);
    if (strcmp(argv[1], "two_libraries_ba") == 0) return test_two_libraries(true);
    if (strcmp(argv[1], "duplicate_registration") == 0) return test_duplicate_registration();
    if (strcmp(argv[1], "build_mismatch") == 0) return test_build_mismatch();
    if (strcmp(argv[1], "trap_library_a") == 0) return two_library_trap(0x10005000);
    if (strcmp(argv[1], "trap_library_b") == 0) return two_library_trap(0x10014000);
    if (strcmp(argv[1], "trap_dispatch_miss") == 0) return trap_case(0x10007000);
    if (strcmp(argv[1], "kuser_helpers") == 0) return test_kuser_helpers();
    if (strcmp(argv[1], "trap_kuser_unknown") == 0) return trap_kuser(0xffff0f00);
    if (strcmp(argv[1], "trap_kuser_fault") == 0) return trap_kuser(SR_KUSER_CMPXCHG);
    if (strcmp(argv[1], "trap_dispatch_isa") == 0) return trap_case(0x10008000);
    if (strcmp(argv[1], "trap_dispatch_zero") == 0) return trap_dispatch_zero();
#ifdef SR_VARIANTS_TEST
    if (strcmp(argv[1], "feature_variants") == 0) return test_feature_variants();
#endif
    if (strcmp(argv[1], "trap_return") == 0) return trap_case(0x10005000);
    if (strcmp(argv[1], "trap_guest_fault") == 0) return trap_case(0x10006000);
    if (strcmp(argv[1], "trap_crash_reporter") == 0) return trap_case_with_crash_reporter(true);
    if (strcmp(argv[1], "trap_late_abort_handler") == 0) return trap_case_with_crash_reporter(false);
    if (strcmp(argv[1], "trap_guest_fault_nomap") == 0) {
        CHECK(setup_runtime(true, false, false) == 0);
        tables.host_map_count = 0;
        uint32_t ignored = 0;
        (void)call_guest(0x10005f00, 0, 0, &ignored);
        return 2;
    }
    if (strcmp(argv[1], "trap_alignment_fault") == 0) return trap_case(0x10006040);
    if (strcmp(argv[1], "trap_undefined_fault") == 0) return trap_case(0x10006080);
    if (strcmp(argv[1], "trap_mapped_alignment_fault") == 0) return trap_case(0x100060c0);
    if (strcmp(argv[1], "trap_svc") == 0) return trap_case(0x10009000);
    if (strcmp(argv[1], "trap_eh_cross") == 0) return trap_case(0x1000c000);
    if (strcmp(argv[1], "host_crash") == 0) return test_host_crash();
    if (strcmp(argv[1], "setjmp_longjmp") == 0) return test_setjmp_longjmp(0);
    if (strcmp(argv[1], "setjmp_signal_boundary") == 0) return test_setjmp_longjmp(2);
    if (strcmp(argv[1], "eh_boundary") == 0) return test_eh_boundary();
    if (strcmp(argv[1], "trap_longjmp_cross") == 0) {
        uint32_t value = 0;
        uint32_t checksum = 0;
        CHECK(setup_runtime(true, false, false) == 0);
        CHECK(sr_window_commit(SR_GUEST_STAGING_LO, SR_GUEST_STAGING_LO + SR_WINDOW_GRANULE,
                               SR_PROT_READ_WRITE) == 0);
        (void)run_setjmp_case(1, &value, &checksum);
        return 2;
    }
    if (strcmp(argv[1], "trap_eh_boundary") == 0) return trap_case(0x1000fc00);
    return 64;
}
