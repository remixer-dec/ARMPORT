#include "sr_runtime.h"

#include <stdint.h>

#define C5R_FMOD_BASE UINT32_C(0x10000000)
#define C5R_MB_BASE UINT32_C(0x10010000)
#define C5R_LOG (C5R_FMOD_BASE + UINT32_C(0x200))

extern const uint8_t sr_f_c5r_mb[];

static const uint8_t c5r_mb_image[SR_WINDOW_GRANULE];
static const char *const c5r_libraries[] = {
    "libMBExpMobile.so",
    "libfmodex.so",
};
static const char *const c5r_mb_dependencies[] = {"libfmodex.so"};
static const struct sr_guest_range c5r_mb_ranges[] = {
    {C5R_MB_BASE, C5R_MB_BASE + SR_WINDOW_GRANULE},
};
static const struct sr_image_descriptor c5r_mb_image_descriptor = {
    .name = "c5r-mb-image",
    .bytes = c5r_mb_image,
    .byte_count = sizeof(c5r_mb_image),
    .guest_base = C5R_MB_BASE,
    .span = SR_WINDOW_GRANULE,
    .init_function = C5R_MB_BASE,
};
static const struct sr_dispatch_entry c5r_mb_dispatch[] = {
    {C5R_MB_BASE, SR_ISA_ARM, SR_DISPATCH_FUNCTION, 0},
};
static const struct sr_function_map_entry c5r_mb_functions[] = {
    {0, 96, C5R_MB_BASE, 0},
};

__attribute__((visibility("hidden")))
const struct sr_runtime_tables sr_library_tables = {
    .abi_version = SR_RUNTIME_ABI_VERSION,
    .library_name = "libMBExpMobile.so",
    .build_id = "sr-c5r-layout-v1",
    .expected_library_count = 2,
    .expected_libraries = c5r_libraries,
    .dependency_count = 1,
    .dependencies = c5r_mb_dependencies,
    .guest_range_count = 1,
    .guest_ranges = c5r_mb_ranges,
    .image_count = 1,
    .images = &c5r_mb_image_descriptor,
    .dispatch_count = 1,
    .dispatch = c5r_mb_dispatch,
    .function_map = c5r_mb_functions,
    .function_map_count = 1,
    .translated_text_offset = 0,
    .translated_text_size = 96,
    .host_anchor = sr_f_c5r_mb,
    .contract_id = "sr-c5r-fixture-v1",
};

static int c5r_activity_result = -1;

__attribute__((visibility("default")))
void ANativeActivity_onCreate(void *activity, void *state, uint64_t state_size) {
    (void)activity;
    (void)state;
    (void)state_size;
    c5r_activity_result = 20;
    if (sr_rt_enter(&sr_library_tables) != 0) return;
    const uint32_t *log = (const uint32_t *)((const uint8_t *)sr_rt_window_base() + C5R_LOG);
    if (log == 0 || log[0] != 2 || log[1] != 1 || log[2] != 2) {
        c5r_activity_result = 21;
        return;
    }
    struct sr_guest_call fmod_call = {
        .target = C5R_FMOD_BASE,
        .arguments = {5, 0, 0, 0},
    };
    if (sr_rt_call_guest(&fmod_call) != SR_CALL_OK || fmod_call.result[0] != 12) {
        c5r_activity_result = 22;
        return;
    }
    struct sr_guest_call mb_call = {
        .target = C5R_MB_BASE,
        .arguments = {5, 0, 0, 0},
    };
    if (sr_rt_call_guest(&mb_call) != SR_CALL_OK || mb_call.result[0] != 23) {
        c5r_activity_result = 23;
        return;
    }
    c5r_activity_result = 0;
}

__attribute__((visibility("default")))
int sr_c5r_activity_result(void) {
    return c5r_activity_result;
}
