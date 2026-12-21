#include "sr_runtime.h"

#include <stdint.h>

#define C5R_FMOD_BASE UINT32_C(0x10000000)
#define C5R_MB_BASE UINT32_C(0x10010000)
#define C5R_LOG (C5R_FMOD_BASE + UINT32_C(0x200))

extern const uint8_t sr_f_c5r_fmod[];
extern int sr_f_c5r_support(int value);

static const uint8_t c5r_fmod_image[SR_WINDOW_GRANULE];
static const char *const c5r_libraries[] = {
    "libMBExpMobile.so",
    "libfmodex.so",
};
static const struct sr_guest_range c5r_fmod_ranges[] = {
    {C5R_FMOD_BASE, C5R_FMOD_BASE + SR_WINDOW_GRANULE},
};
static const struct sr_image_descriptor c5r_fmod_image_descriptor = {
    .name = "c5r-fmod-image",
    .bytes = c5r_fmod_image,
    .byte_count = sizeof(c5r_fmod_image),
    .guest_base = C5R_FMOD_BASE,
    .span = SR_WINDOW_GRANULE,
    .init_function = C5R_FMOD_BASE,
};
static const struct sr_dispatch_entry c5r_fmod_dispatch[] = {
    {C5R_FMOD_BASE, SR_ISA_ARM, SR_DISPATCH_FUNCTION, 0},
};
static const struct sr_function_map_entry c5r_fmod_functions[] = {
    {0, 64, C5R_FMOD_BASE, 0},
};

__attribute__((visibility("hidden")))
const struct sr_runtime_tables sr_library_tables = {
    .abi_version = SR_RUNTIME_ABI_VERSION,
    .library_name = "libfmodex.so",
    .build_id = "sr-c5r-layout-v1",
    .expected_library_count = 2,
    .expected_libraries = c5r_libraries,
    .guest_range_count = 1,
    .guest_ranges = c5r_fmod_ranges,
    .image_count = 1,
    .images = &c5r_fmod_image_descriptor,
    .dispatch_count = 1,
    .dispatch = c5r_fmod_dispatch,
    .function_map = c5r_fmod_functions,
    .function_map_count = 1,
    .translated_text_offset = 0,
    .translated_text_size = 64,
    .host_anchor = sr_f_c5r_fmod,
    .contract_id = "sr-c5r-fixture-v1",
};

/* Deliberately entered before ANativeActivity_onCreate by the loader.  It
   proves that both constructor registrations are already visible while only
   fmod's guest initializer has run. */
__attribute__((visibility("default")))
int Java_org_fmod_FMODAudioDevice_fmodGetInfo(void) {
    if (sr_f_c5r_support(5) != 8) return 30;
    if (sr_rt_enter(&sr_library_tables) != 0) return 10;
    const uint32_t *log = (const uint32_t *)((const uint8_t *)sr_rt_window_base() + C5R_LOG);
    if (log == 0) return 31;
    if (log[0] != 1) return 32;
    if (log[1] != 1) return 33;
    if (log[2] != 0) return 34;
    struct sr_guest_call call = {
        .target = C5R_MB_BASE,
        .arguments = {5, 0, 0, 0},
    };
    if (sr_rt_call_guest(&call) != SR_CALL_OK || call.result[0] != 23) return 12;
    /* The first call into MBExp completes its initializer before the callee. */
    if (log[0] != 2 || log[2] != 2) return 13;
    return 0;
}

__attribute__((visibility("default")))
int Java_org_fmod_FMODAudioDevice_fmodProcess(void) {
    return 0;
}
