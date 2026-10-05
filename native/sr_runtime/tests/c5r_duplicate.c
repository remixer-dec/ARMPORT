#include "sr_runtime.h"

#include <stdint.h>

static const char *const c5r_libraries[] = {
    "libMBExpMobile.so",
    "libfmodex.so",
};
static const struct sr_guest_range c5r_duplicate_ranges[] = {
    {UINT32_C(0x10010000), UINT32_C(0x10020000)},
};

__attribute__((visibility("hidden"), noinline))
void sr_c5r_duplicate_anchor(void) {}

/* The table is individually valid but duplicates the MBExp registration. */
__attribute__((visibility("hidden")))
const struct sr_runtime_tables sr_library_tables = {
    .abi_version = SR_RUNTIME_ABI_VERSION,
    .library_name = "libMBExpMobile.so",
    .build_id = "sr-c5r-layout-v1",
    .expected_library_count = 2,
    .expected_libraries = c5r_libraries,
    .guest_range_count = 1,
    .guest_ranges = c5r_duplicate_ranges,
    .translated_text_offset = 0,
    .translated_text_size = 4,
    .host_anchor = sr_c5r_duplicate_anchor,
    .contract_id = "sr-c5r-fixture-v1",
};
