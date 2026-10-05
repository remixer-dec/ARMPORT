#include "sr_runtime.h"

static const char *const expected[] = {"libfixture.so"};
static const struct sr_guest_range ranges[] = {
    {SR_GUEST_BOUNDARY_LO, SR_GUEST_BOUNDARY_LO + SR_WINDOW_GRANULE},
};

static void fixture_text_anchor(void) {}

__attribute__((visibility("hidden")))
const struct sr_runtime_tables sr_library_tables = {
    .abi_version = SR_RUNTIME_ABI_VERSION,
    .library_name = "libfixture.so",
    .build_id = "sr-c6-duplicate-runtime-test",
    .expected_library_count = 1,
    .expected_libraries = expected,
    .guest_range_count = 1,
    .guest_ranges = ranges,
    .translated_text_size = 1,
    .host_anchor = (const void *)fixture_text_anchor,
    .contract_id = "sr-c6-test-v2",
};
