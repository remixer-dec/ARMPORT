/* SR-W0 proof-library runtime tables: real registration, no translated text. */

#include "sr_runtime.h"

#ifndef SR_W0_LIBRARY
#error "SR_W0_LIBRARY must name the proof library"
#endif
#ifndef SR_W0_RANGE_INDEX
#error "SR_W0_RANGE_INDEX must select a disjoint boundary range"
#endif

static const char *const expected[] = {"libMBExpMobile.so", "libfmodex.so"};
#if SR_W0_RANGE_INDEX == 1
static const char *const dependencies[] = {"libfmodex.so"};
#define SR_W0_DEPENDENCY_COUNT 1
#else
static const char *const *const dependencies = 0;
#define SR_W0_DEPENDENCY_COUNT 0
#endif
static const struct sr_guest_range ranges[] = {
    {SR_GUEST_BOUNDARY_LO + SR_W0_RANGE_INDEX * SR_WINDOW_GRANULE,
     SR_GUEST_BOUNDARY_LO + (SR_W0_RANGE_INDEX + 1) * SR_WINDOW_GRANULE},
};

static void w0_text_anchor(void) {}

__attribute__((visibility("hidden")))
const struct sr_runtime_tables sr_library_tables = {
    .abi_version = SR_RUNTIME_ABI_VERSION,
    .library_name = SR_W0_LIBRARY,
    .build_id = "sr-w0-wide-gl-linux",
    .expected_library_count = 2,
    .expected_libraries = expected,
    .dependency_count = SR_W0_DEPENDENCY_COUNT,
    .dependencies = dependencies,
    .guest_range_count = 1,
    .guest_ranges = ranges,
    .translated_text_size = 1,
    .host_anchor = (const void *)w0_text_anchor,
    .contract_id = "sr-w0-test-v1",
};
