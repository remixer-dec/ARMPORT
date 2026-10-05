#include "sr_runtime.h"

/* Link-only fixture: C5/C7 replace this with generated immutable tables. */
__attribute__((visibility("hidden")))
const struct sr_runtime_tables sr_library_tables = {
    .abi_version = SR_RUNTIME_ABI_VERSION,
};
