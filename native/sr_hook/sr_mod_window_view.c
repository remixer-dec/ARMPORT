/* A read-only view of the embedded runtime's window state for the launcher's
   inline guest accessors (sr_mod_data.hpp): the window base and the granule
   bitmaps sr_rt_window_readable/writable read. Built into the same DSO as the
   runtime, so its hidden sr_state is linked directly. */
#include "sr_runtime_internal.h"

#include <stdint.h>

struct sr_mod_window_view {
    uint8_t *const *window;
    const uint64_t *readable;
    const uint64_t *writable;
};

SR_HIDDEN const struct sr_mod_window_view sr_mod_window_view = {
    &sr_state.window,
    (const uint64_t *)sr_state.readable,
    (const uint64_t *)sr_state.writable,
};
