#include "sr_marshal.h"

#include <errno.h>

int sr_marshal_activity_callbacks_refresh(struct sr_activity_callback_state *state,
                                          const uint32_t guest_slots[SR_ACTIVITY_CALLBACK_COUNT],
                                          uint32_t *changed_mask) {
    if (state == NULL || guest_slots == NULL || changed_mask == NULL) return EINVAL;
    uint32_t changed = 0;
    for (unsigned index = 0; index < SR_ACTIVITY_CALLBACK_COUNT; ++index) {
        if (state->installed[index] != guest_slots[index]) {
            state->installed[index] = guest_slots[index];
            changed |= UINT32_C(1) << index;
        }
    }
    if (changed != 0) ++state->generation;
    *changed_mask = changed;
    return 0;
}
