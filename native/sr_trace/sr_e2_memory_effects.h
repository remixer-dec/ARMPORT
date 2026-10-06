#ifndef ARMPORT_SR_E2_MEMORY_EFFECTS_H
#define ARMPORT_SR_E2_MEMORY_EFFECTS_H
#include "sr_e2_trace.h"

/* API providers selected by an immutable contract, not a symbol-name switch in
   the thunk kernel. Soft-float AAPCS words: destination, source/value, count.
   The caller verifies reference input digests and supplies captured post bytes;
   these providers independently check the real API transformation. The shared
   kernel then commits the batch. Heap, file and GL objects are not fabricated. */
enum sr_e2_memory_effect { SR_E2_MEMCPY, SR_E2_MEMMOVE, SR_E2_MEMSET, SR_E2_STRNCPY };
SR_API int sr_rt_trace_memory_effect_validate(enum sr_e2_memory_effect effect,
                                 const struct sr_e2_call *call,
                                 const struct sr_e2_memory_view *memory,
                                 const struct sr_e2_adapter_replacement *replacement);
#endif
