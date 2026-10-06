#ifndef ARMPORT_SR_E2_FILE_EFFECTS_H
#define ARMPORT_SR_E2_FILE_EFFECTS_H
#include "sr_e2_trace.h"

/* host_fd is an explicit controller-owned sandbox binding, NEVER call->words[0]
   by default. The descriptor must remain open and isolated for the session.
   Regular files only; pipes/devices can block the serialized cursor. Reference
   input digests are independently checked by prepare before this real effect.
   A mismatch is terminal: a completed file write cannot be rolled back. */
SR_API int sr_rt_trace_file_write(const struct sr_e2_call *, const struct sr_e2_memory_view *,
                                  const struct sr_e2_adapter_replacement *, int host_fd);
#endif
