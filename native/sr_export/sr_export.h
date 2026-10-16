#ifndef ARMPORT_SR_EXPORT_H
#define ARMPORT_SR_EXPORT_H

#include <stddef.h>
#include <stdint.h>

#include "sr_marshal.h"

#if defined(__cplusplus)
extern "C" {
#endif

enum sr_d5_jni_entry_kind {
    SR_D5_JNI_INFO = 1,
    SR_D5_JNI_PROCESS = 2,
};

struct sr_d5_jni_slot {
    uint32_t slot;
    uint32_t guest_address;
};

/* Process-owner bridge.  Owner-local wrappers pass their immutable table set
 * and ELF RVA; this keeps support extraction a link-only operation. */
SR_API void sr_rt_export_activity(const struct sr_runtime_tables *tables,
                                  uint32_t target_rva, void *activity,
                                  const void *saved_state,
                                  size_t saved_state_size);
SR_API void sr_rt_export_activity_jni(const struct sr_runtime_tables *tables,
                                      uint32_t target_rva, void *activity,
                                      const void *saved_state, size_t saved_state_size,
                                      const struct sr_d5_jni_slot *slots,
                                      uint32_t slot_count);
/* A source-proved worker status query may otherwise race onCreate's final
   publication. Returns 1 after waiting, 0 when no creation is pending (also
   on the creating thread), or a negative errno. Never changes guest state. */
SR_API int sr_rt_export_activity_wait_created(uint32_t guest_activity);
SR_API int32_t sr_rt_export_jni(const struct sr_runtime_tables *tables,
                               uint32_t target_rva,
                               enum sr_d5_jni_entry_kind kind,
                               void *env, void *object, uintptr_t value,
                               const struct sr_d5_jni_slot *slots,
                               uint32_t slot_count);
SR_API void sr_rt_export_jni_dispatch(struct sr_marshal_frame *frame,
                                      uint32_t slot);

#if defined(__cplusplus)
}
#endif

#endif
