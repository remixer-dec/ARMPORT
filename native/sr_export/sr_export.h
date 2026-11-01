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

/* Universal JNI surface. Every DEX-declared native has one generated, typed
 * host entry. Exported natives carry their ELF value (Thumb bit kept); every
 * native may also be bound later by a guest RegisterNatives call. */
#define SR_D5_NATIVE_EXPORTED 1U
#define SR_D5_NATIVE_STATIC 2U

struct sr_d5_native {
    const char *klass;      /* DEX class descriptor, e.g. "Lcom/example/App;" */
    const char *name;
    const char *descriptor;
    void (*host)(void);     /* generated typed host entry */
    uint32_t value;         /* exported ELF symbol value, else 0 */
    uint32_t flags;
    uint32_t target;        /* bound guest address, published atomically */
    uint32_t reserved;
};

struct sr_d5_surface {
    const struct sr_runtime_tables *tables;
    const struct sr_d5_jni_slot *slots;  /* non-empty only for the facade owner */
    uint32_t slot_count;
    uint32_t native_count;
    struct sr_d5_native *natives;
};

SR_API void sr_rt_export_surface_register(struct sr_d5_surface *surface);
/* Binds the process JavaVM/JNIEnv facade, then enters the guest JNI_OnLoad
 * at `value` (an ELF symbol value), or reports JNI 1.6 when value is 0. */
SR_API int32_t sr_rt_export_jni_onload(struct sr_d5_surface *surface, uint32_t value,
                                       void *vm, void *reserved);
/* Arguments are raw descriptor-ordered values: integers zero/sign extended,
 * F/D as IEEE bits and references as host pointers. The return uses the same
 * encoding; a reference result is a fresh host local reference. */
SR_API uint64_t sr_rt_export_native(struct sr_d5_surface *surface, uint32_t index,
                                    void *env, void *self, const uint64_t *arguments);

#if defined(__cplusplus)
}
#endif

#endif
