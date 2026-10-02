#include "sr_export.h"

#include <stdint.h>

extern int sr_f_d5_activity(void *);
extern int sr_f_d5_info(int);
extern int sr_f_d5_process(void *);

static uint32_t fixture_mask;

SR_API uint32_t sr_d5_fixture_mask(void) {
    return fixture_mask;
}

void sr_rt_export_activity(const struct sr_runtime_tables *tables,
                           uint32_t target_rva, void *activity,
                           const void *saved_state, size_t saved_state_size) {
    (void)tables;
    (void)target_rva;
    (void)saved_state;
    (void)saved_state_size;
    if (sr_f_d5_activity(activity) == 1) fixture_mask |= 1U;
}

void sr_rt_export_activity_jni(const struct sr_runtime_tables *tables,
                           uint32_t target_rva, void *activity,
                           const void *saved_state, size_t saved_state_size,
                           const struct sr_d5_jni_slot *slots, uint32_t slot_count) {
    (void)slots;
    (void)slot_count;
    sr_rt_export_activity(tables, target_rva, activity, saved_state, saved_state_size);
}

static void *jni_function(void *env, unsigned slot) {
    return env == NULL ? NULL : (*(void *const *const *)env)[slot];
}

int32_t sr_rt_export_jni(const struct sr_runtime_tables *tables,
                         uint32_t target_rva, enum sr_d5_jni_entry_kind kind,
                         void *env, void *object, uintptr_t value,
                         const struct sr_d5_jni_slot *slots, uint32_t slot_count) {
    (void)tables;
    (void)target_rva;
    (void)object;
    if (slots == NULL || slot_count < 5) return -1;
    for (uint32_t index = 0; index < slot_count; ++index)
        if (slots[index].guest_address == 0) return -1;
    if (kind == SR_D5_JNI_INFO) {
        fixture_mask |= 2U;
        return sr_f_d5_info((int)value);
    }
    if (kind == SR_D5_JNI_PROCESS) {
        typedef void *(*address_fn)(void *, void *);
        typedef int64_t (*capacity_fn)(void *, void *);
        address_fn address = (address_fn)jni_function(env, 230);
        capacity_fn capacity = (capacity_fn)jni_function(env, 231);
        void *buffer = (void *)value;
        if (address == NULL || capacity == NULL || capacity(env, buffer) <= 0) return -1;
        fixture_mask |= 4U;
        return sr_f_d5_process(address(env, buffer));
    }
    return -1;
}

void sr_rt_export_jni_dispatch(struct sr_marshal_frame *frame, uint32_t slot) {
    (void)frame;
    (void)slot;
}
