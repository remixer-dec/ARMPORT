#include "sr_marshal.h"

#include <errno.h>
#include <string.h>

static int add_guest(uint32_t base, size_t offset, uint32_t *result) {
    uint64_t value = (uint64_t)base + offset;
    if (value > UINT32_MAX) return EOVERFLOW;
    *result = (uint32_t)value;
    return 0;
}

int sr_marshal_jni_tables(void *guest_bytes, size_t byte_count,
                          uint32_t guest_base,
                          const uint32_t env_trampolines[SR_JNI_TABLE_SLOTS],
                          const uint32_t vm_trampolines[SR_JAVA_VM_TABLE_SLOTS],
                          struct sr_jni_guest_table_layout *layout) {
    const size_t env_object_offset = 0;
    const size_t vm_object_offset = 4;
    const size_t env_table_offset = 8;
    const size_t vm_table_offset = env_table_offset + 4U * SR_JNI_TABLE_SLOTS;
    const size_t required = vm_table_offset + 4U * SR_JAVA_VM_TABLE_SLOTS;
    if (guest_bytes == NULL || env_trampolines == NULL || vm_trampolines == NULL ||
        layout == NULL || byte_count < required) return EINVAL;
    memset(guest_bytes, 0, required);
    if (add_guest(guest_base, env_object_offset, &layout->env_object) != 0 ||
        add_guest(guest_base, vm_object_offset, &layout->vm_object) != 0 ||
        add_guest(guest_base, env_table_offset, &layout->env_table) != 0 ||
        add_guest(guest_base, vm_table_offset, &layout->vm_table) != 0) return EOVERFLOW;
    uint8_t *bytes = guest_bytes;
    memcpy(bytes + env_object_offset, &layout->env_table, 4);
    memcpy(bytes + vm_object_offset, &layout->vm_table, 4);
    memcpy(bytes + env_table_offset, env_trampolines, 4U * SR_JNI_TABLE_SLOTS);
    memcpy(bytes + vm_table_offset, vm_trampolines, 4U * SR_JAVA_VM_TABLE_SLOTS);
    return 0;
}

int sr_marshal_direct_buffer_begin(struct sr_marshal_direct_buffer *buffer,
                                   void *host, size_t size,
                                   void *guest_staging, size_t capacity,
                                   int copy_in, int copy_out) {
    if (buffer == NULL || (size != 0 && (host == NULL || guest_staging == NULL)) ||
        size > capacity) return EINVAL;
    *buffer = (struct sr_marshal_direct_buffer){
        .host = host, .guest = guest_staging, .size = size, .copy_out = copy_out != 0,
    };
    if (copy_in && size != 0) memcpy(buffer->guest, buffer->host, size);
    return 0;
}

int sr_marshal_direct_buffer_end(struct sr_marshal_direct_buffer *buffer) {
    if (buffer == NULL || (buffer->size != 0 &&
        (buffer->host == NULL || buffer->guest == NULL))) return EINVAL;
    if (buffer->copy_out && buffer->size != 0)
        memcpy(buffer->host, buffer->guest, buffer->size);
    *buffer = (struct sr_marshal_direct_buffer){0};
    return 0;
}
