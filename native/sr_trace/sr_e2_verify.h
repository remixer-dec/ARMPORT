#ifndef ARMPORT_SR_E2_VERIFY_H
#define ARMPORT_SR_E2_VERIFY_H
#include "sr_e2_reference.h"
#include "sr_e1_observe.h"
#include "sr_trace_digest.h"
#include <string.h>

/* Private provider helpers; no additional identities or semantic admission. */
static inline const struct sr_e2_reference_buffer *sr_e2_buffer(
    const struct sr_e2_reference_row *row, unsigned argument, unsigned phase) {
    const struct sr_e2_reference_payload *p = row ? row->payload : NULL;
    if (!p || p->buffer_count > SR_E1_MAX_BUFFERS || (p->buffer_count && !p->buffers)) return NULL;
    const struct sr_e2_reference_buffer *found = NULL;
    for (unsigned i = 0; i < p->buffer_count; ++i)
        if (p->buffers[i].argument == argument && p->buffers[i].phase == phase) {
            if (found) return NULL;
            found = &p->buffers[i];
        }
    return found;
}
static inline int sr_e2_digest_equal(const void *bytes, uint32_t length, const uint8_t digest[32]) {
    if (length && !bytes) return 0;
    struct sr_e1_sha256 hash;
    uint8_t actual[32];
    sr_e1_sha_init(&hash); sr_e1_sha_update(&hash, bytes, length); sr_e1_sha_final(&hash, actual);
    return !memcmp(actual, digest, 32);
}
static inline int sr_e2_digest_memory(const struct sr_e2_memory_view *m,
    uint32_t address, uint32_t length, const uint8_t expected[32]) {
    if (!m || !m->window || !m->readable || length > SR_E2_MAX_OUTPUT_BYTES ||
        (length && (!address || (uint64_t)address + length > (UINT64_C(1) << 32) ||
                    !m->readable(address, length)))) return 0;
    struct sr_e1_sha256 hash;
    sr_e1_sha_init(&hash);
    uint8_t bytes[4096];
    for (uint32_t offset = 0; offset < length;) {
        uint32_t n = length - offset;
        if (n > sizeof(bytes)) n = sizeof(bytes);
        if (!sr_e1_observe_copy(bytes, m->window + address + offset, n)) return 0;
        sr_e1_sha_update(&hash, bytes, n); offset += n;
    }
    uint8_t actual[32]; sr_e1_sha_final(&hash, actual); return !memcmp(actual, expected, 32);
}
#endif
