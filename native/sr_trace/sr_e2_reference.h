#ifndef ARMPORT_SR_E2_REFERENCE_H
#define ARMPORT_SR_E2_REFERENCE_H
#include "sr_e2_cursor.h"
#include "sr_e1_trace_internal.h"

/* Immutable controller-prepared E1 evidence. Existing E1 digests bind captured
   buffers; only post buffers have restoration bytes. Preparation is NOT API
   admission. The cursor still requires a real semantic hook for every import
   and an explicit bijective thread map before it can bind the guest backend. */
struct sr_e2_reference_buffer {
    uint8_t argument, phase;
    uint32_t length;
    uint8_t digest[32];
    const uint8_t *bytes;
};
struct sr_e2_reference_payload {
    uint8_t buffer_count;
    const struct sr_e2_reference_buffer *buffers;
};
extern const struct sr_e2_cursor_import sr_e2_reference_imports[];
extern const size_t sr_e2_reference_import_count;
extern const struct sr_e2_reference_row sr_e2_reference_rows[];
extern const size_t sr_e2_reference_row_count;
extern const uint32_t sr_e2_reference_threads[];
extern const size_t sr_e2_reference_thread_count;
/* Generated recording metadata, without provider inference. Controller copies
   these into immutable record contracts and explicitly supplies API bindings. */
extern const struct sr_e1_meta sr_e2_capture_metas[];
extern const uint8_t sr_e2_capture_result_types[];
#endif
