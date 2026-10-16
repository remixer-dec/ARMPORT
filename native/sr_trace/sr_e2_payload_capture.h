#ifndef ARMPORT_SR_E2_PAYLOAD_CAPTURE_H
#define ARMPORT_SR_E2_PAYLOAD_CAPTURE_H
#include <stdint.h>

/* Caller serializes access. Exclusive file creation; rejected bytes preserved.
   Post-call guest bytes only. Existing E1 digests validate them at materialization.
   A frozen, error-free capture receives a final marker; a prefix is not success. */
struct sr_e2_payload_capture {
    int fd, failed, finished;
    uint64_t bytes, data_bytes;
};
int sr_e2_payload_open(struct sr_e2_payload_capture *, const char *, const uint8_t ledger[32]);
int sr_e2_payload_append(struct sr_e2_payload_capture *, uint32_t thread, uint64_t sequence,
                         uint8_t argument, const void *bytes, uint32_t length);
int sr_e2_payload_append_phase(struct sr_e2_payload_capture *, uint32_t thread, uint64_t sequence,
                               uint8_t argument, uint8_t phase, const void *bytes, uint32_t length);
int sr_e2_payload_finish(struct sr_e2_payload_capture *);
#endif
