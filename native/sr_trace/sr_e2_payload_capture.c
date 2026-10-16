#define _GNU_SOURCE 1
#include "sr_e2_payload_capture.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#define SR_E2_PAYLOAD_DATA_LIMIT (32u * 1024u * 1024u)
#define SR_E2_PAYLOAD_FILE_LIMIT (64u * 1024u * 1024u)
#define SR_E2_PAYLOAD_ROW UINT32_C(0x31594150)
#define SR_E2_PAYLOAD_END UINT32_C(0x444e4550)
struct __attribute__((packed)) payload_header { uint8_t magic[8], ledger[32]; uint32_t version, reserved; };
struct __attribute__((packed)) payload_row {
    uint32_t thread;
    uint64_t sequence;
    uint8_t argument, phase;
    uint16_t reserved;
    uint32_t length, magic;
};
_Static_assert(sizeof(struct payload_header) == 48, "payload header ABI");
_Static_assert(sizeof(struct payload_row) == 24, "payload row ABI");

static int emit(struct sr_e2_payload_capture *capture, const void *value, uint32_t length) {
    const uint8_t *data = value;
    while (length) {
        ssize_t n = write(capture->fd, data, length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { capture->failed = 1; return 0; }
        data += n; length -= (uint32_t)n; capture->bytes += (uint32_t)n;
    }
    return 1;
}
int sr_e2_payload_open(struct sr_e2_payload_capture *capture, const char *path, const uint8_t ledger[32]) {
    if (!capture || !path || !ledger) return 0;
    memset(capture, 0, sizeof(*capture));
    capture->fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (capture->fd < 0) { capture->failed = 1; return 0; }
    struct payload_header header = {.version = 1};
    memcpy(header.magic, "SRE2PAY1", 8);
    memcpy(header.ledger, ledger, 32);
    return emit(capture, &header, sizeof(header));
}
int sr_e2_payload_append(struct sr_e2_payload_capture *capture, uint32_t thread, uint64_t sequence,
                         uint8_t argument, const void *bytes, uint32_t length) {
    return sr_e2_payload_append_phase(capture, thread, sequence, argument, 2, bytes, length);
}
int sr_e2_payload_append_phase(struct sr_e2_payload_capture *capture, uint32_t thread, uint64_t sequence,
                               uint8_t argument, uint8_t phase, const void *bytes, uint32_t length) {
    if (!capture || capture->fd < 0 || capture->failed || capture->finished) return 0;
    if (!thread || argument >= 24 || (phase != 1 && phase != 2) || (length && !bytes) ||
        capture->data_bytes + length > SR_E2_PAYLOAD_DATA_LIMIT ||
        capture->bytes + sizeof(struct payload_row) + length + sizeof(struct payload_row) > SR_E2_PAYLOAD_FILE_LIMIT) {
        capture->failed = 1; return 0;
    }
    struct payload_row row = {.thread = thread, .sequence = sequence, .argument = argument,
                             .phase = phase, .length = length, .magic = SR_E2_PAYLOAD_ROW};
    if (!emit(capture, &row, sizeof(row)) || !emit(capture, bytes, length)) return 0;
    capture->data_bytes += length;
    return 1;
}
int sr_e2_payload_finish(struct sr_e2_payload_capture *capture) {
    if (!capture || capture->fd < 0 || capture->failed || capture->finished) return 0;
    const struct payload_row end = {.magic = SR_E2_PAYLOAD_END};
    if (!emit(capture, &end, sizeof(end)) || fsync(capture->fd)) { capture->failed = 1; return 0; }
    capture->finished = 1;
    return 1;
}
