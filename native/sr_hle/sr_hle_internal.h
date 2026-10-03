#ifndef ARMPORT_SR_HLE_INTERNAL_H
#define ARMPORT_SR_HLE_INTERNAL_H

#include "sr_hle.h"

#include <stdbool.h>
#include <stdint.h>

#define SR_HLE_HIDDEN __attribute__((visibility("hidden")))
#define SR_HLE_STRING_LIMIT (UINT32_C(1) << 20)

struct sr_hle_cursor {
    struct sr_hle_frame *frame;
    uint32_t word;
    uint32_t va_guest;
};

SR_HLE_HIDDEN void sr_hle_fail(struct sr_hle_frame *frame, uint32_t trap);
SR_HLE_HIDDEN void sr_hle_finish(struct sr_hle_frame *frame, uint64_t result);
SR_HLE_HIDDEN void sr_hle_sync_errno(struct sr_hle_frame *frame, int value);
SR_HLE_HIDDEN void *sr_hle_guest(struct sr_hle_frame *frame, uint32_t guest,
                                 uint32_t size, bool write);
SR_HLE_HIDDEN char *sr_hle_string(struct sr_hle_frame *frame, uint32_t guest);
SR_HLE_HIDDEN uint32_t sr_hle_cursor_u32(struct sr_hle_cursor *cursor);
SR_HLE_HIDDEN uint64_t sr_hle_cursor_u64(struct sr_hle_cursor *cursor);
SR_HLE_HIDDEN void sr_hle_format_call(struct sr_hle_frame *frame, unsigned kind);
SR_HLE_HIDDEN void sr_hle_scan_call(struct sr_hle_frame *frame);
SR_HLE_HIDDEN long sr_hle_syscall_words(struct sr_hle_frame *frame, uint32_t number,
                                        struct sr_hle_cursor *cursor);

#endif
