#ifndef ARMPORT_SR_HLE_INTERNAL_H
#define ARMPORT_SR_HLE_INTERNAL_H

#include "sr_hle.h"

#include <stdbool.h>
#include <stdint.h>

#define SR_HLE_HIDDEN __attribute__((visibility("hidden")))
#define SR_HLE_STRING_LIMIT (UINT32_C(1) << 20)

/* One guest import, after its arguments have been converted to the host ABI.
 * Internal runtime locks/cleanup must keep using their own libc imports.
 * Claiming the target once also prevents callbacks from inheriting the caller's
 * route. Nested guest imports install and restore their own scope. */
struct sr_host_import_scope {
    const char *symbol;
    void *target;
    bool claimed;
};
/* enter exchanges the supplied scope with the current thread's value; leave
 * restores it. TLS never retains a pointer into a native stack frame. */
SR_HLE_HIDDEN void sr_hle_import_enter(struct sr_host_import_scope *scope);
SR_HLE_HIDDEN void sr_hle_import_leave(struct sr_host_import_scope *scope);
SR_HLE_HIDDEN void *sr_hle_import_target(const char *symbol, void *fallback);
#define SR_HOST_CALL(symbol) \
    ((__typeof__(&(symbol)))sr_hle_import_target(#symbol, (void *)&(symbol)))

struct sr_hle_cursor {
    struct sr_hle_frame *frame;
    uint32_t word;
    uint32_t va_guest;
};

SR_HLE_HIDDEN void sr_hle_fail(struct sr_hle_frame *frame, uint32_t trap);
SR_HLE_HIDDEN void sr_hle_finish(struct sr_hle_frame *frame, uint64_t result);
SR_HLE_HIDDEN void sr_hle_sync_errno(struct sr_hle_frame *frame, int value);
/* Diagnostics must not change the host errno later copied into guest TLS. */
SR_HLE_HIDDEN void sr_hle_log(int level, const char *format, ...)
    __attribute__((format(printf, 2, 3)));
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
