#ifndef ARMPORT_SR_HLE_INTERNAL_H
#define ARMPORT_SR_HLE_INTERNAL_H

#include "sr_hle.h"
#include "sr_guest_abi32.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#define SR_HLE_HIDDEN __attribute__((visibility("hidden")))
/* Text is bounded by the mapped window; this is libc's own INT_MAX limit. */
#define SR_HLE_STRING_LIMIT UINT32_C(0x7fffffff)

/* Current runtime owners publish their permission bitmaps. Standalone older
 * consumers retain the canonical functions. No validity is cached across a
 * call or native callback; every inlined check performs a fresh acquire. */
extern const struct sr_window_permissions sr_rt_window_permissions __attribute__((weak));
static inline int sr_hle_window_valid(const uint8_t *window, uint32_t address,
                                      uint32_t size, bool write) {
    if (window == NULL || size == 0 || (uint64_t)address + size > (UINT64_C(1) << 32)) return 0;
    const uint32_t last = address + size - 1;
    if (&sr_rt_window_permissions == NULL || (address >> 16) != (last >> 16))
        return write ? sr_rt_window_writable(address, size) : sr_rt_window_readable(address, size);
    const uint64_t *bits = write ? sr_rt_window_permissions.writable : sr_rt_window_permissions.readable;
    const uint32_t granule = address >> 16;
    return (__atomic_load_n(bits + (granule >> 6), __ATOMIC_ACQUIRE) >> (granule & 63)) & 1;
}

/* One guest import, after its arguments have been converted to the host ABI.
 * Internal runtime locks/cleanup must keep using their own libc imports.
 * Claiming the target once also prevents callbacks from inheriting the caller's
 * route. Nested guest imports install and restore their own scope. learned,
 * when set, receives the fallback the handler resolves for the scope's own
 * symbol, so the dispatcher can tell an unpatched import slot later. */
struct sr_host_import_scope {
    const char *symbol;
    void *target;
    bool claimed;
    void **learned;
};
/* enter exchanges the supplied scope with the current thread's value; leave
 * restores it. API29 uses the optional native TLS helper; API24 retains its
 * existing emulated TLS. Neither retains a pointer into a native stack frame. While
 * no scope is open (entered, neither claimed nor left), sr_hle_import_target
 * returns the fallback without touching TLS. */
SR_HLE_HIDDEN void sr_hle_import_enter(struct sr_host_import_scope *scope);
SR_HLE_HIDDEN void sr_hle_import_leave(struct sr_host_import_scope *scope);
SR_HLE_HIDDEN void *sr_hle_import_target(const char *symbol, void *fallback);
SR_HLE_HIDDEN bool sr_hle_import_scope_open(void);
#define SR_HOST_CALL(symbol) \
    ((__typeof__(&(symbol)))sr_hle_import_target(#symbol, (void *)&(symbol)))

struct sr_hle_cursor {
    struct sr_hle_frame *frame;
    uint32_t word;
    uint32_t va_guest;
    const uint32_t *svc_words;
};

SR_HLE_HIDDEN void sr_hle_fail(struct sr_hle_frame *frame, uint32_t trap);
SR_HLE_HIDDEN void sr_hle_finish(struct sr_hle_frame *frame, uint64_t result);
SR_HLE_HIDDEN void sr_hle_sync_errno(struct sr_hle_frame *frame, int value);
/* Immutable signal callback identities; native pointers never escape as guest
 * function addresses. Unknown previous host callbacks fail closed. */
SR_HLE_HIDDEN int sr_hle_bsd_signal(int signal_number, uint32_t target, uint32_t *previous);

/* Diagnostics must not change the host errno later copied into guest TLS. */
SR_HLE_HIDDEN void sr_hle_log(int level, const char *format, ...)
    __attribute__((format(printf, 2, 3)));
SR_HLE_HIDDEN void *sr_hle_guest(struct sr_hle_frame *frame, uint32_t guest,
                                 uint32_t size, bool write);
/* "arm32_cpu_identity" in the product profile: CPU files and uname describe the
 * CPU as a 32-bit process sees it. Off, only open("/proc/cpuinfo") is answered,
 * with a fixed ARMv7 text. */
#ifndef SR_ARM32_CPU_IDENTITY
#define SR_ARM32_CPU_IDENTITY 1
#endif
/* False when the path is not a CPU file; the caller then opens it itself. */
SR_HLE_HIDDEN bool sr_hle_open_cpu_file(const char *path, const char *mode, FILE **file);
SR_HLE_HIDDEN char *sr_hle_string(struct sr_hle_frame *frame, uint32_t guest);
SR_HLE_HIDDEN char *sr_hle_string_precision(struct sr_hle_frame *frame, uint32_t guest,
                                          int precision);
SR_HLE_HIDDEN uint32_t sr_hle_cursor_u32(struct sr_hle_cursor *cursor);
SR_HLE_HIDDEN uint64_t sr_hle_cursor_u64(struct sr_hle_cursor *cursor);
SR_HLE_HIDDEN void sr_hle_format_call(struct sr_hle_frame *frame, unsigned kind);
SR_HLE_HIDDEN void sr_hle_scan_call(struct sr_hle_frame *frame);
SR_HLE_HIDDEN long sr_hle_syscall_words(struct sr_hle_frame *frame, uint32_t number,
                                        struct sr_hle_cursor *cursor);

#endif
