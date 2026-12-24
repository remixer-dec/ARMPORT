#include "sr_hle_internal.h"
#include "sr_tls29.h"

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static _Thread_local struct sr_host_import_scope host_import;
/* An older standalone HLE consumer can lack this optional runtime service. */
extern void **sr_rt_native_tls_slots(void) __attribute__((weak));
_Static_assert(sizeof(struct sr_host_import_scope) <=
    SR_TLS29_HLE_IMPORT_SCOPE_SLOTS * sizeof(void *), "native import scope storage");
_Static_assert(SR_TLS29_SLOT_HLE_IMPORT_SCOPE + SR_TLS29_HLE_IMPORT_SCOPE_SLOTS <=
    SR_TLS29_SLOTS, "native import scope bounds");

static void *sr_import_storage(void) {
    void **slots = sr_rt_native_tls_slots != NULL ? sr_rt_native_tls_slots() : NULL;
    if (slots == NULL) return &host_import;
    void *storage = slots + SR_TLS29_SLOT_HLE_IMPORT_SCOPE;
    /* Binding can occur during an already-open fallback scope. Migrate once
       on this thread before using native storage, including its claimed bit.
       Subsequent nested scopes need no emulated-TLS lookup. */
    if (slots[SR_TLS29_SLOT_HLE_IMPORT_READY] == NULL) {
        memcpy(storage, &host_import, sizeof(host_import));
        slots[SR_TLS29_SLOT_HLE_IMPORT_READY] = slots;
    }
    return storage;
}
/* Open scopes of all threads. Each thread adds and removes only its own, in
 * order, so a thread with an open scope never reads zero; other threads'
 * scopes only send a call down the thread-local path, which is always exact.
 * (API 24 thread-locals are emulated: every access is a lookup call.) */
static unsigned open_scopes;

void sr_hle_import_enter(struct sr_host_import_scope *scope) {
    void *storage = sr_import_storage();
    struct sr_host_import_scope previous, next = *scope;
    memcpy(&previous, storage, sizeof(previous));
    next.claimed = false;
    memcpy(storage, &next, sizeof(next));
    __atomic_add_fetch(&open_scopes, 1, __ATOMIC_RELAXED);
    *scope = previous;
}

void sr_hle_import_leave(struct sr_host_import_scope *scope) {
    void *storage = sr_import_storage();
    struct sr_host_import_scope current;
    memcpy(&current, storage, sizeof(current));
    if (!current.claimed) __atomic_sub_fetch(&open_scopes, 1, __ATOMIC_RELAXED);
    memcpy(storage, scope, sizeof(*scope));
}

void *sr_hle_import_target(const char *symbol, void *fallback) {
    if (!sr_hle_import_scope_open()) return fallback;
    void *storage = sr_import_storage();
    struct sr_host_import_scope current;
    memcpy(&current, storage, sizeof(current));
    if (!current.claimed && current.symbol &&
            strcmp(current.symbol, symbol) == 0) {
        current.claimed = true;
        memcpy(storage, &current, sizeof(current));
        __atomic_sub_fetch(&open_scopes, 1, __ATOMIC_RELAXED);
        if (current.learned) __atomic_store_n(current.learned, fallback, __ATOMIC_RELAXED);
        if (current.target) return current.target;
    }
    return fallback;
}

bool sr_hle_import_scope_open(void) {
    return __atomic_load_n(&open_scopes, __ATOMIC_RELAXED) != 0;
}

void sr_hle_log(int level, const char *format, ...) {
    const int saved = errno;
    char message[512];
    va_list arguments;
    va_start(arguments, format);
    vsnprintf(message, sizeof(message), format, arguments);
    va_end(arguments);
    sr_rt_log(level, "%s", message);
    errno = saved;
}

void sr_hle_fail(struct sr_hle_frame *frame, uint32_t trap) {
    if (frame != NULL && frame->status == SR_HLE_OK) frame->status = trap;
}

void sr_hle_finish(struct sr_hle_frame *frame, uint64_t result) {
    frame->result[0] = (uint32_t)result;
    frame->result[1] = (uint32_t)(result >> 32);
}

void sr_hle_sync_errno(struct sr_hle_frame *frame, int value) {
    if (frame->context == NULL || frame->context->errno_slot_address > UINT32_MAX) {
        sr_hle_fail(frame, SR_TRAP_WINDOW_RANGE);
        return;
    }
    uint32_t address = (uint32_t)frame->context->errno_slot_address;
    int32_t *slot = sr_hle_guest(frame, address, sizeof(*slot), true);
    if (slot != NULL) *slot = value;
}

void *sr_hle_guest(struct sr_hle_frame *frame, uint32_t guest,
                   uint32_t size, bool write) {
    if (guest == 0) return NULL;
    int valid = sr_hle_window_valid(frame->window, guest, size, write);
    if (!valid || frame->window == NULL) {
        sr_hle_fail(frame, SR_TRAP_WINDOW_RANGE);
        return NULL;
    }
    return frame->window + guest;
}

char *sr_hle_string_precision(struct sr_hle_frame *frame, uint32_t guest, int precision) {
    if (guest == 0) return NULL;
    const bool bounded = precision >= 0 && (uint32_t)precision <= SR_HLE_STRING_LIMIT;
    const uint32_t limit = bounded ? (uint32_t)precision : SR_HLE_STRING_LIMIT;
    if (limit == 0) return "";
    for (uint32_t length = 0; length < limit;) {
        const uint32_t at = guest + length;
        uint32_t span = SR_WINDOW_GRANULE - (at & (SR_WINDOW_GRANULE - 1));
        if (span > limit - length) span = limit - length;
        const char *bytes = sr_hle_guest(frame, at, span, false);
        if (bytes == NULL) return NULL;
        if (memchr(bytes, '\0', span) != NULL) return (char *)frame->window + guest;
        length += span;
        if (bounded && length == limit) return (char *)frame->window + guest;
        if ((uint64_t)at + span == (UINT64_C(1) << 32)) break;
    }
    sr_hle_fail(frame, SR_TRAP_WINDOW_RANGE);
    return NULL;
}

char *sr_hle_string(struct sr_hle_frame *frame, uint32_t guest) {
    return sr_hle_string_precision(frame, guest, -1);
}

uint32_t sr_hle_cursor_u32(struct sr_hle_cursor *cursor) {
    if (cursor->frame->status != SR_HLE_OK) return 0;
    uint32_t value = 0;
    if (cursor->svc_words != NULL) {
        if (cursor->word >= 7) {
            sr_hle_fail(cursor->frame, SR_TRAP_SYSCALL_UNSUPPORTED);
            return 0;
        }
        value = cursor->svc_words[cursor->word];
    } else if (cursor->va_guest != 0) {
        uint32_t *source = sr_hle_guest(cursor->frame, cursor->va_guest, 4, false);
        if (source != NULL) value = *source;
        cursor->va_guest += 4;
    } else if (cursor->word < 4) {
        value = cursor->frame->core[cursor->word];
    } else {
        uint32_t address = cursor->frame->guest_sp + (cursor->word - 4) * 4;
        uint32_t *source = sr_hle_guest(cursor->frame, address, 4, false);
        if (source != NULL) value = *source;
    }
    ++cursor->word;
    return value;
}

uint64_t sr_hle_cursor_u64(struct sr_hle_cursor *cursor) {
    if (cursor->va_guest != 0) {
        cursor->va_guest = (cursor->va_guest + 7U) & ~UINT32_C(7);
    } else if (cursor->word & 1U) {
        ++cursor->word;
    }
    uint64_t low = sr_hle_cursor_u32(cursor);
    uint64_t high = sr_hle_cursor_u32(cursor);
    return low | high << 32;
}

void sr_hle_malloc(struct sr_hle_frame *frame) {
    int saved = errno;
    uint32_t result = sr_rt_heap_malloc(frame->core[0]);
    int error = errno;
    sr_hle_finish(frame, result);
    if (result == 0) sr_hle_sync_errno(frame, error);
    errno = saved;
}

void sr_hle_calloc(struct sr_hle_frame *frame) {
    int saved = errno;
    uint32_t result = sr_rt_heap_calloc(frame->core[0], frame->core[1]);
    int error = errno;
    sr_hle_finish(frame, result);
    if (result == 0) sr_hle_sync_errno(frame, error);
    errno = saved;
}

void sr_hle_realloc(struct sr_hle_frame *frame) {
    int saved = errno;
    uint32_t result = sr_rt_heap_realloc(frame->core[0], frame->core[1]);
    int error = errno;
    sr_hle_finish(frame, result);
    if (result == 0 && (frame->core[0] == 0 || frame->core[1] != 0))
        sr_hle_sync_errno(frame, error);
    errno = saved;
}

void sr_hle_free(struct sr_hle_frame *frame) {
    int saved = errno;
    sr_rt_heap_free(frame->core[0]);
    sr_hle_finish(frame, 0);
    errno = saved;
}

void sr_rt_hle_dispatch(struct sr_hle_frame *frame, uint32_t operation) {
    if (frame == NULL) return;
    switch (operation) {
    case SR_HLE_OP_ANDROID_LOG_PRINT: sr_hle___android_log_print(frame); break;
    case SR_HLE_OP_ERRNO: sr_hle___errno(frame); break;
    case SR_HLE_OP_CALLOC: sr_hle_calloc(frame); break;
    case SR_HLE_OP_DLCLOSE: sr_hle_dlclose(frame); break;
    case SR_HLE_OP_DLOPEN: sr_hle_dlopen(frame); break;
    case SR_HLE_OP_DLSYM: sr_hle_dlsym(frame); break;
    case SR_HLE_OP_FCNTL: sr_hle_fcntl(frame); break;
    case SR_HLE_OP_FPRINTF: sr_hle_fprintf(frame); break;
    case SR_HLE_OP_FREE: sr_hle_free(frame); break;
    case SR_HLE_OP_IOCTL: sr_hle_ioctl(frame); break;
    case SR_HLE_OP_MALLOC: sr_hle_malloc(frame); break;
    case SR_HLE_OP_OPEN: sr_hle_open(frame); break;
    case SR_HLE_OP_PRINTF: sr_hle_printf(frame); break;
    case SR_HLE_OP_PTHREAD_CREATE: sr_hle_pthread_create(frame); break;
    case SR_HLE_OP_REALLOC: sr_hle_realloc(frame); break;
    case SR_HLE_OP_SIGACTION: sr_hle_sigaction(frame); break;
    case SR_HLE_OP_SIGLONGJMP: sr_hle_siglongjmp(frame); break;
    case SR_HLE_OP_SNPRINTF: sr_hle_snprintf(frame); break;
    case SR_HLE_OP_SPRINTF: sr_hle_sprintf(frame); break;
    case SR_HLE_OP_SSCANF: sr_hle_sscanf(frame); break;
    case SR_HLE_OP_SYSCALL: sr_hle_syscall(frame); break;
    case SR_HLE_OP_VSNPRINTF: sr_hle_vsnprintf(frame); break;
    case SR_HLE_OP_VSPRINTF: sr_hle_vsprintf(frame); break;
    case SR_HLE_OP_EGLGETPROCADDRESS: sr_hle_eglGetProcAddress(frame); break;
    default: sr_hle_fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); break;
    }
}

void sr_hle___errno(struct sr_hle_frame *frame) {
    if (frame->context == NULL || frame->context->errno_slot_address > UINT32_MAX) {
        sr_hle_fail(frame, SR_TRAP_WINDOW_RANGE);
        return;
    }
    sr_hle_finish(frame, frame->context->errno_slot_address);
}

int32_t sr_hle_strtol32(struct sr_hle_frame *frame, uint32_t text_guest,
                        uint32_t end_pointer, int base, int is_unsigned) {
    char *text = sr_hle_string(frame, text_guest);
    if (text == NULL) return 0;
    int saved = errno;
    /* The limits are valid results as well as error sentinels. */
    errno = 0;
    char *end = NULL;
    uint64_t raw;
    bool overflow;
    if (is_unsigned) {
        /* LP32 strtoul negates the magnitude in 32 bits: "-1" is ULONG_MAX
           without ERANGE; only a magnitude above ULONG_MAX overflows. */
        const char *sign = text;
        while (*sign == ' ' || (*sign >= '\t' && *sign <= '\r')) ++sign;
        unsigned long value = SR_HOST_CALL(strtoul)(text, &end, base);
        const uint64_t magnitude = *sign == '-' && end != text ? 0 - (uint64_t)value : value;
        raw = *sign == '-' && end != text ? (uint32_t)(0u - (uint32_t)magnitude) : value;
        overflow = errno == ERANGE || magnitude > UINT32_MAX;
    } else {
        long value = SR_HOST_CALL(strtol)(text, &end, base);
        raw = (uint64_t)value;
        overflow = errno == ERANGE || value < INT32_MIN || value > INT32_MAX;
    }
    int error = overflow ? ERANGE : errno;
    if (end_pointer != 0) {
        uint32_t *out = sr_hle_guest(frame, end_pointer, 4, true);
        if (out != NULL) *out = end ? text_guest + (uint32_t)(end - text) : text_guest;
    }
    if (error != 0) sr_hle_sync_errno(frame, error);
    errno = saved;
    if (overflow) return is_unsigned ? (int32_t)UINT32_MAX :
        (raw & (UINT64_C(1) << 63) ? INT32_MIN : INT32_MAX);
    return (int32_t)(uint32_t)raw;
}

struct sr_timeval32 { int32_t seconds; int32_t microseconds; };
struct sr_timespec32 { int32_t seconds; int32_t nanoseconds; };
struct sr_tm32 {
    int32_t second, minute, hour, month_day, month, year;
    int32_t week_day, year_day, daylight;
    int32_t gmtoff;
    uint32_t zone;
};

int sr_hle_timeval_to_host(struct sr_hle_frame *frame, uint32_t guest,
                           int64_t *seconds, int64_t *microseconds) {
    struct sr_timeval32 *value = sr_hle_guest(frame, guest, sizeof(*value), false);
    if (value == NULL || seconds == NULL || microseconds == NULL) return EFAULT;
    if (value->microseconds < 0 || value->microseconds >= 1000000) return EINVAL;
    *seconds = value->seconds; *microseconds = value->microseconds;
    return 0;
}

int sr_hle_timeval_from_host(struct sr_hle_frame *frame, uint32_t guest,
                             int64_t seconds, int64_t microseconds) {
    if (seconds < INT32_MIN || seconds > INT32_MAX || microseconds < 0 ||
        microseconds >= 1000000) return EOVERFLOW;
    struct sr_timeval32 *value = sr_hle_guest(frame, guest, sizeof(*value), true);
    if (value == NULL) return EFAULT;
    value->seconds = (int32_t)seconds; value->microseconds = (int32_t)microseconds;
    return 0;
}

int sr_hle_timespec_to_host(struct sr_hle_frame *frame, uint32_t guest,
                            struct timespec *value) {
    struct sr_timespec32 *source = sr_hle_guest(frame, guest, sizeof(*source), false);
    if (source == NULL || value == NULL) return EFAULT;
    if (source->nanoseconds < 0 || source->nanoseconds >= 1000000000) return EINVAL;
    value->tv_sec = source->seconds; value->tv_nsec = source->nanoseconds;
    return 0;
}

int sr_hle_timespec_from_host(struct sr_hle_frame *frame, uint32_t guest,
                              const struct timespec *value) {
    if (value == NULL || value->tv_sec < INT32_MIN || value->tv_sec > INT32_MAX ||
        value->tv_nsec < 0 || value->tv_nsec >= 1000000000) return EOVERFLOW;
    struct sr_timespec32 *out = sr_hle_guest(frame, guest, sizeof(*out), true);
    if (out == NULL) return EFAULT;
    out->seconds = (int32_t)value->tv_sec; out->nanoseconds = (int32_t)value->tv_nsec;
    return 0;
}

int sr_hle_tm_to_host(struct sr_hle_frame *frame, uint32_t guest, struct tm *value) {
    struct sr_tm32 *source = sr_hle_guest(frame, guest, sizeof(*source), false);
    if (source == NULL || value == NULL) return EFAULT;
    memset(value, 0, sizeof(*value));
    value->tm_sec = source->second; value->tm_min = source->minute;
    value->tm_hour = source->hour; value->tm_mday = source->month_day;
    value->tm_mon = source->month; value->tm_year = source->year;
    value->tm_wday = source->week_day; value->tm_yday = source->year_day;
    value->tm_isdst = source->daylight;
#if defined(__USE_MISC) || defined(__BIONIC__)
    value->tm_gmtoff = source->gmtoff;
    value->tm_zone = sr_hle_string(frame, source->zone);
#endif
    return frame->status == SR_HLE_OK ? 0 : EFAULT;
}

int sr_hle_tm_from_host(struct sr_hle_frame *frame, uint32_t guest,
                        const struct tm *value) {
    if (value == NULL) return EINVAL;
    struct sr_tm32 *out = sr_hle_guest(frame, guest, sizeof(*out), true);
    if (out == NULL) return EFAULT;
    *out = (struct sr_tm32){value->tm_sec, value->tm_min, value->tm_hour,
        value->tm_mday, value->tm_mon, value->tm_year, value->tm_wday,
        value->tm_yday, value->tm_isdst, 0, 0};
#if defined(__USE_MISC) || defined(__BIONIC__)
    if (value->tm_gmtoff < INT32_MIN || value->tm_gmtoff > INT32_MAX) return EOVERFLOW;
    out->gmtoff = (int32_t)value->tm_gmtoff;
#endif
    return 0;
}
