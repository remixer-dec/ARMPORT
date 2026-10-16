#include "sr_hle_internal.h"

#include <errno.h>
#include <limits.h>
#include <string.h>
#include <sys/select.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

int sr_hle_lseek32(struct sr_hle_frame *frame, int descriptor, int32_t offset,
                   int whence, int32_t *result) {
    off_t host = SR_HOST_CALL(lseek)(descriptor, offset, whence);
    if (host == (off_t)-1) { sr_hle_sync_errno(frame, errno); return -1; }
    if (host < INT32_MIN || host > INT32_MAX) {
        errno = EOVERFLOW; sr_hle_sync_errno(frame, errno); return -1;
    }
    if (result != NULL) *result = (int32_t)host;
    sr_hle_sync_errno(frame, errno); return 0;
}

int sr_hle_time32(struct sr_hle_frame *frame, uint32_t result_guest, int32_t *result) {
    time_t now = SR_HOST_CALL(time)(NULL);
    if (now == (time_t)-1) { sr_hle_sync_errno(frame, errno); return -1; }
    if (now < INT32_MIN || now > INT32_MAX) {
        errno = EOVERFLOW; sr_hle_sync_errno(frame, errno); return -1;
    }
    if (result_guest != 0) {
        int32_t *out = sr_hle_guest(frame, result_guest, 4, true);
        if (out == NULL) return -1;
        *out = (int32_t)now;
    }
    if (result != NULL) *result = (int32_t)now;
    return 0;
}

double sr_hle_difftime32(int32_t later, int32_t earlier) {
    return difftime((time_t)later, (time_t)earlier);
}

int sr_hle_clock_gettime32(struct sr_hle_frame *frame, int clock_id, uint32_t result_guest) {
    struct timespec value;
    if (SR_HOST_CALL(clock_gettime)(clock_id, &value) != 0) { sr_hle_sync_errno(frame, errno); return -1; }
    int status = sr_hle_timespec_from_host(frame, result_guest, &value);
    if (status != 0) { errno = status; sr_hle_sync_errno(frame, errno); return -1; }
    return 0;
}

int sr_hle_gettimeofday32(struct sr_hle_frame *frame, uint32_t result_guest) {
    struct timeval value;
    if (SR_HOST_CALL(gettimeofday)(&value, NULL) != 0) { sr_hle_sync_errno(frame, errno); return -1; }
    int status = sr_hle_timeval_from_host(frame, result_guest, value.tv_sec, value.tv_usec);
    if (status != 0) { errno = status; sr_hle_sync_errno(frame, errno); return -1; }
    return 0;
}

static fd_set *guest_fdset(struct sr_hle_frame *frame, uint32_t guest, fd_set *copy) {
    if (guest == 0) return NULL;
    void *source = sr_hle_guest(frame, guest, sizeof(*copy), false);
    if (source == NULL) return NULL;
    memcpy(copy, source, sizeof(*copy)); return copy;
}

int sr_hle_select32(struct sr_hle_frame *frame, int count, uint32_t read_guest,
                    uint32_t write_guest, uint32_t except_guest, uint32_t timeout_guest) {
    if (count < 0 || count > FD_SETSIZE) { errno = EINVAL; sr_hle_sync_errno(frame, errno); return -1; }
    fd_set reads, writes, excepts;
    fd_set *read_set = guest_fdset(frame, read_guest, &reads);
    fd_set *write_set = guest_fdset(frame, write_guest, &writes);
    fd_set *except_set = guest_fdset(frame, except_guest, &excepts);
    if (frame->status != SR_HLE_OK) return -1;
    struct timeval timeout, *timeout_pointer = NULL;
    int64_t seconds, microseconds;
    if (timeout_guest != 0) {
        int status = sr_hle_timeval_to_host(frame, timeout_guest, &seconds, &microseconds);
        if (status != 0) { errno = status; sr_hle_sync_errno(frame, errno); return -1; }
        timeout = (struct timeval){.tv_sec = (time_t)seconds, .tv_usec = (suseconds_t)microseconds};
        timeout_pointer = &timeout;
    }
    int result = SR_HOST_CALL(select)(count, read_set, write_set, except_set, timeout_pointer);
    if (result >= 0) {
        if (read_guest != 0) memcpy(frame->window + read_guest, &reads, sizeof(reads));
        if (write_guest != 0) memcpy(frame->window + write_guest, &writes, sizeof(writes));
        if (except_guest != 0) memcpy(frame->window + except_guest, &excepts, sizeof(excepts));
        if (timeout_guest != 0)
            (void)sr_hle_timeval_from_host(frame, timeout_guest, timeout.tv_sec, timeout.tv_usec);
    }
    sr_hle_sync_errno(frame, errno); return result;
}

int sr_hle_gmtime_r32(struct sr_hle_frame *frame, uint32_t time_guest, uint32_t tm_guest) {
    int32_t *source = sr_hle_guest(frame, time_guest, 4, false);
    if (source == NULL) return -1;
    time_t value = *source;
    struct tm result;
    if (SR_HOST_CALL(gmtime_r)(&value, &result) == NULL) { sr_hle_sync_errno(frame, errno); return -1; }
    int status = sr_hle_tm_from_host(frame, tm_guest, &result);
    if (status != 0) { errno = status; sr_hle_sync_errno(frame, errno); return -1; }
    return 0;
}

uint32_t sr_hle_strftime32(struct sr_hle_frame *frame, uint32_t output_guest,
                           uint32_t capacity, uint32_t format_guest, uint32_t tm_guest) {
    if (capacity == 0) return 0;
    char *output = sr_hle_guest(frame, output_guest, capacity, true);
    char *format = sr_hle_string(frame, format_guest);
    struct tm value;
    if (output == NULL || format == NULL || sr_hle_tm_to_host(frame, tm_guest, &value) != 0)
        return 0;
    size_t result = SR_HOST_CALL(strftime)(output, capacity, format, &value);
    return result > UINT32_MAX ? 0 : (uint32_t)result;
}
