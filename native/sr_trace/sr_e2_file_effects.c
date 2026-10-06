#define _POSIX_C_SOURCE 200809L
#include "sr_e2_file_effects.h"
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>

int sr_rt_trace_file_write(const struct sr_e2_call *call, const struct sr_e2_memory_view *memory,
                           const struct sr_e2_adapter_replacement *out, int host_fd) {
    if (!call || !call->meta || !memory || !memory->window || !memory->readable || !out ||
        call->meta->word_count != 3 || call->meta->result_words != 1 || out->write_count ||
        out->value.result[1] || host_fd < 0) return 0;
    uint32_t source = call->words[1], count = call->words[2], result = out->value.result[0];
    if (count > SR_E2_MAX_OUTPUT_BYTES || (count && (!source ||
        (uint64_t)source + count > (UINT64_C(1) << 32) || !memory->readable(source, count))) ||
        (result != UINT32_MAX && result > count)) return 0;
    int saved = errno;
    struct stat status;
    if (fstat(host_fd, &status) || !S_ISREG(status.st_mode)) { errno = saved; return 0; }
    /* EINTR is an observable write failure, not silently retried here. A zero
       extent does not dereference a guest null pointer. */
    errno = call->guest_errno;
    ssize_t actual = write(host_fd, count ? memory->window + source : memory->window, count);
    int error = errno;
    errno = saved;
    return out->value.guest_errno == error &&
        (actual < 0 ? result == UINT32_MAX : (uint64_t)actual == result);
}
