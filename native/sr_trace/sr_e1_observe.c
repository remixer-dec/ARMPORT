#define _GNU_SOURCE 1
#include "sr_e1_observe.h"
#include "sr_e1_trace_internal.h"
#include <errno.h>
#include <stddef.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

bool sr_e1_observe_copy(void *destination, const void *source, uint32_t length) {
    if (!length) return true;
    if (!destination || !source || length > SR_E1_MAX_BUFFER_BYTES ||
        (uintptr_t)source > UINTPTR_MAX - (length - 1u) ||
        (uintptr_t)destination > UINTPTR_MAX - (length - 1u)) return false;
    int saved = errno;
    uint32_t copied = 0;
    while (copied < length) {
        struct iovec local = {(uint8_t *)destination + copied, length - copied};
        struct iovec remote = {(void *)((uintptr_t)source + copied), length - copied};
        ssize_t amount = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
        if (amount < 0 && errno == EINTR) continue;
        if (amount <= 0 || (size_t)amount > local.iov_len) break;
        copied += (uint32_t)amount;
    }
    errno = saved;
    return copied == length;
}

bool sr_e1_observe_string(const void *source, uint8_t unit, uint32_t limit,
                          bool require_terminator, uint32_t *length) {
    if (!length || (unit != 1 && unit != 4) || limit > SR_E1_MAX_BUFFER_BYTES || limit % unit) return false;
    if (!source || !limit) { *length = 0; return !require_terminator || !source; }
    int saved = errno;
    long page = sysconf(_SC_PAGESIZE);
    errno = saved;
    if (page <= 0) return false;
    uint8_t bytes[512];
    uint32_t offset = 0;
    while (offset < limit) {
        if ((uintptr_t)source > UINTPTR_MAX - offset) return false;
        uintptr_t address = (uintptr_t)source + offset;
        size_t available = (size_t)page - address % (size_t)page;
        uint32_t amount = limit - offset;
        if (amount > sizeof(bytes)) amount = sizeof(bytes);
        if (available < amount) amount = available >= unit ? (uint32_t)available : unit;
        amount -= amount % unit;
        if (!amount || !sr_e1_observe_copy(bytes, (const void *)address, amount)) return false;
        for (uint32_t i = 0; i < amount; i += unit) {
            uint32_t value = 0;
            memcpy(&value, bytes + i, unit);
            if (!value) { *length = offset + i; return true; }
        }
        offset += amount;
    }
    if (require_terminator) return false;
    *length = limit;
    return true;
}
bool sr_e1_observe_i32_pairs(const void *source, uint32_t sentinel,
                            uint32_t limit, uint32_t *length) {
    if (!length || limit > SR_E1_MAX_BUFFER_BYTES) return false;
    if (!source) { *length = 0; return true; }
    for (uint32_t offset = 0; (uint64_t)offset + 4 <= limit; offset += 8) {
        if ((uintptr_t)source > UINTPTR_MAX - offset) return false;
        uint8_t bytes[4];
        if (!sr_e1_observe_copy(bytes, (const void *)((uintptr_t)source + offset), 4)) return false;
        uint32_t key = (uint32_t)bytes[0] | (uint32_t)bytes[1] << 8 | (uint32_t)bytes[2] << 16 | (uint32_t)bytes[3] << 24;
        if (key == sentinel) { *length = offset + 4; return true; }
        if ((uint64_t)offset + 8 > limit || (uintptr_t)source > UINTPTR_MAX - offset - 4 ||
            !sr_e1_observe_copy(bytes, (const void *)((uintptr_t)source + offset + 4), 4)) return false;
    }
    return false;
}
