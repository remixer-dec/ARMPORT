#include "sr_hle_internal.h"
#include "sr_marshal.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

static uint8_t *window;
static uint64_t readable[1024], writable[1024];
static unsigned checks;
#ifndef SR_BOUNDARY_NO_BITMAP
const struct sr_window_permissions sr_rt_window_permissions = {readable, writable};
#endif

static int valid(const uint64_t *bits, uint32_t address, uint32_t size) {
    ++checks;
    if (!size || (uint64_t)address + size > (UINT64_C(1) << 32)) return 0;
    for (uint64_t g = address >> 16; g <= ((uint64_t)address + size - 1) >> 16; ++g)
        if (!((__atomic_load_n(bits + (g >> 6), __ATOMIC_ACQUIRE) >> (g & 63)) & 1)) return 0;
    return 1;
}
int sr_rt_window_readable(uint32_t a, uint32_t n) { return valid(readable, a, n); }
int sr_rt_window_writable(uint32_t a, uint32_t n) { return valid(writable, a, n); }

/* Independent byte-wise contract, including HLE's existing 1 MiB bound. */
static void *reference(uint32_t address, int bounded, int write, unsigned *status) {
    if (!address) return NULL;
    if (!sr_rt_window_readable(address, 1) || (write && !sr_rt_window_writable(address, 1))) goto fail;
    for (uint64_t n = 0; !bounded || n < SR_HLE_STRING_LIMIT; ++n) {
        uint32_t at = address + n;
        if (!sr_rt_window_readable(at, 1)) goto fail;
        if (!window[at]) return window + address;
        if (at == UINT32_MAX) break;
    }
fail:
    *status = SR_TRAP_WINDOW_RANGE;
    return NULL;
}

static unsigned compare(uint32_t address, int bounded, int write) {
    unsigned status = 0;
    checks = 0;
    void *expected = reference(address, bounded, write, &status);
    unsigned before = checks;
    checks = 0;
    void *actual;
    if (bounded) {
        struct sr_hle_frame f = {.window = window};
        actual = sr_hle_string(&f, address);
        assert(f.status == status);
    } else {
        struct sr_marshal_frame f = {.window = window};
        actual = sr_rt_marshal_guest_pointer(&f, address, write, 1);
        assert(f.status == status);
    }
    assert(actual == expected);
    assert(checks <= before);
    return before - checks;
}

int main(void) {
    window = mmap(NULL, UINT64_C(1) << 32, PROT_NONE,
                  MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    assert(window != MAP_FAILED);
    assert(!mprotect(window + 0x10000, 0x200000, PROT_READ | PROT_WRITE));
    assert(!mprotect(window + UINT32_C(0xffff0000), 0x10000, PROT_READ | PROT_WRITE));
    readable[0] = writable[0] = UINT64_C(0x1fffffffe);
    readable[1023] = writable[1023] = UINT64_C(1) << 63;
    /* Compare spans independently of string scanning, including overflow,
       crossing granules, revoked access and the historical zero-size rule. */
    const uint32_t addresses[] = {0, 0x10000, 0x1ffff, 0x210000, 0xfffffff0};
    const uint32_t sizes[] = {0, 1, 4, 65536, UINT32_MAX};
    for (unsigned a = 0; a < sizeof(addresses)/sizeof(*addresses); ++a)
        for (unsigned n = 0; n < sizeof(sizes)/sizeof(*sizes); ++n)
            for (unsigned write = 0; write < 2; ++write) {
                int expected = valid(write ? writable : readable, addresses[a], sizes[n]);
                assert(sr_hle_window_valid(window, addresses[a], sizes[n], write) == expected);
                assert(!sr_hle_window_valid(NULL, addresses[a], sizes[n], write));
            }
    unsigned removed = 0;
    for (unsigned bounded = 0; bounded < 2; ++bounded) {
        memset(window + 0x1fff0, 'a', 80);
        window[0x20030] = 0;
        removed += compare(0x1fff0, bounded, 0);
        __atomic_fetch_and(readable, ~(UINT64_C(1) << 2), __ATOMIC_RELEASE);
        assert(!mprotect(window + 0x20000, SR_WINDOW_GRANULE, PROT_NONE));
        removed += compare(0x1fff0, bounded, 0);
        window[0x1ffff] = 0; /* Must not touch the inaccessible next granule. */
        removed += compare(0x1fff0, bounded, 0);
        __atomic_fetch_or(readable, UINT64_C(1) << 2, __ATOMIC_RELEASE);
        assert(!mprotect(window + 0x20000, SR_WINDOW_GRANULE, PROT_READ | PROT_WRITE));
        if (!bounded) {
            __atomic_fetch_and(writable, ~(UINT64_C(1) << 1), __ATOMIC_RELEASE);
            removed += compare(0x1fff0, 0, 1);
            __atomic_fetch_or(writable, UINT64_C(1) << 1, __ATOMIC_RELEASE);
            removed += compare(0x1fff0, 0, 1);
        }
        memset(window + UINT32_C(0xfffffff0), 'b', 16);
        removed += compare(UINT32_C(0xfffffff0), bounded, 0);
        window[UINT32_MAX] = 0;
        removed += compare(UINT32_C(0xfffffff0), bounded, 0);
        removed += compare(0, bounded, 0);
    }
    memset(window + 0x30000, 'c', SR_HLE_STRING_LIMIT + 1);
    window[0x30000 + SR_HLE_STRING_LIMIT] = 0;
    removed += compare(0x30000, 1, 0); /* NUL just beyond HLE's bound. */
    window[0x30000 + SR_HLE_STRING_LIMIT - 1] = 0;
    removed += compare(0x30000, 1, 0);
    assert(removed > 2000000);
    printf("boundary_reuse=PASS canonical_checks_removed=%u wrap=PASS revoke=PASS\n", removed);
    assert(!munmap(window, UINT64_C(1) << 32));
    return 0;
}
