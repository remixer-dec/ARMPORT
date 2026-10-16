#include "sr_runtime_internal.h"
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "embedded window check line=%d\n", __LINE__); return 1; } } while (0)
static uint32_t native_data = 1;
static const uint32_t native_constant = 42;
const struct sr_runtime_tables *sr_tables_for_guest(uint32_t address) { (void)address; return NULL; }

static int faults(volatile uint8_t *address, int write) {
    pid_t child = fork();
    if (child < 0) return 0;
    if (!child) { if (write) *address = 1; else (void)*address; _exit(0); }
    int status = 0;
    if (waitpid(child, &status, 0) != child) return 0;
    return WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV;
}

__attribute__((visibility("default"))) int embedded_window_test(void) {
    CHECK(sr_window_reserve() == 0);
    uint8_t *base = sr_window_base();
    CHECK(sr_window_reserve() == 0 && sr_window_base() == base);
    uint32_t data = 0, constant = 0;
    CHECK(sr_guest_address_in_window((uintptr_t)&native_data, &data));
    CHECK(sr_guest_address_in_window((uintptr_t)&native_constant, &constant));
    CHECK(sr_window_readable(data, 4) && sr_window_writable(data, 4));
    CHECK(sr_window_readable(constant, 4) && !sr_window_writable(constant, 4));
    CHECK(!sr_window_readable(0, 1) && faults(base, 0));
    CHECK(faults(base + SR_GUEST_HEAP_LO, 1));
    CHECK(faults(base + UINT64_C(0x100000000), 0));
    uint32_t page = data & ~(SR_WINDOW_GRANULE - 1);
    CHECK(sr_window_release(page, page + SR_WINDOW_GRANULE) == EINVAL);
    CHECK(sr_window_commit(page, page + SR_WINDOW_GRANULE, SR_PROT_NONE) == EINVAL);
    CHECK(sr_window_commit(SR_GUEST_HEAP_LO, SR_GUEST_HEAP_LO + SR_WINDOW_GRANULE, SR_PROT_READ_WRITE) == 0);
    base[SR_GUEST_HEAP_LO] = 17;
    CHECK(sr_window_writable(SR_GUEST_HEAP_LO, 1) && base[SR_GUEST_HEAP_LO] == 17);
    CHECK(sr_window_release(SR_GUEST_HEAP_LO, SR_GUEST_HEAP_LO + SR_WINDOW_GRANULE) == 0);
    CHECK(!sr_window_readable(SR_GUEST_HEAP_LO, 1) && faults(base + SR_GUEST_HEAP_LO, 0));
    native_data = native_constant;
    CHECK(native_data == 42);
    return 0;
}
