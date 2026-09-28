#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define SR_WINDOW_RESERVATION_BYTES (UINT64_C(0x100000000) + UINT64_C(0x10000))

static uint64_t monotonic_ns(void) {
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) return 0;
    return (uint64_t)value.tv_sec * UINT64_C(1000000000) + (uint64_t)value.tv_nsec;
}

int main(void) {
#if !defined(__aarch64__)
    return 64;
#else
    uint64_t platform_register = 0;
    __asm__ volatile("mov %0, x18" : "=r"(platform_register));
    void* reservation = mmap(NULL, (size_t)SR_WINDOW_RESERVATION_BYTES, PROT_NONE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    const int reservation_ok = reservation != MAP_FAILED;
    if (reservation_ok) munmap(reservation, (size_t)SR_WINDOW_RESERVATION_BYTES);

    volatile uint64_t state = UINT64_C(0x9e3779b97f4a7c15);
    uint64_t iterations = 0;
    const uint64_t start = monotonic_ns();
    uint64_t now = start;
    if (start == 0) return 70;
    do {
        for (unsigned index = 0; index < 100000U; ++index) {
            state ^= state << 7U;
            state ^= state >> 9U;
            state += UINT64_C(0x6a09e667f3bcc909);
        }
        iterations += 100000U;
        now = monotonic_ns();
    } while (now != 0 && now - start < UINT64_C(1000000000));
    if (now == 0 || now == start) return 70;
    const uint64_t rate = iterations * UINT64_C(1000000000) / (now - start);
    printf("{\"abi\":\"aarch64\",\"integer_loop_iterations_per_second\":%llu,"
           "\"window_reservation_succeeded\":%s,\"x18_in_use\":%s}",
           (unsigned long long)rate, reservation_ok ? "true" : "false",
           platform_register != 0 ? "true" : "false");
    return fflush(stdout) == 0 ? 0 : 74;
#endif
}
