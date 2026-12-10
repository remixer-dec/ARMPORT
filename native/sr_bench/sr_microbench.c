/* Driver for sr_microbench.S: prints one compact line per kernel with the
   best-of-N nanoseconds per iteration. FlagM kernels run only when the CPU
   reports FlagM (AT_HWCAP). Informational only; never a gate. */
#include <stdint.h>
#include <stdio.h>
#include <sys/auxv.h>
#include <time.h>

#ifndef HWCAP_FLAGM
#define HWCAP_FLAGM (1UL << 27)
#endif

void sr_bench_nzcv_none(uint64_t n);
void sr_bench_nzcv_base(uint64_t n);
void sr_bench_nzcv_flagm(uint64_t n);
void sr_bench_fpcr(uint64_t n, uint64_t mode);
void sr_bench_dispatch_prepare(uint32_t target);
void sr_bench_dispatch_old(uint64_t n, uint32_t target);
void sr_bench_dispatch_new(uint64_t n, uint32_t target);
void sr_bench_direct(uint64_t n);

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e9 + (double)t.tv_nsec;
}

#define BEST(label, n, call) do { \
    double best = 1e300; \
    for (int round = 0; round < 7; ++round) { \
        const double start = now(); call; const double elapsed = now() - start; \
        if (elapsed < best) best = elapsed; \
    } \
    printf("%s ns_per_iter=%.3f\n", label, best / (double)(n)); \
} while (0)

int main(void) {
    const uint64_t n = 20000000;
    const int flagm = (getauxval(AT_HWCAP) & HWCAP_FLAGM) != 0;
    printf("flagm=%d\n", flagm);
    BEST("nzcv_none", n, sr_bench_nzcv_none(n));
    BEST("nzcv_base", n, sr_bench_nzcv_base(n));
    if (flagm) BEST("nzcv_flagm", n, sr_bench_nzcv_flagm(n));
    const uint64_t runs = n / 18;
    BEST("fpcr_none_run18", runs, sr_bench_fpcr(runs, 0));
    BEST("fpcr_per_op_run18", runs, sr_bench_fpcr(runs, 1));
    BEST("fpcr_per_run_run18", runs, sr_bench_fpcr(runs, 2));
    const uint32_t target = 0x10003000;
    sr_bench_dispatch_prepare(target);
    BEST("call_direct", n, sr_bench_direct(n));
    BEST("dispatch_old", n, sr_bench_dispatch_old(n, target));
    BEST("dispatch_new", n, sr_bench_dispatch_new(n, target));
    return 0;
}
