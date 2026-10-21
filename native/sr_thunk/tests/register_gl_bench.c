#define _POSIX_C_SOURCE 200809L
#include "sr_runtime.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static volatile uint64_t sink;
static uint32_t bits(float value) { uint32_t out; memcpy(&out, &value, 4); return out; }
void glBindBuffer(uint32_t a, uint32_t b) { sink += a ^ b; }
void glUniform1f(uint32_t a, float b) { sink += a ^ bits(b); }
void glClearColor(float a, float b, float c, float d) {
    sink += bits(a) ^ bits(b) ^ bits(c) ^ bits(d);
}
/* These register-only APIs must never use guest pointers or errno. */
int sr_rt_window_readable(uint32_t a, uint32_t n) { (void)a; (void)n; abort(); }
int sr_rt_window_writable(uint32_t a, uint32_t n) { (void)a; (void)n; abort(); }
int sr_rt_capture_host_errno(void) { abort(); }

typedef void (*target)(void);
extern void sr_thunk_glBindBuffer(void), sr_full_glBindBuffer(void);
extern void sr_thunk_glUniform1f(void), sr_full_glUniform1f(void);
extern void sr_thunk_glClearColor(void), sr_full_glClearColor(void);
extern void sr_measure_calls(target, struct sr_thread_context *, const uint32_t *, uint64_t);
static double now(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC_RAW, &t);
    return (double)t.tv_sec * 1e9 + t.tv_nsec;
}
static int compare(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y);
}
int main(int argc, char **argv) {
    assert(argc == 2);
    uint64_t iterations = strtoull(argv[1], NULL, 10);
    assert(iterations >= 10000 && iterations <= 5000000);
    const char *names[] = {"glBindBuffer", "glUniform1f", "glClearColor"};
    target functions[3][2] = {{sr_full_glBindBuffer, sr_thunk_glBindBuffer},
        {sr_full_glUniform1f, sr_thunk_glUniform1f}, {sr_full_glClearColor, sr_thunk_glClearColor}};
    uint32_t inputs[3][4] = {{0x8892, 123, 0, 0}, {3, 0x3e800000, 0, 0},
                           {0x3f000000, 0x3f800000, 0x3e800000, 0x3f400000}};
    struct sr_thread_context context = {0};
    for (unsigned i = 0; i < 3; ++i) {
        double samples[2][7]; uint64_t checksum[2] = {0};
        for (unsigned round = 0; round < 7; ++round) {
            for (unsigned order = 0; order < 2; ++order) {
                unsigned mode = order ^ (round & 1);
                sink = 0;
                double start = now();
                sr_measure_calls(functions[i][mode], &context, inputs[i], iterations);
                samples[mode][round] = (now() - start) / iterations;
                checksum[mode] = sink;
            }
            assert(checksum[0] == checksum[1]);
        }
        for (unsigned mode = 0; mode < 2; ++mode) qsort(samples[mode], 7, sizeof(double), compare);
        printf("%s %.3f %.3f\n", names[i], samples[0][3], samples[1][3]);
    }
    return 0;
}
