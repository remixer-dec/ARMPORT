/* Linux AArch64 comparison. The Android/device draft is sr_tls_bench.c.
 * All timed paths include the same indirect reader call and value load.
 * Modules are dlopened after correctness workers exist. Warm timings rotate
 * method order, pin one CPU and check every measured batch's checksum. */
#define _GNU_SOURCE
#include "sr_tls29.h"
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct value { unsigned long initial; void *pointer; } __attribute__((aligned(64)));
typedef void *(*reader)(unsigned);
typedef void **(*slots_function)(void);
struct probe { reader read; struct value *(*address)(unsigned); } probes[4];
static void (*bind_cache)(slots_function);
static void (*bind_array)(slots_function);
static slots_function helper;
static void *helper_module;
static void *native_module;
static slots_function runtime_helper;
static slots_function absent_helper;
static int ready = 1;
static pthread_key_t key;
static pthread_barrier_t loaded, written;
static unsigned destroyed;
static struct value ordinary[8];

static void check(int ok, const char *reason) {
    if (!ok) { fprintf(stderr, "TLS_BENCH_FAIL %s\n", reason); exit(1); }
}
static uint64_t ns(void) {
    struct timespec now;
    check(clock_gettime(CLOCK_MONOTONIC_RAW, &now) == 0, "clock");
    return (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
}
static void cleanup(void *value) { free(value); __atomic_add_fetch(&destroyed, 1, __ATOMIC_RELAXED); }
static void initialize(unsigned id) {
    struct value *values = NULL;
    check(posix_memalign((void **)&values, 64, 8 * sizeof(*values)) == 0, "allocate");
    memset(values, 0, 8 * sizeof(*values));
    check(pthread_setspecific(key, values) == 0, "setspecific");
    helper()[0] = values;
    for (unsigned i = 0; i < 8; ++i) {
        values[i].pointer = (void *)(uintptr_t)(0x1000 + id * 16 + i);
        for (unsigned p = 0; p < 4; ++p) {
            struct value *v = probes[p].address(i);
            check((uintptr_t)v % 64 == 0, "TLS alignment");
            check(v->initial == 0x2468ace0 && v->pointer == NULL, "TLS initial template");
            v->pointer = values[i].pointer;
        }
    }
}
__attribute__((noinline)) static void *baseline_read(unsigned i) { return ordinary[i].pointer; }
__attribute__((noinline)) static void *key_read(unsigned i) {
    return ((struct value *)pthread_getspecific(key))[i].pointer;
}
__attribute__((noinline)) static void *helper_read(unsigned i) {
    return ((struct value *)helper()[0])[i].pointer;
}
/* Same acquire/branch/key lookup as sr_thread.c, followed by the common load. */
__attribute__((noinline)) static void *runtime_read(unsigned i) {
    slots_function slots = __atomic_load_n(&runtime_helper, __ATOMIC_ACQUIRE);
    struct value *v;
    if (slots) v = slots()[0];
    else if (!__atomic_load_n(&ready, __ATOMIC_ACQUIRE)) return NULL;
    else v = pthread_getspecific(key);
    return v[i].pointer;
}
__attribute__((noinline)) static void *fallback_read(unsigned i) {
    slots_function slots = __atomic_load_n(&absent_helper, __ATOMIC_ACQUIRE);
    struct value *v;
    if (slots) v = slots()[0];
    else if (!__atomic_load_n(&ready, __ATOMIC_ACQUIRE)) return NULL;
    else v = pthread_getspecific(key);
    return v[i].pointer;
}
static void *worker(void *arg) {
    unsigned id = (unsigned)(uintptr_t)arg;
    pthread_barrier_wait(&loaded);
    void *block = NULL;
    check(dlinfo(helper_module, RTLD_DI_TLS_DATA, &block) == 0 && block == NULL,
          "helper unexpectedly has static/preallocated TLS");
    check(dlinfo(native_module, RTLD_DI_TLS_DATA, &block) == 0 && block == NULL,
          "native probe unexpectedly has static/preallocated TLS");
    uint64_t start = ns();
    (void)helper();
    uint64_t helper_first = ns() - start;
    uint64_t first[4];
    for (unsigned p = 0; p < 4; ++p) {
        start = ns();
        check(probes[p].read(0) == NULL, "cold initialization");
        first[p] = ns() - start;
    }
    initialize(id);
    pthread_barrier_wait(&written);
    reader reads[] = {probes[0].read, probes[1].read, probes[2].read, probes[3].read,
                      key_read, helper_read, runtime_read, fallback_read};
    for (unsigned pass = 0; pass < 100; ++pass)
        for (unsigned r = 0; r < sizeof(reads) / sizeof(reads[0]); ++r)
            for (unsigned i = 0; i < 8; ++i)
                check(reads[r](i) == (void *)(uintptr_t)(0x1000 + id * 16 + i), "thread isolation");
    printf("cold thread=%u helper=%llu emutls=%llu native=%llu cache=%llu array=%llu ns\n", id,
           (unsigned long long)helper_first, (unsigned long long)first[0],
           (unsigned long long)first[1], (unsigned long long)first[2], (unsigned long long)first[3]);
    return NULL;
}
static void *load(const char *path) {
    void *module = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!module) { fprintf(stderr, "%s\n", dlerror()); exit(1); }
    return module; /* Remains loaded until process exit. */
}
static void *symbol(void *module, const char *name) {
    void *value = dlsym(module, name);
    check(value != NULL, name);
    return value;
}
struct method { const char *name; reader read; int cache_mode; };
static void prepare(const struct method *method) {
    bind_cache(method->cache_mode == 1 ? helper : NULL);
    bind_array(method->cache_mode == 2 ? helper : NULL);
}
static double measure(reader read, unsigned mask, unsigned long rounds, unsigned id) {
    uintptr_t sum = 0, expected = 0;
    for (unsigned i = 0; i <= mask; ++i) {
        unsigned long count = rounds / (mask + 1) + (i < rounds % (mask + 1));
        expected += count * (uintptr_t)(0x1000 + id * 16 + i);
    }
    uint64_t start = ns();
    for (unsigned long i = 0; i < rounds; ++i) {
        sum += (uintptr_t)read((unsigned)i & mask);
        __asm__ volatile("" : "+r"(sum));
    }
    uint64_t elapsed = ns() - start;
    check(sum == expected, "timed checksum");
    return (double)elapsed / rounds;
}
int main(int argc, char **argv) {
    check(argc == 4, "usage: sr_tls_host_bench ROUNDS PASSES CPU");
    unsigned long rounds = strtoul(argv[1], NULL, 10);
    unsigned passes = (unsigned)strtoul(argv[2], NULL, 10);
    int cpu = atoi(argv[3]);
    check(rounds >= 1000 && passes >= 3 && cpu >= 0 && cpu < CPU_SETSIZE, "arguments");
    cpu_set_t affinity;
    CPU_ZERO(&affinity); CPU_SET(cpu, &affinity);
    check(sched_setaffinity(0, sizeof(affinity), &affinity) == 0, "affinity");
    check(pthread_key_create(&key, cleanup) == 0, "key create");
    check(pthread_barrier_init(&loaded, NULL, 5) == 0, "barrier loaded");
    check(pthread_barrier_init(&written, NULL, 4) == 0, "barrier written");
    pthread_t threads[4];
    for (unsigned i = 0; i < 4; ++i)
        check(pthread_create(&threads[i], NULL, worker, (void *)(uintptr_t)(i + 1)) == 0, "create");
    void *module = load("./libthreadbooster.so");
    helper_module = module;
    unsigned (*abi)(void) = symbol(module, SR_TLS29_ABI_SYMBOL);
    check(abi() == SR_TLS29_ABI, "helper ABI");
    helper = symbol(module, SR_TLS29_SLOTS_SYMBOL);
    runtime_helper = helper;
    const char *paths[] = {"./emulated.so", "./native.so", "./automatic.so", "./array.so"};
    for (unsigned i = 0; i < 4; ++i) {
        module = load(paths[i]);
        if (i == 1) native_module = module;
        probes[i].read = symbol(module, "probe_read");
        probes[i].address = symbol(module, "probe_address");
        if (i == 2) bind_cache = symbol(module, "probe_bind");
        if (i == 3) bind_array = symbol(module, "probe_bind");
    }
    bind_cache(helper);
    bind_array(helper);
    pthread_barrier_wait(&loaded);
    for (unsigned i = 0; i < 4; ++i) check(pthread_join(threads[i], NULL) == 0, "join");
    check(destroyed == 4, "key destruction");
    /* Also test the automatic wrapper with the helper unavailable. */
    bind_cache(NULL);
    bind_array(NULL);
    initialize(0);
    for (unsigned i = 0; i < 8; ++i) {
        ordinary[i].pointer = (void *)(uintptr_t)(0x1000 + i);
        check(probes[2].read(i) == ordinary[i].pointer, "automatic fallback");
        check(probes[3].read(i) == ordinary[i].pointer, "array fallback");
    }
    struct method methods[] = {
        {"call_control", baseline_read, 0}, {"emutls", probes[0].read, 0},
        {"pthread_key", key_read, 0}, {"helper", helper_read, 0},
        {"runtime_helper", runtime_read, 0}, {"runtime_fallback", fallback_read, 0},
        {"native_rebuild", probes[1].read, 0},
        {"auto_cache", probes[2].read, 1}, {"auto_fallback", probes[2].read, 0},
        {"auto_array", probes[3].read, 2}, {"array_fallback", probes[3].read, 0},
    };
    unsigned count = sizeof(methods) / sizeof(methods[0]);
    printf("correctness PASS threads=4 variables=8 alignment=64 template=nonzero cleanup=4 fallback=PASS dynamic_tls=PASS cpu=%d\n", cpu);
    for (unsigned pass = 0; pass < passes; ++pass)
        for (unsigned shape = 0; shape < 2; ++shape)
            for (unsigned order = 0; order < count; ++order) {
                unsigned m = (order + pass + shape) % count;
                prepare(&methods[m]);
                (void)measure(methods[m].read, shape ? 7 : 0, 20000, 0);
                double elapsed = measure(methods[m].read, shape ? 7 : 0, rounds, 0);
                printf("sample pass=%u shape=%s method=%s ns=%.4f\n", pass,
                       shape ? "eight" : "single", methods[m].name, elapsed);
            }
    cleanup(pthread_getspecific(key));
    check(pthread_setspecific(key, NULL) == 0, "clear key");
    pthread_key_delete(key);
    return 0;
}
