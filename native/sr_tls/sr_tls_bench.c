/* Device benchmark for the thread-context lookup (sr_thread.c): the old
 * emulated thread-local, the pthread key used before Android 10, and the
 * libthreadbooster.so slot used from Android 10. Built for API 24 like the launcher.
 * Prints nanoseconds per lookup. */
#include "sr_tls29.h"

#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#define ROUNDS 50000000UL

static __thread void *emulated;
static pthread_key_t key;
static void **(*slots)(void);

/* Out of line, as in the runtime, so each round pays one whole lookup. */
__attribute__((noinline)) static void *emulated_get(void) { return emulated; }
__attribute__((noinline)) static void *keyed_get(void) { return pthread_getspecific(key); }
__attribute__((noinline)) static void *native_get(void) {
    return slots()[SR_TLS29_SLOT_THREAD_CONTEXT];
}

static double measure(void *(*get)(void)) {
    struct timespec start, end;
    uintptr_t sum = 0;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (unsigned long round = 0; round < ROUNDS; ++round) {
        sum += (uintptr_t)get();
        __asm__ volatile("" : "+r"(sum));
    }
    clock_gettime(CLOCK_MONOTONIC, &end);
    const double elapsed = (double)(end.tv_sec - start.tv_sec) * 1e9 +
                           (double)(end.tv_nsec - start.tv_nsec);
    return elapsed / (double)ROUNDS;
}

int main(void) {
    static int value;
    emulated = &value;
    if (pthread_key_create(&key, NULL) != 0 || pthread_setspecific(key, &value) != 0) return 1;
    void *helper = dlopen(SR_TLS29_LIBRARY, RTLD_NOW | RTLD_LOCAL);
    if (helper != NULL) {
        unsigned (*abi)(void) = (unsigned (*)(void))dlsym(helper, SR_TLS29_ABI_SYMBOL);
        slots = (void **(*)(void))dlsym(helper, SR_TLS29_SLOTS_SYMBOL);
        if (abi == NULL || abi() != SR_TLS29_ABI) slots = NULL;
        if (slots != NULL) slots()[SR_TLS29_SLOT_THREAD_CONTEXT] = &value;
    }
    for (int pass = 0; pass < 3; ++pass) {
        printf("emulated %.2f ns  pthread key %.2f ns", measure(emulated_get), measure(keyed_get));
        if (slots != NULL) printf("  libthreadbooster %.2f ns", measure(native_get));
        else printf("  libthreadbooster unavailable (%s)", helper == NULL ? dlerror() : "ABI");
        printf("\n");
    }
    return 0;
}
