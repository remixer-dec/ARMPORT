#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static atomic_uint_fast64_t cas_counter;
static atomic_uint lock_word;
static uint64_t locked_counter;

struct worker_args {
    uint64_t cas_operations;
    uint64_t lock_operations;
};

static void* worker(void* raw) {
    const struct worker_args* args = (const struct worker_args*)raw;
    for (uint64_t index = 0; index < args->cas_operations; ++index) {
        uint64_t expected = atomic_load_explicit(&cas_counter, memory_order_relaxed);
        while (!atomic_compare_exchange_weak_explicit(
            &cas_counter, &expected, expected + 1U,
            memory_order_acq_rel, memory_order_relaxed)) {}
    }
    for (uint64_t index = 0; index < args->lock_operations; ++index) {
        while (atomic_exchange_explicit(&lock_word, 1U, memory_order_acquire) != 0U) {}
        ++locked_counter;
        atomic_store_explicit(&lock_word, 0U, memory_order_release);
    }
    return NULL;
}

int main(int argc, char** argv) {
    const uint64_t operations = argc > 1 ? strtoull(argv[1], NULL, 10) : UINT64_C(100000000);
    const unsigned threads = argc > 2 ? (unsigned)strtoul(argv[2], NULL, 10) : 4U;
    if (operations < 2U || threads == 0U || operations % (2U * threads) != 0U) return 2;
    pthread_t* identifiers = calloc(threads, sizeof(*identifiers));
    struct worker_args* arguments = calloc(threads, sizeof(*arguments));
    if (identifiers == NULL || arguments == NULL) return 3;
    const uint64_t each = operations / (2U * threads);
    for (unsigned index = 0; index < threads; ++index) {
        arguments[index].cas_operations = each;
        arguments[index].lock_operations = each;
        if (pthread_create(&identifiers[index], NULL, worker, &arguments[index]) != 0) return 4;
    }
    for (unsigned index = 0; index < threads; ++index) {
        if (pthread_join(identifiers[index], NULL) != 0) return 5;
    }
    const uint64_t expected = each * threads;
    const uint64_t actual_cas = atomic_load_explicit(&cas_counter, memory_order_relaxed);
    const uint64_t actual_locked = locked_counter;
    free(arguments);
    free(identifiers);
    if (actual_cas != expected || actual_locked != expected) {
        printf("sr-a6-exclusive-stress=FAIL operations=%llu lost=%llu\n",
               (unsigned long long)operations,
               (unsigned long long)((expected - actual_cas) + (expected - actual_locked)));
        return 1;
    }
    printf("sr-a6-exclusive-stress=PASS operations=%llu lost=0 threads=%u\n",
           (unsigned long long)operations, threads);
    return 0;
}
