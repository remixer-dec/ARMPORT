/* BENCHMARK ONLY: put compiler-rt's per-thread address-array lookup behind
 * the helper. Unlike the last-variable cache, all eight variables hit here.
 * Compiler-rt still owns the array, variable initialization and allocation.
 * Its pthread calls are wrapped only inside this isolated probe DSO.
 * Thread-exit/destructor ordering and module unload need a separate contract
 * before any such mirror could be used in production. */
#include <pthread.h>
#include <stdint.h>

typedef void **(*slots_function)(void);
static slots_function helper_slots;
extern void *__real_pthread_getspecific(pthread_key_t key);
extern int __real_pthread_setspecific(pthread_key_t key, const void *value);

__attribute__((visibility("default"))) void probe_bind(slots_function slots) {
    __atomic_store_n(&helper_slots, slots, __ATOMIC_RELEASE);
}

void *__wrap_pthread_getspecific(pthread_key_t key) {
    slots_function slots = __atomic_load_n(&helper_slots, __ATOMIC_ACQUIRE);
    if (!slots) return __real_pthread_getspecific(key);
    void **cache = slots();
    void *tag = (void *)((uintptr_t)key + 1);
    if (cache[3] == tag) return cache[4];
    void *value = __real_pthread_getspecific(key);
    cache[3] = tag;
    cache[4] = value;
    return value;
}

int __wrap_pthread_setspecific(pthread_key_t key, const void *value) {
    int status = __real_pthread_setspecific(key, value);
    slots_function slots = __atomic_load_n(&helper_slots, __ATOMIC_ACQUIRE);
    if (!status && slots) {
        void **cache = slots();
        cache[3] = (void *)((uintptr_t)key + 1);
        cache[4] = (void *)value;
    }
    return status;
}
