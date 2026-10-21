/* BENCHMARK ONLY. Link-wrap the probe's compiler-generated emutls calls.
 * This measures an optimistic last-variable cache, not a supported emutls ABI.
 * The original compiler-rt still allocates, initializes and owns all values.
 * No unload/reload, C++ destruction, signal or mixed-runtime contract is made. */
typedef void **(*slots_function)(void);
static slots_function helper_slots;
extern void *__real___emutls_get_address(void *control);

__attribute__((visibility("default"))) void probe_bind(slots_function slots) {
    __atomic_store_n(&helper_slots, slots, __ATOMIC_RELEASE);
}

void *__wrap___emutls_get_address(void *control) {
    slots_function slots = __atomic_load_n(&helper_slots, __ATOMIC_ACQUIRE);
    if (!slots) return __real___emutls_get_address(control);
    /* Slots 1/2 are private to this isolated benchmark process. */
    void **cache = slots();
    if (cache[1] == control) return cache[2];
    void *value = __real___emutls_get_address(control);
    cache[1] = control;
    cache[2] = value;
    return value;
}
