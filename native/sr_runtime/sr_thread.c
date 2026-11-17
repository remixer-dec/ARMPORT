/*
 * SR-C3 thread contexts.
 *
 * Every host thread that enters guest code owns one context (reachable by
 * x15 in translated code) and one guest stack slot in
 * [SR_GUEST_STACKS_LO, SR_GUEST_STACKS_HI): a never-committed 64 KiB guard
 * granule below a committed stack whose top SR_GUEST_TLS_BYTES hold the
 * guest TLS block (pre-Q bionic ARM32 layout: slot 0 self, slot 1 thread
 * handle, slot 2 errno).  The context itself is host memory: it holds host
 * pointers and is never guest-visible.
 */

#include "sr_runtime_internal.h"
#include "sr_tls29.h"

#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#if defined(__ANDROID__)
#include <android/api-level.h>
#include <dlfcn.h>
#endif

#define SR_STACK_GRANULES ((SR_GUEST_STACKS_HI - SR_GUEST_STACKS_LO) / SR_WINDOW_GRANULE)
#define SR_SIGNAL_STACK_BYTES (64U * 1024U)
#define SR_MAX_CONTEXTS 1024U
#define SR_TLS_SLOT_SELF 0U
#define SR_TLS_SLOT_THREAD 1U
#define SR_TLS_SLOT_ERRNO 2U

/* Keep libc's stack_t out of the published translator context layout. */
struct sr_owned_thread_context {
    struct sr_thread_context context;
    stack_t previous_signal_stack;
};

static struct {
    pthread_mutex_t lock;
    pthread_key_t key;
    bool ready;
    uint64_t used[SR_STACK_GRANULES / 64U];
    uint64_t registry_used[SR_MAX_CONTEXTS / 64U];
    /* Registry read lock-free by signal handlers: entries are published
       with release stores and cleared before the context is freed. */
    struct sr_thread_context *_Atomic live[SR_MAX_CONTEXTS];
    uint32_t live_count;
    uint32_t next_ordinal;
} sr_threads = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
};

/* The current context is read on every hook entry, original call and guest
 * call. A __thread here would be emulated (sr_tls29.h), so the context key
 * itself is read instead: one pthread_getspecific, without emutls' own call.
 * On Android 10+ a libthreadbooster.so slot mirrors it in native TLS, when
 * the APK ships it (remote-build.sh --thread-booster). The key stays
 * the owner: it is what thread exit cleans up, and reading it never
 * allocates, so peek (signal handlers) always reads it. */
static void **(*sr_tls29_slots)(void);

static void sr_tls29_bind(void) {
#if defined(__ANDROID__)
    if (android_get_device_api_level() < 29) return;
    void *helper = dlopen(SR_TLS29_LIBRARY, RTLD_NOW | RTLD_LOCAL);
    if (helper == NULL) return;
    unsigned (*abi)(void) = (unsigned (*)(void))dlsym(helper, SR_TLS29_ABI_SYMBOL);
    void **(*slots)(void) = (void **(*)(void))dlsym(helper, SR_TLS29_SLOTS_SYMBOL);
    if (abi == NULL || slots == NULL || abi() != SR_TLS29_ABI) {
        sr_log(SR_LOG_WARN, "native TLS helper has a different ABI");
        dlclose(helper);
        return;
    }
    /* Never closed: every thread's slots live in it. */
    __atomic_store_n(&sr_tls29_slots, slots, __ATOMIC_RELEASE);
#endif
}

void **sr_rt_native_tls_slots(void) {
    void **(*slots)(void) = __atomic_load_n(&sr_tls29_slots, __ATOMIC_ACQUIRE);
    return slots != NULL ? slots() : NULL;
}

static struct sr_thread_context *sr_current_get(void) {
    void **(*slots)(void) = __atomic_load_n(&sr_tls29_slots, __ATOMIC_ACQUIRE);
    if (slots != NULL) return slots()[SR_TLS29_SLOT_THREAD_CONTEXT];
    if (!__atomic_load_n(&sr_threads.ready, __ATOMIC_ACQUIRE)) return NULL;
    return pthread_getspecific(sr_threads.key);
}

static void sr_current_set(struct sr_thread_context *context) {
    void **(*slots)(void) = __atomic_load_n(&sr_tls29_slots, __ATOMIC_ACQUIRE);
    if (slots != NULL) slots()[SR_TLS29_SLOT_THREAD_CONTEXT] = context;
    pthread_setspecific(sr_threads.key, context);
}

static bool sr_granule_used(uint32_t granule) {
    return (sr_threads.used[granule / 64U] >> (granule % 64U)) & 1U;
}

static void sr_granules_mark(uint32_t first, uint32_t count, bool used) {
    for (uint32_t granule = first; granule < first + count; ++granule) {
        const uint64_t mask = UINT64_C(1) << (granule % 64U);
        if (used) sr_threads.used[granule / 64U] |= mask;
        else sr_threads.used[granule / 64U] &= ~mask;
    }
}

static bool sr_registry_slot_used(uint32_t slot) {
    return (sr_threads.registry_used[slot / 64U] >> (slot % 64U)) & 1U;
}

static void sr_registry_slot_mark(uint32_t slot, bool used) {
    const uint64_t mask = UINT64_C(1) << (slot % 64U);
    if (used) sr_threads.registry_used[slot / 64U] |= mask;
    else sr_threads.registry_used[slot / 64U] &= ~mask;
}

/* First fit for `count` free granules; caller holds the lock. */
static int64_t sr_granules_find(uint32_t count) {
    uint32_t run = 0;
    for (uint32_t granule = 0; granule < SR_STACK_GRANULES; ++granule) {
        run = sr_granule_used(granule) ? 0 : run + 1U;
        if (run == count) return (int64_t)granule + 1 - count;
    }
    return -1;
}

static void sr_thread_destructor(void *value) {
    struct sr_thread_context *context = value;
    /* Native exit can abandon translated frames. This callback is invoked
     * only at native TLS teardown; explicit live-entry releases still reject. */
    context->entry_depth = 0;
    context->shadow_stack_pointer = 0;
    sr_thread_context_release(context);
}

int sr_thread_initialize(void) {
    pthread_mutex_lock(&sr_threads.lock);
    int result = 0;
    if (!sr_threads.ready) {
        result = pthread_key_create(&sr_threads.key, sr_thread_destructor);
        if (result == 0) sr_tls29_bind();
        __atomic_store_n(&sr_threads.ready, result == 0, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&sr_threads.lock);
    return result;
}

static void sr_signal_stack_install(struct sr_thread_context *context) {
    void *stack = mmap(NULL, SR_SIGNAL_STACK_BYTES, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stack == MAP_FAILED) return;
    stack_t alternate = {.ss_sp = stack, .ss_size = SR_SIGNAL_STACK_BYTES, .ss_flags = 0};
    struct sr_owned_thread_context *owner = (struct sr_owned_thread_context *)context;
    if (sigaltstack(&alternate, &owner->previous_signal_stack) != 0) {
        munmap(stack, SR_SIGNAL_STACK_BYTES);
        return;
    }
    context->signal_stack = (uint64_t)(uintptr_t)stack;
}

static void sr_signal_stack_remove(struct sr_thread_context *context) {
    if (context->signal_stack == 0) return;
    stack_t current;
    if (sigaltstack(NULL, &current) != 0) return;
    if (!(current.ss_flags & SS_DISABLE) &&
        (uintptr_t)current.ss_sp == (uintptr_t)context->signal_stack) {
        struct sr_owned_thread_context *owner = (struct sr_owned_thread_context *)context;
        if (sigaltstack(&owner->previous_signal_stack, NULL) != 0) return;
    }
    munmap((void *)(uintptr_t)context->signal_stack, SR_SIGNAL_STACK_BYTES);
    context->signal_stack = 0;
}

struct sr_thread_context *sr_thread_context_create(uint32_t stack_bytes) {
    if (!sr_threads.ready || sr_state.window == NULL) {
        errno = EINVAL;
        return NULL;
    }
    if (sr_thread_context_peek() != NULL) {
        errno = EBUSY;
        return NULL;
    }
    if (stack_bytes < SR_WINDOW_GRANULE) stack_bytes = SR_WINDOW_GRANULE;
    const uint64_t granules = ((uint64_t)stack_bytes + SR_WINDOW_GRANULE - 1U) / SR_WINDOW_GRANULE;
    if (granules + 1U > SR_STACK_GRANULES) {
        errno = ENOMEM;
        return NULL;
    }
    struct sr_owned_thread_context *owner = NULL;
    if (posix_memalign((void **)&owner, 64, sizeof(*owner)) != 0) {
        errno = ENOMEM;
        return NULL;
    }
    memset(owner, 0, sizeof(*owner));
    struct sr_thread_context *context = &owner->context;
    pthread_mutex_lock(&sr_threads.lock);
    const int64_t first = sr_granules_find((uint32_t)granules + 1U);
    uint32_t slot = SR_MAX_CONTEXTS;
    for (uint32_t index = 0; first >= 0 && index < SR_MAX_CONTEXTS; ++index) {
        if (!sr_registry_slot_used(index)) {
            slot = index;
            break;
        }
    }
    if (first < 0 || slot == SR_MAX_CONTEXTS) {
        pthread_mutex_unlock(&sr_threads.lock);
        free(context);
        errno = ENOMEM;
        return NULL;
    }
    sr_granules_mark((uint32_t)first, (uint32_t)granules + 1U, true);
    sr_registry_slot_mark(slot, true);
    context->thread_ordinal = ++sr_threads.next_ordinal;
    pthread_mutex_unlock(&sr_threads.lock);

    const uint32_t guard_low = SR_GUEST_STACKS_LO + (uint32_t)first * SR_WINDOW_GRANULE;
    const uint32_t stack_low = guard_low + SR_WINDOW_GRANULE;
    const uint32_t stack_end = stack_low + (uint32_t)granules * SR_WINDOW_GRANULE;
    if (sr_window_commit(stack_low, stack_end, SR_PROT_READ_WRITE) != 0) {
        pthread_mutex_lock(&sr_threads.lock);
        sr_granules_mark((uint32_t)first, (uint32_t)granules + 1U, false);
        sr_registry_slot_mark(slot, false);
        pthread_mutex_unlock(&sr_threads.lock);
        free(context);
        errno = ENOMEM;
        return NULL;
    }
    const uint32_t tls = stack_end - SR_GUEST_TLS_BYTES;
    uint32_t *slots = sr_guest_pointer(tls);
    memset(slots, 0, SR_GUEST_TLS_BYTES);
    slots[SR_TLS_SLOT_SELF] = tls;
    slots[SR_TLS_SLOT_THREAD] = context->thread_ordinal; /* a handle, never a host pointer */
    context->fpscr_image = sr_state.initial_fpscr;
    context->tpidruro = tls;
    context->errno_slot_address = tls + SR_TLS_SLOT_ERRNO * sizeof(uint32_t);
    context->magic = SR_CTX_MAGIC_VALUE;
    context->guest_sp = tls; /* 8-byte aligned: AAPCS public interface */
    context->stack_low = stack_low;
    context->stack_high = tls;
    context->guard_low = guard_low;
    context->stack_granules = (uint32_t)granules;
    context->host_thread = (uint64_t)pthread_self();
    sr_signal_stack_install(context);

    pthread_mutex_lock(&sr_threads.lock);
    atomic_store_explicit(&sr_threads.live[slot], context, memory_order_release);
    ++sr_threads.live_count;
    pthread_mutex_unlock(&sr_threads.lock);
    sr_current_set(context);
    return context;
}

struct sr_thread_context *sr_thread_context_current(void) {
    struct sr_thread_context *context = sr_current_get();
    if (context != NULL) return context;
    return sr_thread_context_create(SR_THREAD_STACK_DEFAULT);
}

struct sr_thread_context *sr_thread_context_peek(void) {
    if (!__atomic_load_n(&sr_threads.ready, __ATOMIC_ACQUIRE)) return NULL;
    return pthread_getspecific(sr_threads.key);
}

int sr_rt_call_guest_thread_destructor(struct sr_guest_call *call) {
    /* Native TLS key order is unspecified. If the context owner has already
     * run, keep this callback's fresh context local to this invocation. A key
     * rearmed on the last native destructor round would otherwise leak it. */
    const bool temporary = sr_thread_context_peek() == NULL;
    struct sr_thread_context *context = sr_thread_context_current();
    if (context == NULL) return SR_CALL_NO_CONTEXT;
    context->entry_depth = 0;
    context->shadow_stack_pointer = 0;
    context->guest_sp = context->stack_high;
    int status = sr_call_guest(call);
    if (temporary) sr_thread_context_release(context);
    return status;
}

void sr_thread_context_release(struct sr_thread_context *context) {
    if (context == NULL || context->magic != SR_CTX_MAGIC_VALUE) return;
    if (context->host_thread != (uint64_t)pthread_self()) {
        sr_log(SR_LOG_ERROR, "thread context %u released by a foreign thread",
               context->thread_ordinal);
        return;
    }
    if (context->entry_depth != 0) {
        sr_log(SR_LOG_ERROR, "thread context %u released inside guest code",
               context->thread_ordinal);
        return;
    }
    /* At thread exit the key already reads null; the slot may not. */
    if (sr_current_get() == context || sr_thread_context_peek() == context) sr_current_set(NULL);
    pthread_mutex_lock(&sr_threads.lock);
    for (uint32_t index = 0; index < SR_MAX_CONTEXTS; ++index) {
        if (atomic_load(&sr_threads.live[index]) == context) {
            atomic_store_explicit(&sr_threads.live[index], NULL, memory_order_release);
            sr_registry_slot_mark(index, false);
            --sr_threads.live_count;
            break;
        }
    }
    pthread_mutex_unlock(&sr_threads.lock);
    const uint32_t stack_end = context->stack_low + context->stack_granules * SR_WINDOW_GRANULE;
    /* Fresh PROT_NONE pages: a later owner of the slot starts from zero. */
    sr_window_release(context->stack_low, stack_end);
    pthread_mutex_lock(&sr_threads.lock);
    sr_granules_mark((context->guard_low - SR_GUEST_STACKS_LO) / SR_WINDOW_GRANULE,
                     context->stack_granules + 1U, false);
    pthread_mutex_unlock(&sr_threads.lock);
    sr_signal_stack_remove(context);
    context->magic = 0;
    free(context);
}

uint32_t sr_thread_context_live_count(void) {
    pthread_mutex_lock(&sr_threads.lock);
    const uint32_t count = sr_threads.live_count;
    pthread_mutex_unlock(&sr_threads.lock);
    return count;
}

bool sr_thread_context_registered(const struct sr_thread_context *context) {
    if (context == NULL) return false;
    for (uint32_t index = 0; index < SR_MAX_CONTEXTS; ++index) {
        if (atomic_load_explicit(&sr_threads.live[index], memory_order_acquire) == context) {
            return context->magic == SR_CTX_MAGIC_VALUE;
        }
    }
    return false;
}

int sr_thread_validate(void) {
    pthread_mutex_lock(&sr_threads.lock);
    uint64_t claimed = 0;
    uint32_t counted = 0;
    int result = 0;
    uint32_t reason = 0;
    uint32_t reason_index = 0;
    uint64_t seen[SR_STACK_GRANULES / 64U] = {0};
    for (uint32_t index = 0; index < SR_MAX_CONTEXTS && result == 0; ++index) {
        const struct sr_thread_context *context = atomic_load(&sr_threads.live[index]);
        if (context == NULL) continue;
        ++counted;
        const uint32_t first = (context->guard_low - SR_GUEST_STACKS_LO) / SR_WINDOW_GRANULE;
        const uint32_t count = context->stack_granules + 1U;
        const uint32_t stack_end = context->stack_low + context->stack_granules * SR_WINDOW_GRANULE;
        uint32_t self = 0;
        if (!sr_registry_slot_used(index) || context->magic != SR_CTX_MAGIC_VALUE ||
            context->guard_low < SR_GUEST_STACKS_LO ||
            (uint64_t)first + count > SR_STACK_GRANULES ||
            context->stack_low != context->guard_low + SR_WINDOW_GRANULE ||
            context->stack_high != stack_end - SR_GUEST_TLS_BYTES ||
            context->tpidruro != context->stack_high ||
            context->errno_slot_address != context->stack_high + 8U) {
            result = -1;
            reason = 1;
            reason_index = index;
            break;
        }
        if (!sr_window_writable(context->stack_low, stack_end - context->stack_low)) {
            result = -1;
            reason = 2;
            reason_index = index;
            break;
        }
        if (sr_window_readable(context->guard_low, SR_WINDOW_GRANULE)) {
            result = -1;
            reason = 3;
            reason_index = index;
            break;
        }
        if (!sr_guest_read_u32(context->stack_high, &self) || self != context->stack_high) {
            result = -1;
            reason = 4;
            reason_index = index;
            break;
        }
        for (uint32_t granule = first; granule < first + count; ++granule) {
            const uint64_t mask = UINT64_C(1) << (granule % 64U);
            if (!sr_granule_used(granule) || (seen[granule / 64U] & mask) != 0) {
                result = -1;
                reason = 5;
                reason_index = index;
                break;
            }
            seen[granule / 64U] |= mask;
        }
        claimed += count;
    }
    uint64_t marked = 0;
    uint64_t registry_marked = 0;
    for (uint32_t word = 0; word < SR_STACK_GRANULES / 64U; ++word) {
        marked += (uint64_t)__builtin_popcountll(sr_threads.used[word]);
    }
    for (uint32_t word = 0; word < SR_MAX_CONTEXTS / 64U; ++word) {
        registry_marked += (uint64_t)__builtin_popcountll(sr_threads.registry_used[word]);
    }
    if (result == 0 && (counted != sr_threads.live_count || marked != claimed ||
                        registry_marked != sr_threads.live_count)) {
        result = -1;
        reason = 6;
    }
    if (result != 0) {
        sr_log(SR_LOG_ERROR,
               "thread registry invalid: reason=%u slot=%u counted=%u live=%u marked=%llu claimed=%llu",
               reason, reason_index, counted, sr_threads.live_count,
               (unsigned long long)marked, (unsigned long long)claimed);
    }
    pthread_mutex_unlock(&sr_threads.lock);
    return result;
}
int sr_rt_capture_host_errno(void) {
    return errno;
}
