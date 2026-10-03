/*
 * SR-C1 guest support image shims.
 *
 * These are the ARM32 definitions of the runtime symbols that the product
 * guest images import and that no guest image exports (derived from the
 * SR-D1 boundary ledger, never listed by hand here).  The NDK r23 archives
 * named by AD-6 define their copies of the __aeabi_mem* helpers and the
 * unwinder with hidden visibility, so they cannot be exported from a shared
 * object; build.sh records that provider diff.
 *
 * Every shim is specified from the ARM RTABI/EHABI and the reference device's
 * bionic behavior and is checked against the device's own libc.so by the
 * a32_support_equivalence_v1 worker capability.  The shims are plain guest
 * code: SR translates them exactly like MBExp and fmodex.
 *
 * Build rules (build.sh): ARM state, softfp, -fno-stack-protector (this image
 * defines __stack_chk_fail), and no unwind tables (see README.md).
 */

#include <android/log.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#include "sr_guest_support_abi.h"

/* SR_GUEST_SUPPORT_HOST_TEST compiles the same logic natively for the host
   unit test, which renames every exported symbol so glibc's are untouched. */
#if !defined(SR_GUEST_SUPPORT_HOST_TEST) && \
    (!defined(__arm__) || defined(__thumb__) || __SIZEOF_POINTER__ != 4)
#error "the SR guest support shims are built for ARM-state armeabi-v7a"
#endif

#define SR_EXPORT __attribute__((visibility("default")))

/* ------------------------------------------------------------------------ */
/* __gnu_Unwind_Find_exidx                                                  */
/* ------------------------------------------------------------------------ */

/* volatile: the prelinker or the loader writes this object before guest code
   runs; the compiler must never fold the build-time zero count. */
__attribute__((section(SR_SUPPORT_IMAGE_TABLE_SECTION), aligned(16), used,
               visibility("hidden")))
volatile struct sr_support_image_table sr_support_image_table = {
    .magic = SR_SUPPORT_IMAGE_TABLE_MAGIC,
    .version = SR_SUPPORT_IMAGE_TABLE_VERSION,
    .capacity = SR_SUPPORT_IMAGE_TABLE_CAPACITY,
    .count = 0U,
};

uintptr_t __gnu_Unwind_Find_exidx(uintptr_t pc, int *pcount) SR_EXPORT;

/* Bionic (Android 11): dl_unwind_find_exidx() -> find_containing_library().
   Found: *pcount = PT_ARM_EXIDX p_memsz / 8, return its address (0/0 when the
   module has no PT_ARM_EXIDX).  Not found: *pcount = 0, return 0. */
uintptr_t __gnu_Unwind_Find_exidx(uintptr_t pc, int *pcount) {
    const volatile struct sr_support_image_table *table = &sr_support_image_table;
    const uint32_t count = table->count;
    if (table->magic != SR_SUPPORT_IMAGE_TABLE_MAGIC ||
        table->version != SR_SUPPORT_IMAGE_TABLE_VERSION ||
        table->capacity != SR_SUPPORT_IMAGE_TABLE_CAPACITY ||
        count > SR_SUPPORT_IMAGE_TABLE_CAPACITY) {
        /* A corrupted table is never treated as "no module": that would turn
           every guest throw into a silent terminate. */
        abort();
    }
    for (uint32_t index = 0U; index < count; ++index) {
        const volatile struct sr_support_load_range *range = &table->ranges[index];
        if (pc >= range->start && pc < range->end) {
            *pcount = (int)range->exidx_count;
            return range->exidx;
        }
    }
    *pcount = 0;
    return 0U;
}

/* ------------------------------------------------------------------------ */
/* __cxa_atexit, __aeabi_atexit, __cxa_finalize                             */
/* ------------------------------------------------------------------------ */

/*
 * The reference device (Android 11) uses bionic's OpenBSD-derived
 * libc/stdlib/atexit.c.  The observable contract reproduced here:
 *
 *   - handlers run newest first;
 *   - __cxa_finalize(dso) runs only handlers registered with that dso, and
 *     __cxa_finalize(NULL) runs every remaining handler;
 *   - a handler is cleared before it is called and the lock is released
 *     around the call;
 *   - every successful registration advances a process-wide generation;
 *     each active __cxa_finalize scan independently observes that generation
 *     and restarts from the newest handler after a change, including when the
 *     registration happened inside a nested __cxa_finalize;
 *   - a NULL function is rejected with -1 and is not registered;
 *   - only an outermost __cxa_finalize(NULL) discards the whole list.
 *
 * Differences that are not guest-observable: bionic stores handlers in
 * mmap()ed pages with a reserved first slot and mprotect()s them; this image
 * uses a static first block plus malloc()ed blocks.  __cxa_finalize(NULL) does
 * not flush stdio (guest FILE objects are host handles; host exit() flushes)
 * and __cxa_finalize(dso) does not unregister pthread_atfork handlers (no
 * guest image imports pthread_atfork).
 */

struct sr_atexit_fn {
    void (*fn_ptr)(void *);
    void *fn_arg;
    void *fn_dso;
};

#define SR_ATEXIT_BLOCK_FNS 127U

struct sr_atexit_block {
    struct sr_atexit_block *next; /* older block */
    uint32_t ind;
    uint32_t max;
    struct sr_atexit_fn fns[SR_ATEXIT_BLOCK_FNS];
};

static struct sr_atexit_block sr_atexit_first;
static struct sr_atexit_block *sr_atexit_head;
static pthread_mutex_t sr_atexit_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t sr_atexit_generation;
static uint32_t sr_atexit_call_depth;

/* Caller holds sr_atexit_lock.  Returns the block receiving the next handler,
   or NULL when a new block cannot be allocated. */
static struct sr_atexit_block *sr_atexit_writable_block(void) {
    struct sr_atexit_block *block = sr_atexit_head;
    if (block != NULL && block->ind < block->max) return block;
    if (sr_atexit_head == NULL) {
        /* The static block is only ever the oldest block: it is taken when
           the list is empty and released by the list reset. */
        block = &sr_atexit_first;
    } else {
        block = (struct sr_atexit_block *)malloc(sizeof(*block));
        if (block == NULL) return NULL;
    }
    block->ind = 0U;
    block->max = SR_ATEXIT_BLOCK_FNS;
    block->next = sr_atexit_head;
    sr_atexit_head = block;
    return block;
}

static int sr_cxa_atexit_impl(void (*func)(void *), void *arg, void *dso) {
    if (func == NULL) return -1;
    int result = -1;
    pthread_mutex_lock(&sr_atexit_lock);
    struct sr_atexit_block *block = sr_atexit_writable_block();
    if (block != NULL) {
        struct sr_atexit_fn *slot = &block->fns[block->ind++];
        slot->fn_ptr = func;
        slot->fn_arg = arg;
        slot->fn_dso = dso;
        ++sr_atexit_generation;
        result = 0;
    }
    pthread_mutex_unlock(&sr_atexit_lock);
    return result;
}

static void sr_cxa_finalize_impl(void *dso) {
    pthread_mutex_lock(&sr_atexit_lock);
    ++sr_atexit_call_depth;
    uint64_t generation = sr_atexit_generation;
restart:
    for (struct sr_atexit_block *block = sr_atexit_head; block != NULL;
         block = block->next) {
        for (uint32_t n = block->ind; n-- > 0U;) {
            struct sr_atexit_fn *slot = &block->fns[n];
            if (slot->fn_ptr == NULL) continue;
            if (dso != NULL && dso != slot->fn_dso) continue;
            const struct sr_atexit_fn call = *slot;
            slot->fn_ptr = NULL;
            pthread_mutex_unlock(&sr_atexit_lock);
            call.fn_ptr(call.fn_arg);
            pthread_mutex_lock(&sr_atexit_lock);
            if (generation != sr_atexit_generation) {
                generation = sr_atexit_generation;
                goto restart;
            }
        }
    }
    --sr_atexit_call_depth;
    if (dso == NULL && sr_atexit_call_depth == 0U) {
        struct sr_atexit_block *block = sr_atexit_head;
        while (block != NULL) {
            struct sr_atexit_block *older = block->next;
            if (block != &sr_atexit_first) free(block);
            block = older;
        }
        sr_atexit_head = NULL;
    }
    pthread_mutex_unlock(&sr_atexit_lock);
}

int __cxa_atexit(void (*func)(void *), void *arg, void *dso) SR_EXPORT;
int __aeabi_atexit(void *object, void (*destructor)(void *), void *dso) SR_EXPORT;
void __cxa_finalize(void *dso) SR_EXPORT;

int __cxa_atexit(void (*func)(void *), void *arg, void *dso) {
    return sr_cxa_atexit_impl(func, arg, dso);
}

/* C++ ABI for the ARM architecture, 3.2.4.3: note the argument order. */
int __aeabi_atexit(void *object, void (*destructor)(void *), void *dso) {
    return sr_cxa_atexit_impl(destructor, object, dso);
}

void __cxa_finalize(void *dso) {
    sr_cxa_finalize_impl(dso);
}

/* ------------------------------------------------------------------------ */
/* __stack_chk_fail                                                         */
/* ------------------------------------------------------------------------ */

void __stack_chk_fail(void) SR_EXPORT __attribute__((noreturn));

/* Bionic: async_safe_fatal("stack corruption detected (-fstack-protector)"),
   which logs at FATAL under the "libc" tag and aborts. */
void __stack_chk_fail(void) {
    __android_log_write(ANDROID_LOG_FATAL, "libc",
                        "stack corruption detected (-fstack-protector)");
    abort();
}
