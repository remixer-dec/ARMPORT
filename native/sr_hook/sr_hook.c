/* SR-M1 reference hook trampoline: install, chain, and uninstall. */

#include "sr_hook.h"
#include "sr_near_memory.h"

#include "sr_runtime.h"

#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define SR_HOOK_NOP UINT32_C(0xD503201F)
#define SR_HOOK_STUB_BYTES 32U
#define SR_HOOK_BRANCH_REACH (INT64_C(128) * 1024 * 1024 - 4)

/* The first SR_HOOK_* fields are read by sr_hook_trampoline.S. */
struct sr_hook {
    uint64_t function;           /* +0  replacement */
    uint64_t next;               /* +8  older hook's entry stub, or entry + 4 */
    uint64_t window;             /* +16 x28 for the original */
    uint8_t *entry;              /* patched recompiled entry */
    uint8_t *entry_stub;         /* target of the patched branch */
    uint8_t *original_stub;      /* returned as `original` */
    struct sr_hook *newer;
    struct sr_hook *older;
    bool installed;
    void *backend_handle;
    sr_hook_backend_uninstall backend_uninstall;
};

/* One entry chain per hooked recompiled entry, newest hook first. */
struct sr_hook_site {
    uint8_t *entry;
    struct sr_hook *newest;
    struct sr_hook_site *next_site;
};

extern const uint8_t sr_hook_stub_template[];
extern const uint8_t sr_hook_leaf_template[];
extern const uint8_t sr_hook_leaf_template_literal[];
extern const uint8_t sr_hook_leaf_template_end[];
extern const uint8_t sr_hook_direct_template[];
extern const uint8_t sr_hook_direct_template_literal[];
extern const uint8_t sr_hook_direct_template_end[];
extern const uint8_t sr_hook_direct_original_template[];
extern const uint8_t sr_hook_direct_original_literal[];
extern const uint8_t sr_hook_direct_original_end[];
void sr_hook_entry_common(void);
void sr_hook_original_common(void);

static pthread_mutex_t sr_hook_lock = PTHREAD_MUTEX_INITIALIZER;
static struct sr_hook_site *sr_hook_sites;

static size_t sr_hook_page_size(void) {
    const long value = sysconf(_SC_PAGESIZE);
    return value > 0 ? (size_t)value : 4096U;
}

static bool sr_hook_reachable(const uint8_t *from, const uint8_t *to) {
    const int64_t delta = (int64_t)((intptr_t)to - (intptr_t)from);
    return delta >= -SR_HOOK_BRANCH_REACH - 4 && delta <= SR_HOOK_BRANCH_REACH;
}

static int sr_hook_protect(uint8_t *address, size_t size, int protection) {
    const size_t page = sr_hook_page_size();
    uint8_t *low = (uint8_t *)((uintptr_t)address & ~(uintptr_t)(page - 1));
    uint8_t *high = (uint8_t *)(((uintptr_t)address + size + page - 1) &
                                ~(uintptr_t)(page - 1));
    return mprotect(low, (size_t)(high - low), protection) == 0 ? 0 : errno;
}

/* Map a fresh page within branch reach of `entry`, probing hint addresses
   outward.  A kernel that ignores the hint returns another address, which
   is released and the next hint tried. */
static uint8_t *sr_hook_map_near(const uint8_t *entry) {
    return sr_map_near((uintptr_t)entry, (uintptr_t)entry + 4, sr_hook_page_size());
}

static uint8_t *sr_hook_allocate_stubs(const uint8_t *entry, bool near) {
    const size_t page = sr_hook_page_size();
    /* Each install owns a fresh unpublished page. Writing a later hook must
       never remove execute permission from a page used by an earlier hook.
       External backends own their patch range; only the direct B needs near. */
    if (near) return sr_hook_map_near(entry);
    void *mapped = mmap(NULL, page, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return mapped == MAP_FAILED ? NULL : mapped;
}

static int sr_hook_write_stub(uint8_t *stub, const struct sr_hook *hook, void (*target)(void)) {
    int result = sr_hook_protect(stub, SR_HOOK_STUB_BYTES, PROT_READ | PROT_WRITE);
    if (result != 0) return result;
    memcpy(stub, sr_hook_stub_template, SR_HOOK_STUB_BYTES);
    const uint64_t record = (uint64_t)(uintptr_t)hook;
    const uint64_t code = (uint64_t)(uintptr_t)target;
    memcpy(stub + 16, &record, sizeof(record));
    memcpy(stub + 24, &code, sizeof(code));
    __builtin___clear_cache((char *)stub, (char *)stub + SR_HOOK_STUB_BYTES);
    return sr_hook_protect(stub, SR_HOOK_STUB_BYTES, PROT_READ | PROT_EXEC);
}

static uint32_t sr_hook_branch(const uint8_t *from, const uint8_t *to) {
    const int64_t delta = (int64_t)((intptr_t)to - (intptr_t)from) / 4;
    return UINT32_C(0x14000000) | ((uint32_t)delta & UINT32_C(0x03FFFFFF));
}

/* Rewrite the 4-byte patch site.  NOP <-> B is a permitted concurrent
   modification on AArch64, so threads already executing see either. */
static int sr_hook_patch(uint8_t *entry, uint32_t instruction) {
    int result = sr_hook_protect(entry, 4, PROT_READ | PROT_WRITE | PROT_EXEC);
    if (result != 0) return result;
    __atomic_store_n((uint32_t *)(void *)entry, instruction, __ATOMIC_RELEASE);
    __builtin___clear_cache((char *)entry, (char *)entry + 4);
    return sr_hook_protect(entry, 4, PROT_READ | PROT_EXEC);
}

static bool sr_hook_is_entry_frame(const uint8_t *entry) {
    static const uint32_t frame[3] = {
        UINT32_C(0xA9BE7BFD),    /* stp x29, x30, [sp, #-32]! */
        UINT32_C(0x910003FD),    /* mov x29, sp */
        UINT32_C(0xB90013AA),    /* str w10, [x29, #16] */
    };
    return memcmp(entry + 4, frame, sizeof(frame)) == 0;
}

static struct sr_hook_site *sr_hook_site_for(uint8_t *entry) {
    for (struct sr_hook_site *site = sr_hook_sites; site != NULL; site = site->next_site) {
        if (site->entry == entry) return site;
    }
    return NULL;
}

int sr_hook_install(void *entry_address, sr_hook_function replacement,
                    sr_hook_function *original, struct sr_hook **handle) {
    uint8_t *entry = entry_address;
    if (entry == NULL || replacement == NULL || original == NULL || handle == NULL ||
        ((uintptr_t)entry & 3U) != 0) return EINVAL;
    void *window = sr_rt_window_base();
    if (window == NULL) return EINVAL;
    pthread_mutex_lock(&sr_hook_lock);
    int result = 0;
    struct sr_hook_site *site = sr_hook_site_for(entry);
    uint32_t current;
    memcpy(&current, entry, sizeof(current));
    const uint32_t expected = site != NULL && site->newest != NULL ?
        sr_hook_branch(entry, site->newest->entry_stub) : SR_HOOK_NOP;
    if (!sr_hook_is_entry_frame(entry) || current != expected) {
        result = EINVAL;
        goto done;
    }
    struct sr_hook *hook = mmap(NULL, sizeof(*hook), PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *stubs = hook == MAP_FAILED ? NULL : sr_hook_allocate_stubs(entry, true);
    if (hook == MAP_FAILED || stubs == NULL) {
        if (hook != MAP_FAILED) munmap(hook, sizeof(*hook));
        result = ENOMEM;
        goto done;
    }
    if (site == NULL) {
        site = mmap(NULL, sizeof(*site), PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (site == MAP_FAILED) {
            munmap(hook, sizeof(*hook));
            result = ENOMEM;
            goto done;
        }
        *site = (struct sr_hook_site){.entry = entry, .next_site = sr_hook_sites};
        sr_hook_sites = site;
    }
    *hook = (struct sr_hook){
        .function = (uint64_t)(uintptr_t)replacement,
        .next = site->newest != NULL ? (uint64_t)(uintptr_t)site->newest->entry_stub :
                                       (uint64_t)(uintptr_t)(entry + 4),
        .window = (uint64_t)(uintptr_t)window,
        .entry = entry,
        .entry_stub = stubs,
        .original_stub = stubs + SR_HOOK_STUB_BYTES,
        .older = site->newest,
        .installed = true,
    };
    result = sr_hook_write_stub(hook->entry_stub, hook, sr_hook_entry_common);
    if (result == 0) result = sr_hook_write_stub(hook->original_stub, hook,
                                                 sr_hook_original_common);
    if (result == 0) result = sr_hook_patch(entry, sr_hook_branch(entry, hook->entry_stub));
    if (result != 0) goto done;
    if (site->newest != NULL) site->newest->newer = hook;
    site->newest = hook;
    *original = (sr_hook_function)(uintptr_t)hook->original_stub;
    *handle = hook;
done:
    pthread_mutex_unlock(&sr_hook_lock);
    return result;
}

/* A direct replacement is native code even when it follows the guest ABI.
   Publish its FP observation adapter before making the entry branch live. */
static int sr_hook_write_direct(uint8_t *island, const void *target, const void *original) {
    const size_t bytes = (size_t)(sr_hook_direct_template_end - sr_hook_direct_template);
    const size_t literal = (size_t)(sr_hook_direct_template_literal - sr_hook_direct_template);
    const size_t tail_bytes = (size_t)(sr_hook_direct_original_end - sr_hook_direct_original_template);
    const size_t tail_literal = (size_t)(sr_hook_direct_original_literal - sr_hook_direct_original_template);
    int result = sr_hook_protect(island, bytes + tail_bytes, PROT_READ | PROT_WRITE);
    if (result != 0) return result;
    const uint64_t address = (uint64_t)(uintptr_t)target;
    memcpy(island, sr_hook_direct_template, bytes);
    memcpy(island + literal, &address, sizeof(address));
    const uint64_t next = (uint64_t)(uintptr_t)original;
    memcpy(island + bytes, sr_hook_direct_original_template, tail_bytes);
    memcpy(island + bytes + tail_literal, &next, sizeof(next));
    __builtin___clear_cache((char *)island, (char *)island + bytes + tail_bytes);
    return sr_hook_protect(island, bytes + tail_bytes, PROT_READ | PROT_EXEC);
}

static int sr_hook_install_direct_impl(void *entry_address, void *target, void **original,
                                      struct sr_hook **handle, bool observe) {
    uint8_t *entry = entry_address;
    if (entry == NULL || target == NULL || original == NULL || handle == NULL ||
        ((uintptr_t)entry & 3U) != 0 || ((uintptr_t)target & 3U) != 0) return EINVAL;
    pthread_mutex_lock(&sr_hook_lock);
    int result = EINVAL;
    struct sr_hook *hook = MAP_FAILED;
    struct sr_hook_site *site = MAP_FAILED;
    uint8_t *island = NULL;
    uint8_t *branch_target = target;
    uint32_t current;
    memcpy(&current, entry, sizeof(current));
    /* A site whose hooks were all removed stays listed with no newest. */
    struct sr_hook_site *existing = sr_hook_site_for(entry);
    if (!sr_hook_is_entry_frame(entry) || current != SR_HOOK_NOP ||
        (existing != NULL && existing->newest != NULL)) goto done;
    hook = mmap(NULL, sizeof(*hook), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (existing == NULL)
        site = mmap(NULL, sizeof(*site), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    result = ENOMEM;
    if (hook == MAP_FAILED || (existing == NULL && site == MAP_FAILED)) goto done;
    if (observe) {
        island = sr_hook_map_near(entry);
        if (island == NULL) goto done;
        result = sr_hook_write_direct(island, target, entry + 4);
        if (result != 0) goto done;
        branch_target = island;
    } else if (!sr_hook_reachable(entry, branch_target)) {
        /* The only bypass is our already-observing, near-allocated leaf. */
        result = ERANGE;
        goto done;
    }
    *hook = (struct sr_hook){
        .function = (uint64_t)(uintptr_t)target,
        .next = (uint64_t)(uintptr_t)(entry + 4),
        .entry = entry,
        .entry_stub = branch_target,
        .installed = true,
    };
    result = sr_hook_patch(entry, sr_hook_branch(entry, branch_target));
    if (result != 0) goto done;
    if (existing != NULL) {
        existing->newest = hook;
    } else {
        *site = (struct sr_hook_site){.entry = entry, .newest = hook, .next_site = sr_hook_sites};
        sr_hook_sites = site;
    }
    *original = observe ? island + (sr_hook_direct_template_end - sr_hook_direct_template) : entry + 4;
    *handle = hook;
    hook = MAP_FAILED;
    site = MAP_FAILED;
    island = NULL;
done:
    if (hook != MAP_FAILED) munmap(hook, sizeof(*hook));
    if (site != MAP_FAILED) munmap(site, sizeof(*site));
    if (island != NULL) munmap(island, sr_hook_page_size());
    pthread_mutex_unlock(&sr_hook_lock);
    return result;
}

int sr_hook_install_direct(void *entry_address, void *target, void **original,
                           struct sr_hook **handle) {
    return sr_hook_install_direct_impl(entry_address, target, original, handle, true);
}

int sr_hook_install_leaf(void *entry_address, void *kernel, struct sr_hook **handle) {
    uint8_t *entry = entry_address;
    if (entry == NULL || kernel == NULL || handle == NULL) return EINVAL;
    /* A fresh page in branch reach of the entry holds this hook's stub. */
    uint8_t *stub = sr_hook_map_near(entry);
    if (stub == NULL) return ENOMEM;
    const size_t bytes = (size_t)(sr_hook_leaf_template_end - sr_hook_leaf_template);
    const size_t literal = (size_t)(sr_hook_leaf_template_literal - sr_hook_leaf_template);
    const uint64_t address = (uint64_t)(uintptr_t)kernel;
    memcpy(stub, sr_hook_leaf_template, bytes);
    memcpy(stub + literal, &address, sizeof(address));
    __builtin___clear_cache((char *)stub, (char *)stub + bytes);
    void *original = NULL;
    int result = sr_hook_protect(stub, bytes, PROT_READ | PROT_EXEC);
    if (result == 0) result = sr_hook_install_direct_impl(entry, stub, &original, handle, false);
    if (result != 0) munmap(stub, sr_hook_page_size());
    return result;
}

int sr_hook_install_guest(uint32_t guest, sr_hook_function replacement,
                          sr_hook_function *original, struct sr_hook **handle) {
    void *entry = sr_rt_guest_entry(guest);
    return entry == NULL ? ENOENT : sr_hook_install(entry, replacement, original, handle);
}

int sr_hook_install_backend(void *entry_address, sr_hook_function replacement,
                            sr_hook_function *original, struct sr_hook **handle,
                            sr_hook_backend_install install,
                            sr_hook_backend_uninstall uninstall) {
    uint8_t *entry = entry_address;
    if (entry == NULL || replacement == NULL || original == NULL || handle == NULL ||
        install == NULL || uninstall == NULL || ((uintptr_t)entry & 3U) != 0)
        return EINVAL;
    void *window = sr_rt_window_base();
    if (window == NULL) return EINVAL;
    pthread_mutex_lock(&sr_hook_lock);
    int result = EINVAL;
    uint32_t current;
    memcpy(&current, entry, sizeof(current));
    if (!sr_hook_is_entry_frame(entry) || current != SR_HOOK_NOP ||
        sr_hook_site_for(entry) != NULL) goto done;
    struct sr_hook *hook = mmap(NULL, sizeof(*hook), PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *stubs = hook == MAP_FAILED ? NULL : sr_hook_allocate_stubs(entry, false);
    if (hook == MAP_FAILED || stubs == NULL) {
        if (hook != MAP_FAILED) munmap(hook, sizeof(*hook));
        result = ENOMEM;
        goto done;
    }
    *hook = (struct sr_hook){
        .function = (uint64_t)(uintptr_t)replacement,
        .window = (uint64_t)(uintptr_t)window, .entry = entry,
        .entry_stub = stubs, .original_stub = stubs + SR_HOOK_STUB_BYTES,
        .backend_uninstall = uninstall,
    };
    result = sr_hook_write_stub(hook->entry_stub, hook, sr_hook_entry_common);
    if (result == 0) result = sr_hook_write_stub(hook->original_stub, hook, sr_hook_original_common);
    if (result != 0) goto done;
    void *guest_original = NULL;
    hook->backend_handle = install(entry, hook->entry_stub, &guest_original);
    if (hook->backend_handle == NULL) { result = EIO; goto done; }
    if (guest_original == NULL || ((uintptr_t)guest_original & 3U) != 0) {
        (void)uninstall(hook->backend_handle);
        result = EINVAL;
        goto done;
    }
    /* Target quiescence keeps the bridge unreachable until this binding is
       complete. Shared entry/original assembly remains prototype-independent. */
    __atomic_store_n(&hook->next, (uint64_t)(uintptr_t)guest_original, __ATOMIC_RELEASE);
    hook->installed = true;
    *original = (sr_hook_function)(uintptr_t)hook->original_stub;
    *handle = hook;
    result = 0;
done:
    pthread_mutex_unlock(&sr_hook_lock);
    return result;
}

int sr_hook_uninstall(struct sr_hook *hook) {
    if (hook == NULL) return EINVAL;
    pthread_mutex_lock(&sr_hook_lock);
    int result = 0;
    if (hook->backend_uninstall != NULL) {
        result = hook->installed ? hook->backend_uninstall(hook->backend_handle) : EINVAL;
        if (result == 0) hook->installed = false;
        pthread_mutex_unlock(&sr_hook_lock);
        return result;
    }
    struct sr_hook_site *site = hook->installed ? sr_hook_site_for(hook->entry) : NULL;
    if (site == NULL) {
        result = EINVAL;
        goto done;
    }
    if (hook->newer == NULL) {
        /* Newest: the patch site skips to the next older hook or back to
           the reserved nop. */
        const uint32_t instruction = hook->older != NULL ?
            sr_hook_branch(hook->entry, hook->older->entry_stub) : SR_HOOK_NOP;
        result = sr_hook_patch(hook->entry, instruction);
        if (result != 0) goto done;
        site->newest = hook->older;
    } else {
        __atomic_store_n(&hook->newer->next, hook->next, __ATOMIC_RELEASE);
        hook->newer->older = hook->older;
    }
    if (hook->older != NULL) hook->older->newer = hook->newer;
    hook->installed = false;
done:
    pthread_mutex_unlock(&sr_hook_lock);
    return result;
}

/* The embedded runtime's window state (sr_mod_window_view.c), linked into the
   same DSO: the granule checks below are sr_rt_window_readable/writable's,
   without their exported calls. Absent (weak) in builds without it. */
struct sr_mod_window_view {
    uint8_t *const *window;
    const uint64_t *readable;
    const uint64_t *writable;
};
extern const struct sr_mod_window_view sr_mod_window_view __attribute__((weak, visibility("hidden")));

static void *sr_hook_guest_span(uint64_t address, uint32_t bytes, bool writable) {
    if (!bytes || address + bytes > UINT64_C(0x100000000)) return NULL;
    if (&sr_mod_window_view != NULL) {
        uint8_t *const window = *sr_mod_window_view.window;
        if (window == NULL) return NULL;
        const uint64_t last = (address + bytes - 1U) / SR_WINDOW_GRANULE;
        for (uint64_t granule = address / SR_WINDOW_GRANULE; granule <= last; ++granule) {
            const uint64_t mask = UINT64_C(1) << (granule % 64U);
            if (!(__atomic_load_n(&sr_mod_window_view.readable[granule / 64U], __ATOMIC_ACQUIRE) & mask) ||
                (writable &&
                 !(__atomic_load_n(&sr_mod_window_view.writable[granule / 64U], __ATOMIC_ACQUIRE) & mask)))
                return NULL;
        }
        return window + address;
    }
    if (!sr_rt_window_readable((uint32_t)address, bytes) ||
        (writable && !sr_rt_window_writable((uint32_t)address, bytes))) return NULL;
    return (uint8_t *)sr_rt_window_base() + address;
}

static const struct sr_shadow_record *sr_hook_innermost_call(const struct sr_thread_context *context) {
    for (const struct sr_shadow_record *record =
             (const struct sr_shadow_record *)(uintptr_t)context->shadow_stack_pointer;
         record != NULL; record = record->link) {
        if (record->kind == SR_SHADOW_HOOK) return record;
    }
    return NULL;
}

#define SR_HOOK_STACK_WORDS 60U

/* The ARM32 stack words of one call made through sr_hook_call_original.
   Until another shadow record is pushed (a hook entry, guest call or the
   original's own boundary), they are the current call's stack arguments:
   sr_hook_stack_* reads and writes them, and the trampoline passes them on.
   So a framework chain link -- a typed entry called as the previous link's
   original -- reads the words it was called with, never a slot of whatever
   hooked call happens to be innermost. */
struct sr_hook_stage {
    uint64_t shadow;             /* context shadow stack when staged */
    uint32_t count;              /* words given or written */
    uint32_t reserved;
    uint32_t words[SR_HOOK_STACK_WORDS];
};

static struct sr_hook_stage *sr_hook_visible_stage(const struct sr_thread_context *context) {
    struct sr_hook_stage *stage = (struct sr_hook_stage *)(uintptr_t)context->hook_stage;
    return stage != NULL && stage->shadow == context->shadow_stack_pointer ? stage : NULL;
}

static void *sr_hook_stack_span(uint32_t index, uint32_t bytes, bool writable) {
    struct sr_thread_context *context = sr_rt_thread_context_current();
    if (context == NULL) return NULL;
    struct sr_hook_stage *stage = sr_hook_visible_stage(context);
    if (stage != NULL) {
        const uint64_t end = 4U * (uint64_t)index + bytes;
        if (!bytes || end > sizeof(stage->words)) return NULL;
        if (writable && stage->count < (end + 3U) / 4U) stage->count = (uint32_t)((end + 3U) / 4U);
        return (uint8_t *)stage->words + 4U * index;
    }
    const struct sr_shadow_record *record = sr_hook_innermost_call(context);
    if (record == NULL) return NULL;
    return sr_hook_guest_span((uint64_t)record->guest_sp_high + 4U * (uint64_t)index, bytes, writable);
}

/* ---- Original calls (sr_hook_original_common) ----------------------------- */

/* Laid out at offset 272 of sr_hook_original_common's frame. */
struct sr_hook_original_frame {
    uint32_t guest_sp;           /* context guest sp before the call */
    uint32_t restore_sp;         /* attached call: the caller's replaced words */
    uint32_t restore_count;
    uint32_t reserved;
    uint32_t saved[SR_HOOK_STACK_WORDS];
};
_Static_assert(sizeof(struct sr_hook_original_frame) == 256, "sr_hook_trampoline.S frame");

uint32_t sr_hook_original_enter(struct sr_thread_context *context, const struct sr_hook *hook,
                                struct sr_hook_original_frame *frame);
void sr_hook_original_leave(struct sr_thread_context *context,
                            const struct sr_hook_original_frame *frame);

__attribute__((noreturn)) static void sr_hook_fail(const char *reason, uint32_t guest) {
    sr_log(SR_LOG_ERROR, "SR-HOOK fatal: %s (guest 0x%08x)", reason, guest);
    abort();
}

/* The ARM32 sp for one call of `hook`'s original.

   Attached: this hook's own call is the innermost activation on the thread
   (its replacement continuing the call). The original runs on the caller's
   ARM32 stack, unchanged except for staged words, which replace the
   caller's argument words until sr_hook_original_leave restores them.

   Detached: anything else -- a replay from another hook's body, a call made
   while this hook's own original is still running guest code, a framework
   chain link's call, a mod thread. The original gets a fresh frame below
   everything live on the guest stack: the staged words, or for an unstaged
   caller the words it wrote into the innermost hooked call
   (sr_hook_stack_write*), else zeros. Nothing above the frame is written. */
uint32_t sr_hook_original_enter(struct sr_thread_context *context, const struct sr_hook *hook,
                                struct sr_hook_original_frame *frame) {
    const struct sr_hook_stage *stage = sr_hook_visible_stage(context);
    frame->guest_sp = context->guest_sp;
    frame->restore_count = 0;
    const struct sr_shadow_record *innermost =
        (const struct sr_shadow_record *)(uintptr_t)context->shadow_stack_pointer;
    uint32_t sp;
    if (innermost != NULL && innermost->kind == SR_SHADOW_HOOK &&
        innermost->reserved == (uint64_t)(uintptr_t)hook) {
        sp = innermost->guest_sp_high;
        if (stage != NULL && stage->count != 0) {
            uint8_t *span = sr_hook_guest_span(sp, 4U * stage->count, true);
            if (span == NULL) sr_hook_fail("original arguments outside the writable ARM32 stack", sp);
            memcpy(frame->saved, span, 4U * stage->count);
            memcpy(span, stage->words, 4U * stage->count);
            frame->restore_sp = sp;
            frame->restore_count = stage->count;
        }
    } else {
        /* The live guest stack ends at the published sp, or higher up at the
           newest shadow record when that is lower. */
        uint32_t base = context->guest_sp;
        for (const struct sr_shadow_record *record = innermost; record != NULL; record = record->link) {
            if (record->guest_sp_high == 0) continue;
            if (record->guest_sp_high < base) base = record->guest_sp_high;
            break;
        }
        const uint8_t *source = NULL;
        uint32_t count = SR_HOOK_STACK_WORDS, copied = 0;
        if (stage != NULL) {
            source = (const uint8_t *)stage->words;
            count = copied = stage->count;
        } else {
            const struct sr_shadow_record *call = sr_hook_innermost_call(context);
            if (call != NULL && call->guest_sp_high < context->stack_high) {
                copied = (context->stack_high - call->guest_sp_high) / 4U;
                if (copied > SR_HOOK_STACK_WORDS) copied = SR_HOOK_STACK_WORDS;
                source = copied ? sr_hook_guest_span(call->guest_sp_high, 4U * copied, false) : NULL;
                if (source == NULL) copied = 0;
            }
        }
        const uint32_t bytes = 4U * count;
        if (base < context->stack_low || base - context->stack_low < bytes + 8U)
            sr_hook_fail("no ARM32 stack left for a detached original", base);
        sp = (base - bytes) & ~7U;
        if (bytes != 0) {
            uint8_t *span = sr_hook_guest_span(sp, bytes, true);
            if (span == NULL) sr_hook_fail("detached original frame is not writable", sp);
            if (copied != 0) memmove(span, source, 4U * copied);
            memset(span + 4U * copied, 0, bytes - 4U * copied);
        }
    }
    context->guest_sp = sp;
    return sp;
}

void sr_hook_original_leave(struct sr_thread_context *context,
                            const struct sr_hook_original_frame *frame) {
    if (frame->restore_count != 0) {
        uint8_t *span = sr_hook_guest_span(frame->restore_sp, 4U * frame->restore_count, true);
        if (span == NULL) sr_hook_fail("cannot restore the caller's ARM32 stack arguments",
                                       frame->restore_sp);
        memcpy(span, frame->saved, 4U * frame->restore_count);
    }
    context->guest_sp = frame->guest_sp;
}

uint64_t sr_hook_call_original(sr_hook_function original, const uint32_t *words, uint32_t count) {
    struct sr_thread_context *context = sr_rt_thread_context_current();
    if (original == NULL || words == NULL || count < 4U || count > 4U + SR_HOOK_STACK_WORDS ||
        context == NULL) sr_hook_fail("invalid original call", count);
    struct sr_hook_stage stage = {.shadow = context->shadow_stack_pointer, .count = count - 4U};
    memcpy(stage.words, words + 4, 4U * (count - 4U));
    const uint64_t outer = context->hook_stage;
    context->hook_stage = (uint64_t)(uintptr_t)&stage;
    const uint64_t result = original(words[0], words[1], words[2], words[3]);
    context->hook_stage = outer;
    return result;
}

uint64_t sr_hook_call_original4(sr_hook_function original, uint32_t r0, uint32_t r1,
                                uint32_t r2, uint32_t r3) {
    const uint32_t words[4] = {r0, r1, r2, r3};
    return sr_hook_call_original(original, words, 4U);
}

struct sr_hook_guest_result sr_hook_call_guest4(uint32_t target, uint32_t r0, uint32_t r1,
                                                uint32_t r2, uint32_t r3) {
    struct sr_guest_call call = {.target = target, .arguments = {r0, r1, r2, r3}};
    const int status = sr_rt_call_guest(&call);
    return (struct sr_hook_guest_result){
        .result = (uint64_t)call.result[0] | (uint64_t)call.result[1] << 32, .status = status};
}

int sr_hook_stack_read(uint32_t index, uint32_t *value) {
    void *slot = sr_hook_stack_span(index, 4, false);
    if (slot == NULL || value == NULL) return 0;
    memcpy(value, slot, sizeof(*value));
    return 1;
}

int sr_hook_stack_write(uint32_t index, uint32_t value) {
    void *slot = sr_hook_stack_span(index, 4, true);
    if (slot == NULL) return 0;
    memcpy(slot, &value, sizeof(value));
    return 1;
}

static void *sr_hook_stack_words(uint32_t index, uint32_t count, bool writable) {
    if (index >= 60 || !count || count > 60 - index) return NULL;
    return sr_hook_stack_span(index, 4 * count, writable);
}

const uint32_t *sr_hook_stack_view(uint32_t index, uint32_t count) {
    return sr_hook_stack_words(index, count, false);
}

int sr_hook_stack_read_words(uint32_t index, uint32_t *values, uint32_t count) {
    if (!values) return 0;
    void *slot = sr_hook_stack_words(index, count, false);
    if (!slot) return 0;
    if (count == 1) {
        uint32_t word;
        memcpy(&word, slot, sizeof(word));
        memcpy(values, &word, sizeof(word));
    } else memmove(values, slot, 4 * count);
    return 1;
}

int sr_hook_stack_write_words(uint32_t index, const uint32_t *values, uint32_t count) {
    if (!values) return 0;
    void *slot = sr_hook_stack_words(index, count, true);
    if (!slot) return 0;
    if (count == 1) {
        uint32_t word;
        memcpy(&word, values, sizeof(word));
        memcpy(slot, &word, sizeof(word));
    } else memmove(slot, values, 4 * count);
    return 1;
}

int sr_hook_stack_exchange_words(uint32_t index, const uint32_t *values,
                                uint32_t *saved, uint32_t count) {
    if (!values || !saved) return 0;
    void *slot = sr_hook_stack_words(index, count, true);
    if (!slot) return 0;
    /* Native adapter arrays are disjoint from each other and the guest span. */
    if (count == 1) {
        memcpy(saved, slot, sizeof(*saved));
        memcpy(slot, values, sizeof(*values));
    } else {
        memcpy(saved, slot, 4 * count);
        memcpy(slot, values, 4 * count);
    }
    return 1;
}

uint32_t sr_hook_stack_argument(uint32_t index) {
    uint32_t value = 0;
    (void)sr_hook_stack_read(index, &value);
    return value;
}

void *sr_hook_pointer(uint32_t guest) {
    return guest == 0 ? NULL : (uint8_t *)sr_rt_window_base() + guest;
}
