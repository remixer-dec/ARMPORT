/* SR-M1 reference hook trampoline: install, chain, and uninstall. */

#include "sr_hook.h"

#include "sr_runtime.h"

#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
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
    const size_t page = sr_hook_page_size();
    const uintptr_t origin = (uintptr_t)entry & ~(uintptr_t)(page - 1);
    const uintptr_t step = 1024U * 1024U;
    for (uintptr_t distance = step; distance < (uintptr_t)SR_HOOK_BRANCH_REACH - step;
         distance += step) {
        for (int side = 0; side < 2; ++side) {
            if (side == 0 && origin < distance) continue;
            const uintptr_t hint = side == 0 ? origin - distance : origin + distance;
            void *mapped = mmap((void *)hint, page, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (mapped == MAP_FAILED) continue;
            if (sr_hook_reachable(entry, mapped) &&
                sr_hook_reachable(entry + 4, (const uint8_t *)mapped + page)) {
                return mapped;
            }
            munmap(mapped, page);
        }
    }
    return NULL;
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

static void *sr_hook_stack_slot(uint32_t index, bool writable) {
    struct sr_thread_context *context = sr_rt_thread_context_current();
    if (context == NULL) return NULL;
    for (const struct sr_shadow_record *record =
             (const struct sr_shadow_record *)(uintptr_t)context->shadow_stack_pointer;
         record != NULL; record = record->link) {
        if (record->kind != SR_SHADOW_HOOK) continue;
        const uint64_t address = (uint64_t)record->guest_sp_high + 4U * (uint64_t)index;
        if (address > UINT32_MAX - 3U || !sr_rt_window_readable((uint32_t)address, 4) ||
            (writable && !sr_rt_window_writable((uint32_t)address, 4))) return NULL;
        return (uint8_t *)sr_rt_window_base() + address;
    }
    return NULL;
}

int sr_hook_stack_read(uint32_t index, uint32_t *value) {
    void *slot = sr_hook_stack_slot(index, false);
    if (slot == NULL || value == NULL) return 0;
    memcpy(value, slot, sizeof(*value));
    return 1;
}

int sr_hook_stack_write(uint32_t index, uint32_t value) {
    void *slot = sr_hook_stack_slot(index, true);
    if (slot == NULL) return 0;
    memcpy(slot, &value, sizeof(value));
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
