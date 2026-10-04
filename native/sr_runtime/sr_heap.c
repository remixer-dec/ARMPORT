/*
 * SR-C3 guest heap: a thread-safe arena allocator confined to the contract
 * heap range [SR_GUEST_HEAP_LO, SR_GUEST_HEAP_HI).
 *
 * All allocator records are host memory; guest memory holds only user bytes,
 * so guest heap corruption cannot corrupt the allocator, and every pointer
 * the guest hands back is validated against the runtime-owned registry (the
 * reviewed wide_runtime pattern: never trust an unregistered pointer).
 *
 *   small (<= 8 KiB, 32 size classes): 64 KiB runs with a slot bitmap;
 *   large: page extents from a two-level segregated fit (TLSF) over 4 KiB
 *   pages with immediate coalescing, carved from a wilderness that is
 *   committed in 64 KiB steps.
 *
 * The registry is the extent descriptors, the page map (page -> descriptor
 * at every extent boundary and on every page of a run), and the run
 * bitmaps.  One mutex guards it (v1; per-class locking and thread caches are
 * SR-F2 performance work).  Semantics follow bionic: malloc(0) is unique,
 * realloc(p, 0) frees and returns NULL, memalign rounds a non-power-of-two
 * alignment up, posix_memalign returns EINVAL/ENOMEM, and every failure sets
 * errno to ENOMEM.
 */

#include "sr_runtime_internal.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#define SR_HEAP_PAGE_SHIFT 12U
#define SR_HEAP_PAGE (1U << SR_HEAP_PAGE_SHIFT)
#define SR_HEAP_PAGES ((uint32_t)((SR_GUEST_HEAP_HI - SR_GUEST_HEAP_LO) >> SR_HEAP_PAGE_SHIFT))
#define SR_HEAP_BASE_PAGE ((uint32_t)(SR_GUEST_HEAP_LO >> SR_HEAP_PAGE_SHIFT))
#define SR_HEAP_GRANULE_PAGES (SR_WINDOW_GRANULE >> SR_HEAP_PAGE_SHIFT)
#define SR_HEAP_RUN_PAGES 16U
#define SR_HEAP_RUN_BYTES (SR_HEAP_RUN_PAGES * SR_HEAP_PAGE)
#define SR_HEAP_SMALL_MAX 8192U
#define SR_HEAP_CLASSES 32U
#define SR_HEAP_MIN_ALIGN 16U
#define SR_HEAP_RELEASE_PAGES 256U /* freed ranges >= 1 MiB return their memory */
#define SR_TLSF_SL_BITS 4U
#define SR_TLSF_SL (1U << SR_TLSF_SL_BITS)
#define SR_TLSF_FL 24U
#define SR_EXTENT_CHUNK_SHIFT 12U
#define SR_EXTENT_CHUNK (1U << SR_EXTENT_CHUNK_SHIFT)
#define SR_EXTENT_CHUNKS 256U

enum sr_extent_state {
    SR_EXTENT_UNUSED = 0,
    SR_EXTENT_FREE = 1,
    SR_EXTENT_LARGE = 2,
    SR_EXTENT_RUN = 3,
};

struct sr_extent {
    uint32_t start;          /* heap-relative page */
    uint32_t pages;
    uint8_t state;
    uint8_t size_class;
    uint16_t reserved;
    uint32_t previous;       /* FREE: bin list; RUN: class partial list */
    uint32_t next;           /* also the descriptor free list */
    uint32_t free_slots;
    uint32_t slot_count;
    uint32_t hint;           /* first bitmap word that may have a free slot */
    uint64_t *bitmap;        /* RUN: 1 = allocated or padding */
};

struct sr_heap_class {
    uint32_t partial;        /* runs with at least one free slot */
    uint32_t runs;
};

static const uint32_t sr_class_size[SR_HEAP_CLASSES] = {
    16, 32, 48, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 448, 512,
    640, 768, 896, 1024, 1280, 1536, 1792, 2048, 2560, 3072, 3584, 4096, 5120, 6144, 7168, 8192,
};

static struct {
    pthread_mutex_t lock;
    bool ready;
    uint32_t *page_map;
    struct sr_extent *chunks[SR_EXTENT_CHUNKS];
    uint32_t extent_count;   /* descriptors ever created, index 0 reserved */
    uint32_t extent_free;    /* recycled descriptor list */
    uint32_t top;            /* first wilderness page */
    uint32_t committed;      /* committed pages from the heap base */
    uint32_t fl_bitmap;
    uint32_t sl_bitmap[SR_TLSF_FL];
    uint32_t bins[SR_TLSF_FL][SR_TLSF_SL];
    struct sr_heap_class classes[SR_HEAP_CLASSES];
    uint8_t class_for_quantum[SR_HEAP_SMALL_MAX / SR_HEAP_MIN_ALIGN + 1];
    uint64_t live_allocations;
    uint64_t usable_bytes;
    uint64_t runs;
    uint64_t large_extents;
    uint64_t failures;
} sr_heap = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
};

/* ---- Descriptors ---------------------------------------------------------- */

static struct sr_extent *sr_extent(uint32_t index) {
    return &sr_heap.chunks[index >> SR_EXTENT_CHUNK_SHIFT][index & (SR_EXTENT_CHUNK - 1U)];
}

static uint32_t sr_extent_new(void) {
    uint32_t index = sr_heap.extent_free;
    if (index != 0) {
        sr_heap.extent_free = sr_extent(index)->next;
    } else {
        index = sr_heap.extent_count;
        const uint32_t chunk = index >> SR_EXTENT_CHUNK_SHIFT;
        if (chunk >= SR_EXTENT_CHUNKS) return 0;
        if (sr_heap.chunks[chunk] == NULL) {
            sr_heap.chunks[chunk] = calloc(SR_EXTENT_CHUNK, sizeof(struct sr_extent));
            if (sr_heap.chunks[chunk] == NULL) return 0;
        }
        ++sr_heap.extent_count;
    }
    memset(sr_extent(index), 0, sizeof(struct sr_extent));
    return index;
}

static void sr_extent_recycle(uint32_t index) {
    struct sr_extent *extent = sr_extent(index);
    memset(extent, 0, sizeof(*extent));
    extent->next = sr_heap.extent_free;
    sr_heap.extent_free = index;
}

static void sr_mark_boundaries(uint32_t index) {
    const struct sr_extent *extent = sr_extent(index);
    sr_heap.page_map[extent->start] = index;
    sr_heap.page_map[extent->start + extent->pages - 1U] = index;
}

/* ---- TLSF bins ---------------------------------------------------------------- */

static void sr_tlsf_mapping(uint32_t pages, uint32_t *fl, uint32_t *sl) {
    if (pages < SR_TLSF_SL) {
        *fl = 0;
        *sl = pages;
        return;
    }
    const uint32_t top = 31U - (uint32_t)__builtin_clz(pages);
    *fl = top - (SR_TLSF_SL_BITS - 1U);
    *sl = (pages >> (top - SR_TLSF_SL_BITS)) & (SR_TLSF_SL - 1U);
}

static void sr_bin_insert(uint32_t index) {
    struct sr_extent *extent = sr_extent(index);
    uint32_t fl, sl;
    sr_tlsf_mapping(extent->pages, &fl, &sl);
    extent->state = SR_EXTENT_FREE;
    extent->previous = 0;
    extent->next = sr_heap.bins[fl][sl];
    if (extent->next != 0) sr_extent(extent->next)->previous = index;
    sr_heap.bins[fl][sl] = index;
    sr_heap.fl_bitmap |= 1U << fl;
    sr_heap.sl_bitmap[fl] |= 1U << sl;
    sr_mark_boundaries(index);
}

static void sr_bin_remove(uint32_t index) {
    struct sr_extent *extent = sr_extent(index);
    uint32_t fl, sl;
    sr_tlsf_mapping(extent->pages, &fl, &sl);
    if (extent->previous != 0) {
        sr_extent(extent->previous)->next = extent->next;
    } else {
        sr_heap.bins[fl][sl] = extent->next;
    }
    if (extent->next != 0) sr_extent(extent->next)->previous = extent->previous;
    if (sr_heap.bins[fl][sl] == 0) {
        sr_heap.sl_bitmap[fl] &= ~(1U << sl);
        if (sr_heap.sl_bitmap[fl] == 0) sr_heap.fl_bitmap &= ~(1U << fl);
    }
    extent->previous = 0;
    extent->next = 0;
}

/* A free extent of at least `pages` pages (good fit), or 0. */
static uint32_t sr_bin_find(uint32_t pages) {
    uint32_t rounded = pages;
    if (pages >= SR_TLSF_SL) {
        const uint32_t top = 31U - (uint32_t)__builtin_clz(pages);
        rounded = pages + (1U << (top - SR_TLSF_SL_BITS)) - 1U;
    }
    uint32_t fl, sl;
    sr_tlsf_mapping(rounded, &fl, &sl);
    if (fl >= SR_TLSF_FL) return 0;
    uint32_t sl_map = sr_heap.sl_bitmap[fl] & (~0U << sl);
    if (sl_map == 0) {
        const uint32_t fl_map = sr_heap.fl_bitmap & (~0U << (fl + 1U));
        if (fl_map == 0) return 0;
        fl = (uint32_t)__builtin_ctz(fl_map);
        sl_map = sr_heap.sl_bitmap[fl];
    }
    sl = (uint32_t)__builtin_ctz(sl_map);
    return sr_heap.bins[fl][sl];
}

/* ---- Extents -------------------------------------------------------------------- */

static uint32_t sr_page_address(uint32_t page) {
    return SR_GUEST_HEAP_LO + (page << SR_HEAP_PAGE_SHIFT);
}

static void sr_release_memory(uint32_t start, uint32_t pages) {
    if (pages < SR_HEAP_RELEASE_PAGES) return;
    madvise(sr_guest_pointer(sr_page_address(start)), (size_t)pages << SR_HEAP_PAGE_SHIFT,
            MADV_DONTNEED);
}

static int sr_commit_through(uint32_t end_page) {
    if (end_page <= sr_heap.committed) return 0;
    const uint32_t target = (end_page + SR_HEAP_GRANULE_PAGES - 1U) &
        ~(SR_HEAP_GRANULE_PAGES - 1U);
    const int result = sr_window_commit(sr_page_address(sr_heap.committed),
                                        sr_page_address(target), SR_PROT_READ_WRITE);
    if (result == 0) sr_heap.committed = target;
    return result;
}

static uint32_t sr_align_page(uint32_t page, uint32_t align_pages) {
    const uint64_t absolute = (uint64_t)SR_HEAP_BASE_PAGE + page;
    const uint64_t aligned = (absolute + align_pages - 1U) & ~((uint64_t)align_pages - 1U);
    return (uint32_t)(aligned - SR_HEAP_BASE_PAGE);
}

/* Free extents are fully coalesced and never touch the wilderness. */
static void sr_extent_free(uint32_t index) {
    struct sr_extent *extent = sr_extent(index);
    uint32_t start = extent->start;
    uint32_t pages = extent->pages;
    const uint32_t end = start + pages;
    sr_release_memory(start, pages);
    if (start != 0) {
        const uint32_t left = sr_heap.page_map[start - 1U];
        struct sr_extent *neighbor = left != 0 ? sr_extent(left) : NULL;
        if (neighbor != NULL && left != index && neighbor->state == SR_EXTENT_FREE &&
            neighbor->start + neighbor->pages == start) {
            sr_bin_remove(left);
            start = neighbor->start;
            pages += neighbor->pages;
            sr_extent_recycle(left);
        }
    }
    if (end < sr_heap.top) {
        const uint32_t right = sr_heap.page_map[end];
        struct sr_extent *neighbor = right != 0 ? sr_extent(right) : NULL;
        if (neighbor != NULL && right != index && neighbor->state == SR_EXTENT_FREE &&
            neighbor->start == end) {
            sr_bin_remove(right);
            pages += neighbor->pages;
            sr_extent_recycle(right);
        }
    }
    extent = sr_extent(index);
    if (start + pages == sr_heap.top) {
        sr_heap.top = start;
        sr_extent_recycle(index);
        return;
    }
    extent->start = start;
    extent->pages = pages;
    extent->bitmap = NULL;
    sr_bin_insert(index);
}

/* Takes an extent of `pages` pages aligned to `align_pages` (a power of two).
   Returns its descriptor with state unset, or 0. */
static uint32_t sr_extent_take(uint32_t pages, uint32_t align_pages) {
    const uint64_t request = (uint64_t)pages + align_pages - 1U;
    if (pages == 0 || request > SR_HEAP_PAGES) return 0;
    const uint32_t spare_head = sr_extent_new();
    const uint32_t spare_tail = spare_head != 0 ? sr_extent_new() : 0;
    uint32_t index = spare_tail != 0 ? sr_bin_find((uint32_t)request) : 0;
    uint32_t result = 0;
    if (spare_tail == 0) goto done;
    if (index != 0) {
        sr_bin_remove(index);
        struct sr_extent *extent = sr_extent(index);
        const uint32_t start = extent->start;
        const uint32_t total = extent->pages;
        const uint32_t aligned = sr_align_page(start, align_pages);
        const uint32_t head = aligned - start;
        const uint32_t tail = total - head - pages;
        extent->start = aligned;
        extent->pages = pages;
        extent->state = SR_EXTENT_LARGE;
        sr_mark_boundaries(index);
        /* Neighbors of a binned extent are never free, so the pieces are
           inserted without further coalescing. */
        if (head != 0) {
            struct sr_extent *piece = sr_extent(spare_head);
            piece->start = start;
            piece->pages = head;
            sr_bin_insert(spare_head);
        }
        if (tail != 0) {
            struct sr_extent *piece = sr_extent(spare_tail);
            piece->start = aligned + pages;
            piece->pages = tail;
            sr_bin_insert(spare_tail);
        }
        if (head == 0) sr_extent_recycle(spare_head);
        if (tail == 0) sr_extent_recycle(spare_tail);
        result = index;
    } else {
        const uint32_t aligned = sr_align_page(sr_heap.top, align_pages);
        if ((uint64_t)aligned + pages > SR_HEAP_PAGES || sr_commit_through(aligned + pages) != 0) {
            goto done;
        }
        if (aligned != sr_heap.top) {
            /* The extent below the wilderness is never free: no coalescing. */
            struct sr_extent *piece = sr_extent(spare_head);
            piece->start = sr_heap.top;
            piece->pages = aligned - sr_heap.top;
            sr_bin_insert(spare_head);
        } else {
            sr_extent_recycle(spare_head);
        }
        struct sr_extent *extent = sr_extent(spare_tail);
        extent->start = aligned;
        extent->pages = pages;
        extent->state = SR_EXTENT_LARGE;
        sr_heap.top = aligned + pages;
        sr_mark_boundaries(spare_tail);
        return spare_tail;
    }
    return result;
done:
    if (spare_tail != 0) sr_extent_recycle(spare_tail);
    if (spare_head != 0) sr_extent_recycle(spare_head);
    return 0;
}

/* ---- Runs -------------------------------------------------------------------------- */

static void sr_partial_push(uint32_t class_index, uint32_t index) {
    struct sr_extent *run = sr_extent(index);
    struct sr_heap_class *size_class = &sr_heap.classes[class_index];
    run->previous = 0;
    run->next = size_class->partial;
    if (run->next != 0) sr_extent(run->next)->previous = index;
    size_class->partial = index;
}

static void sr_partial_remove(uint32_t class_index, uint32_t index) {
    struct sr_extent *run = sr_extent(index);
    if (run->previous != 0) {
        sr_extent(run->previous)->next = run->next;
    } else {
        sr_heap.classes[class_index].partial = run->next;
    }
    if (run->next != 0) sr_extent(run->next)->previous = run->previous;
    run->previous = 0;
    run->next = 0;
}

static uint32_t sr_run_words(uint32_t slots) {
    return (slots + 63U) / 64U;
}

static uint32_t sr_run_create(uint32_t class_index) {
    const uint32_t slots = SR_HEAP_RUN_BYTES / sr_class_size[class_index];
    const uint32_t words = sr_run_words(slots);
    uint64_t *bitmap = calloc(words, sizeof(uint64_t));
    if (bitmap == NULL) return 0;
    const uint32_t index = sr_extent_take(SR_HEAP_RUN_PAGES, 1U);
    if (index == 0) {
        free(bitmap);
        return 0;
    }
    if (slots % 64U != 0) bitmap[words - 1U] = ~UINT64_C(0) << (slots % 64U);
    struct sr_extent *run = sr_extent(index);
    run->state = SR_EXTENT_RUN;
    run->size_class = (uint8_t)class_index;
    run->slot_count = slots;
    run->free_slots = slots;
    run->hint = 0;
    run->bitmap = bitmap;
    for (uint32_t page = run->start; page < run->start + run->pages; ++page) {
        sr_heap.page_map[page] = index;
    }
    sr_partial_push(class_index, index);
    ++sr_heap.classes[class_index].runs;
    ++sr_heap.runs;
    return index;
}

static void sr_run_destroy(uint32_t index) {
    struct sr_extent *run = sr_extent(index);
    const uint32_t class_index = run->size_class;
    sr_partial_remove(class_index, index);
    free(run->bitmap);
    run->bitmap = NULL;
    --sr_heap.classes[class_index].runs;
    --sr_heap.runs;
    sr_extent_free(index);
}

static uint32_t sr_small_allocate(uint32_t class_index) {
    uint32_t index = sr_heap.classes[class_index].partial;
    if (index == 0) index = sr_run_create(class_index);
    if (index == 0) return 0;
    struct sr_extent *run = sr_extent(index);
    const uint32_t words = sr_run_words(run->slot_count);
    for (uint32_t word = run->hint; word < words; ++word) {
        const uint64_t free_bits = ~run->bitmap[word];
        if (free_bits == 0) continue;
        const uint32_t bit = (uint32_t)__builtin_ctzll(free_bits);
        run->bitmap[word] |= UINT64_C(1) << bit;
        run->hint = word;
        if (--run->free_slots == 0) sr_partial_remove(class_index, index);
        return sr_page_address(run->start) + (word * 64U + bit) * sr_class_size[class_index];
    }
    abort(); /* free_slots disagreed with the bitmap: registry corruption */
}

/* ---- Registry lookup ------------------------------------------------------------------- */

struct sr_allocation {
    uint32_t index;
    uint32_t usable;
    uint32_t slot;           /* RUN only */
    bool small;
};

static bool sr_lookup(uint32_t guest, struct sr_allocation *result) {
    if (guest < SR_GUEST_HEAP_LO || guest >= SR_GUEST_HEAP_HI) return false;
    const uint32_t page = (guest - SR_GUEST_HEAP_LO) >> SR_HEAP_PAGE_SHIFT;
    if (page >= sr_heap.top) return false;
    const uint32_t index = sr_heap.page_map[page];
    if (index == 0 || index >= sr_heap.extent_count) return false;
    const struct sr_extent *extent = sr_extent(index);
    if (extent->state == SR_EXTENT_LARGE) {
        if (extent->start != page || (guest & (SR_HEAP_PAGE - 1U)) != 0) return false;
        *result = (struct sr_allocation){index, extent->pages << SR_HEAP_PAGE_SHIFT, 0, false};
        return true;
    }
    if (extent->state != SR_EXTENT_RUN || page < extent->start ||
        page >= extent->start + extent->pages) {
        return false;
    }
    const uint32_t size = sr_class_size[extent->size_class];
    const uint32_t offset = guest - sr_page_address(extent->start);
    const uint32_t slot = offset / size;
    if (offset % size != 0 || slot >= extent->slot_count ||
        ((extent->bitmap[slot / 64U] >> (slot % 64U)) & 1U) == 0) {
        return false;
    }
    *result = (struct sr_allocation){index, size, slot, true};
    return true;
}

static __attribute__((noreturn)) void sr_heap_invalid(const char *operation, uint32_t guest) {
    pthread_mutex_unlock(&sr_heap.lock);
    sr_trap_fatal(SR_FATAL_HEAP_CORRUPTION, operation, guest, NULL);
}

static void sr_release(const struct sr_allocation *allocation) {
    struct sr_extent *extent = sr_extent(allocation->index);
    --sr_heap.live_allocations;
    sr_heap.usable_bytes -= allocation->usable;
    if (!allocation->small) {
        --sr_heap.large_extents;
        sr_extent_free(allocation->index);
        return;
    }
    const uint32_t class_index = extent->size_class;
    extent->bitmap[allocation->slot / 64U] &= ~(UINT64_C(1) << (allocation->slot % 64U));
    if (allocation->slot / 64U < extent->hint) extent->hint = allocation->slot / 64U;
    if (++extent->free_slots == 1U) sr_partial_push(class_index, allocation->index);
    /* Keep one empty run per class to avoid run churn; release the others. */
    if (extent->free_slots == extent->slot_count &&
        (sr_heap.classes[class_index].partial != allocation->index || extent->next != 0)) {
        sr_run_destroy(allocation->index);
    }
}

/* ---- Allocation --------------------------------------------------------------------------- */

static int sr_class_for(uint64_t size, uint64_t alignment) {
    if (size > SR_HEAP_SMALL_MAX) return -1;
    if (alignment <= SR_HEAP_MIN_ALIGN) {
        return sr_heap.class_for_quantum[(size + SR_HEAP_MIN_ALIGN - 1U) / SR_HEAP_MIN_ALIGN];
    }
    for (uint32_t index = 0; index < SR_HEAP_CLASSES; ++index) {
        if (sr_class_size[index] >= size && sr_class_size[index] % alignment == 0) {
            return (int)index;
        }
    }
    return -1;
}

/* Caller holds the lock; alignment is a power of two. */
static uint32_t sr_allocate_locked(uint64_t size, uint64_t alignment) {
    if (size == 0) size = 1;
    if (size > (uint64_t)(SR_GUEST_HEAP_HI - SR_GUEST_HEAP_LO) ||
        alignment > (uint64_t)1 << 31) {
        return 0;
    }
    const int class_index = sr_class_for(size, alignment);
    uint32_t address;
    uint32_t usable;
    if (class_index >= 0) {
        address = sr_small_allocate((uint32_t)class_index);
        usable = sr_class_size[class_index];
    } else {
        const uint32_t pages = (uint32_t)((size + SR_HEAP_PAGE - 1U) >> SR_HEAP_PAGE_SHIFT);
        const uint32_t align_pages = alignment > SR_HEAP_PAGE
            ? (uint32_t)(alignment >> SR_HEAP_PAGE_SHIFT) : 1U;
        const uint32_t index = sr_extent_take(pages, align_pages);
        address = index != 0 ? sr_page_address(sr_extent(index)->start) : 0;
        usable = pages << SR_HEAP_PAGE_SHIFT;
        if (index != 0) ++sr_heap.large_extents;
    }
    if (address != 0) {
        ++sr_heap.live_allocations;
        sr_heap.usable_bytes += usable;
    }
    return address;
}

static uint32_t sr_allocate(uint64_t size, uint64_t alignment, bool zero) {
    pthread_mutex_lock(&sr_heap.lock);
    const uint32_t address = sr_heap.ready ? sr_allocate_locked(size, alignment) : 0;
    struct sr_allocation allocation = {0};
    if (address == 0) {
        ++sr_heap.failures;
    } else if (zero) {
        sr_lookup(address, &allocation);
    }
    pthread_mutex_unlock(&sr_heap.lock);
    if (address == 0) {
        errno = ENOMEM;
        return 0;
    }
    if (zero) memset(sr_guest_pointer(address), 0, allocation.usable);
    return address;
}

uint32_t sr_heap_malloc(uint64_t size) {
    return sr_allocate(size, SR_HEAP_MIN_ALIGN, false);
}

uint32_t sr_heap_calloc(uint64_t count, uint64_t size) {
    if (size != 0 && count > UINT32_MAX / size) {
        errno = ENOMEM;
        return 0;
    }
    return sr_allocate(count * size, SR_HEAP_MIN_ALIGN, true);
}

void sr_heap_free(uint32_t guest) {
    if (guest == 0) return;
    pthread_mutex_lock(&sr_heap.lock);
    struct sr_allocation allocation;
    if (!sr_heap.ready || !sr_lookup(guest, &allocation)) sr_heap_invalid("invalid free", guest);
    sr_release(&allocation);
    pthread_mutex_unlock(&sr_heap.lock);
}

uint32_t sr_heap_usable_size(uint32_t guest) {
    if (guest == 0) return 0;
    pthread_mutex_lock(&sr_heap.lock);
    struct sr_allocation allocation;
    if (!sr_heap.ready || !sr_lookup(guest, &allocation)) {
        sr_heap_invalid("malloc_usable_size of an invalid pointer", guest);
    }
    pthread_mutex_unlock(&sr_heap.lock);
    return allocation.usable;
}

uint32_t sr_heap_realloc(uint32_t guest, uint64_t size) {
    if (guest == 0) return sr_heap_malloc(size);
    if (size == 0) {
        sr_heap_free(guest);
        return 0;
    }
    pthread_mutex_lock(&sr_heap.lock);
    struct sr_allocation old;
    if (!sr_heap.ready || !sr_lookup(guest, &old)) sr_heap_invalid("invalid realloc", guest);
    /* Keep the block when it fits and would not waste more than half. */
    if (size <= old.usable && size * 2U >= old.usable) {
        pthread_mutex_unlock(&sr_heap.lock);
        return guest;
    }
    const uint32_t replacement = sr_allocate_locked(size, SR_HEAP_MIN_ALIGN);
    if (replacement == 0) {
        ++sr_heap.failures;
        pthread_mutex_unlock(&sr_heap.lock);
        errno = ENOMEM;
        return 0;
    }
    memcpy(sr_guest_pointer(replacement), sr_guest_pointer(guest),
           size < old.usable ? (size_t)size : old.usable);
    /* The old block's descriptor cannot have moved: descriptors are stable. */
    sr_release(&old);
    pthread_mutex_unlock(&sr_heap.lock);
    return replacement;
}

static uint64_t sr_round_power_of_two(uint64_t value) {
    if (value <= 1U) return 1U;
    return UINT64_C(1) << (64U - (uint32_t)__builtin_clzll(value - 1U));
}

uint32_t sr_heap_memalign(uint64_t alignment, uint64_t size) {
    /* Bionic rounds a non-power-of-two boundary up (glibc/dlmalloc compatible). */
    const uint64_t rounded = sr_round_power_of_two(alignment);
    return sr_allocate(size, rounded < SR_HEAP_MIN_ALIGN ? SR_HEAP_MIN_ALIGN : rounded, false);
}

int sr_heap_posix_memalign(uint32_t *result, uint64_t alignment, uint64_t size) {
    if (alignment == 0 || (alignment & (alignment - 1U)) != 0 || alignment % 4U != 0) {
        return EINVAL; /* sizeof(void *) is 4 for the guest */
    }
    const int saved = errno;
    const uint32_t address = sr_allocate(
        size, alignment < SR_HEAP_MIN_ALIGN ? SR_HEAP_MIN_ALIGN : alignment, false);
    errno = saved;
    if (address == 0) return ENOMEM;
    *result = address;
    return 0;
}

/* ---- Lifecycle, statistics, validation ------------------------------------------------------ */

int sr_heap_initialize(void) {
    pthread_mutex_lock(&sr_heap.lock);
    if (sr_heap.ready) {
        pthread_mutex_unlock(&sr_heap.lock);
        return 0;
    }
    void *map = mmap(NULL, (size_t)SR_HEAP_PAGES * sizeof(uint32_t), PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (map == MAP_FAILED) {
        pthread_mutex_unlock(&sr_heap.lock);
        return ENOMEM;
    }
    sr_heap.page_map = map;
    sr_heap.extent_count = 1; /* descriptor 0 means "none" */
    uint32_t class_index = 0;
    for (uint32_t quantum = 0; quantum <= SR_HEAP_SMALL_MAX / SR_HEAP_MIN_ALIGN; ++quantum) {
        while (sr_class_size[class_index] < quantum * SR_HEAP_MIN_ALIGN) ++class_index;
        sr_heap.class_for_quantum[quantum] = (uint8_t)class_index;
    }
    sr_heap.ready = true;
    pthread_mutex_unlock(&sr_heap.lock);
    return 0;
}

void sr_heap_get_stats(struct sr_heap_stats *stats) {
    pthread_mutex_lock(&sr_heap.lock);
    uint64_t free_extents = 0;
    uint64_t free_pages = 0;
    for (uint32_t fl = 0; fl < SR_TLSF_FL; ++fl) {
        for (uint32_t sl = 0; sl < SR_TLSF_SL; ++sl) {
            for (uint32_t index = sr_heap.bins[fl][sl]; index != 0; index = sr_extent(index)->next) {
                ++free_extents;
                free_pages += sr_extent(index)->pages;
            }
        }
    }
    *stats = (struct sr_heap_stats){
        .live_allocations = sr_heap.live_allocations,
        .usable_bytes = sr_heap.usable_bytes,
        .committed_bytes = (uint64_t)sr_heap.committed << SR_HEAP_PAGE_SHIFT,
        .runs = sr_heap.runs,
        .large_extents = sr_heap.large_extents,
        .free_extents = free_extents,
        .free_pages = free_pages,
        .top_pages = sr_heap.top,
        .failures = sr_heap.failures,
    };
    pthread_mutex_unlock(&sr_heap.lock);
}

void sr_heap_for_each(void (*visit)(uint32_t, uint32_t, void *), void *data) {
    pthread_mutex_lock(&sr_heap.lock);
    for (uint32_t page = 0; page < sr_heap.top;) {
        const struct sr_extent *extent = sr_extent(sr_heap.page_map[page]);
        if (extent->state == SR_EXTENT_LARGE) {
            visit(sr_page_address(extent->start), extent->pages << SR_HEAP_PAGE_SHIFT, data);
        } else if (extent->state == SR_EXTENT_RUN) {
            const uint32_t size = sr_class_size[extent->size_class];
            for (uint32_t slot = 0; slot < extent->slot_count; ++slot) {
                if ((extent->bitmap[slot / 64U] >> (slot % 64U)) & 1U) {
                    visit(sr_page_address(extent->start) + slot * size, size, data);
                }
            }
        }
        page += extent->pages;
    }
    pthread_mutex_unlock(&sr_heap.lock);
}

enum {
    SR_HEAP_VALID = 0,
    SR_HEAP_BAD_EXTENT = 1,
    SR_HEAP_BAD_BOUNDARY = 2,
    SR_HEAP_ADJACENT_FREE = 3,
    SR_HEAP_FREE_AT_TOP = 4,
    SR_HEAP_BAD_RUN = 5,
    SR_HEAP_BAD_BINS = 6,
    SR_HEAP_BAD_PARTIAL = 7,
    SR_HEAP_BAD_TOTALS = 8,
    SR_HEAP_UNCOMMITTED = 9,
};

static uint32_t sr_popcount_run(const struct sr_extent *run) {
    uint32_t allocated = 0;
    for (uint32_t word = 0; word < sr_run_words(run->slot_count); ++word) {
        allocated += (uint32_t)__builtin_popcountll(run->bitmap[word]);
    }
    return allocated - (sr_run_words(run->slot_count) * 64U - run->slot_count);
}

int sr_heap_validate(struct sr_heap_validation *report) {
    struct sr_heap_validation result = {0};
    pthread_mutex_lock(&sr_heap.lock);
    uint64_t live = 0, usable = 0, runs = 0, large = 0, free_extents = 0, partial_runs = 0;
    bool previous_free = false;
    uint32_t failure = SR_HEAP_VALID;
    uint32_t page = 0;
    if (sr_heap.top > sr_heap.committed ||
        (sr_heap.committed != 0 &&
         !sr_window_writable(SR_GUEST_HEAP_LO, sr_heap.committed << SR_HEAP_PAGE_SHIFT))) {
        failure = SR_HEAP_UNCOMMITTED;
    }
    while (failure == SR_HEAP_VALID && page < sr_heap.top) {
        const uint32_t index = sr_heap.page_map[page];
        const struct sr_extent *extent = index != 0 && index < sr_heap.extent_count
            ? sr_extent(index) : NULL;
        if (extent == NULL || extent->start != page || extent->pages == 0 ||
            (uint64_t)page + extent->pages > sr_heap.top) {
            failure = SR_HEAP_BAD_EXTENT;
            break;
        }
        if (sr_heap.page_map[page + extent->pages - 1U] != index) {
            failure = SR_HEAP_BAD_BOUNDARY;
            break;
        }
        ++result.checked_extents;
        if (extent->state == SR_EXTENT_FREE) {
            if (previous_free) { failure = SR_HEAP_ADJACENT_FREE; break; }
            ++free_extents;
            previous_free = true;
        } else if (extent->state == SR_EXTENT_LARGE) {
            ++large;
            ++live;
            usable += (uint64_t)extent->pages << SR_HEAP_PAGE_SHIFT;
            previous_free = false;
        } else if (extent->state == SR_EXTENT_RUN) {
            const uint32_t size = extent->size_class < SR_HEAP_CLASSES
                ? sr_class_size[extent->size_class] : 0;
            bool mapped = true;
            for (uint32_t run_page = page; run_page < page + extent->pages; ++run_page) {
                mapped = mapped && sr_heap.page_map[run_page] == index;
            }
            if (size == 0 || extent->pages != SR_HEAP_RUN_PAGES || !mapped ||
                extent->slot_count != SR_HEAP_RUN_BYTES / size || extent->bitmap == NULL ||
                extent->free_slots > extent->slot_count ||
                sr_popcount_run(extent) != extent->slot_count - extent->free_slots) {
                failure = SR_HEAP_BAD_RUN;
                break;
            }
            ++runs;
            if (extent->free_slots != 0) ++partial_runs;
            live += extent->slot_count - extent->free_slots;
            usable += (uint64_t)(extent->slot_count - extent->free_slots) * size;
            previous_free = false;
        } else {
            failure = SR_HEAP_BAD_EXTENT;
            break;
        }
        page += extent->pages;
    }
    if (failure == SR_HEAP_VALID && previous_free) failure = SR_HEAP_FREE_AT_TOP;
    if (failure == SR_HEAP_VALID) {
        uint64_t binned = 0;
        for (uint32_t fl = 0; fl < SR_TLSF_FL && failure == SR_HEAP_VALID; ++fl) {
            for (uint32_t sl = 0; sl < SR_TLSF_SL; ++sl) {
                const bool bit = ((sr_heap.sl_bitmap[fl] >> sl) & 1U) != 0;
                if (bit != (sr_heap.bins[fl][sl] != 0)) { failure = SR_HEAP_BAD_BINS; break; }
                for (uint32_t index = sr_heap.bins[fl][sl]; index != 0;
                     index = sr_extent(index)->next) {
                    uint32_t bin_fl, bin_sl;
                    sr_tlsf_mapping(sr_extent(index)->pages, &bin_fl, &bin_sl);
                    if (sr_extent(index)->state != SR_EXTENT_FREE || bin_fl != fl || bin_sl != sl) {
                        failure = SR_HEAP_BAD_BINS;
                        break;
                    }
                    ++binned;
                }
            }
            if (((sr_heap.fl_bitmap >> fl) & 1U) != (sr_heap.sl_bitmap[fl] != 0)) {
                failure = SR_HEAP_BAD_BINS;
            }
        }
        if (failure == SR_HEAP_VALID && binned != free_extents) failure = SR_HEAP_BAD_BINS;
    }
    if (failure == SR_HEAP_VALID) {
        uint64_t listed = 0;
        for (uint32_t class_index = 0; class_index < SR_HEAP_CLASSES; ++class_index) {
            for (uint32_t index = sr_heap.classes[class_index].partial; index != 0;
                 index = sr_extent(index)->next) {
                const struct sr_extent *run = sr_extent(index);
                if (run->state != SR_EXTENT_RUN || run->size_class != class_index ||
                    run->free_slots == 0) {
                    failure = SR_HEAP_BAD_PARTIAL;
                    break;
                }
                ++listed;
            }
        }
        if (failure == SR_HEAP_VALID && listed != partial_runs) failure = SR_HEAP_BAD_PARTIAL;
    }
    if (failure == SR_HEAP_VALID &&
        (live != sr_heap.live_allocations || usable != sr_heap.usable_bytes ||
         runs != sr_heap.runs || large != sr_heap.large_extents)) {
        failure = SR_HEAP_BAD_TOTALS;
    }
    result.checked_allocations = live;
    result.failure = failure;
    result.failure_page = failure == SR_HEAP_VALID ? 0 : page;
    pthread_mutex_unlock(&sr_heap.lock);
    if (report != NULL) *report = result;
    return failure == SR_HEAP_VALID ? 0 : -1;
}
