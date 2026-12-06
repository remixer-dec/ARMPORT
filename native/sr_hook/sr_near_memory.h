#ifndef ARMPORT_SR_NEAR_MEMORY_H
#define ARMPORT_SR_NEAR_MEMORY_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

/* An A64 B spans [-128 MiB, 128 MiB - 4]. Reserve unpublished RW memory
   in the intersection for ALL patch sites. Hints never replace mappings;
   revalidate their actual result because the kernel may ignore a hint. */
static inline uint8_t *sr_near_try(uintptr_t hint, size_t size,
                                   uintptr_t begin, uintptr_t end) {
    void *mapped = mmap((void *)hint, size, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped == MAP_FAILED) return NULL;
    const uintptr_t at = (uintptr_t)mapped;
    if (at >= begin && at <= end && size <= end - at)
        return (uint8_t *)mapped;
    munmap(mapped, size);
    return NULL;
}

/* /proc maps are sorted. Probe real gaps rather than a coarse address grid:
   Android can have usable holes smaller than the old 1 MiB probe interval.
   A racing allocation merely makes the hint fail or land outside the range. */
static inline uint8_t *sr_near_gaps(FILE *maps, size_t size,
                                    uintptr_t begin, uintptr_t end) {
    char row[1024];
    uintptr_t cursor = begin;
    while (fgets(row, sizeof(row), maps)) {
        unsigned long long first, last;
        if (sscanf(row, "%llx-%llx", &first, &last) != 2 || first >= last)
            continue;
        if (last <= cursor) continue;
        const uintptr_t limit = first < end ? (uintptr_t)first : end;
        if (cursor <= limit && size <= limit - cursor) {
            uint8_t *mapped = sr_near_try(cursor, size, begin, end);
            if (mapped) return mapped;
        }
        if (last >= end) return NULL;
        cursor = (uintptr_t)last;
    }
    return cursor <= end && size <= end - cursor ?
        sr_near_try(cursor, size, begin, end) : NULL;
}

static inline size_t sr_near_page(void) {
    const long configured_page = sysconf(_SC_PAGESIZE);
    return configured_page > 0 ? (size_t)configured_page : 4096U;
}

/* The page-rounded size and the [begin, end) range every site in
   [low, high] reaches with one B; false when there is none. */
static inline bool sr_near_bounds(uintptr_t low, uintptr_t high, size_t bytes, size_t page,
                                  size_t *size, uintptr_t *begin, uintptr_t *end) {
    const uintptr_t backward = (uintptr_t)128 << 20;
    const uintptr_t forward = backward - 4;
    if (low > high || !bytes || bytes > SIZE_MAX - (page - 1)) return false;
    *size = (bytes + page - 1) & ~(page - 1);
    *begin = high > backward ? high - backward : page;
    if (*begin > UINTPTR_MAX - (page - 1)) return false;
    *begin = (*begin + page - 1) & ~(uintptr_t)(page - 1);
    /* End is exclusive, including all bytes of the reservation. */
    *end = low > UINTPTR_MAX - forward - 1 ? UINTPTR_MAX : low + forward + 1;
    return *begin < *end && *size <= *end - *begin;
}

static inline uint8_t *sr_map_near(uintptr_t low, uintptr_t high, size_t bytes) {
    const size_t page = sr_near_page();
    size_t size;
    uintptr_t begin, end;
    if (!sr_near_bounds(low, high, bytes, page, &size, &begin, &end)) return NULL;
    FILE *maps = fopen("/proc/self/maps", "r");
    if (maps) {
        uint8_t *mapped = sr_near_gaps(maps, size, begin, end);
        fclose(maps);
        if (mapped) return mapped;
    }
    /* Retain the portable fallback if procfs is unavailable or changed. */
    const uintptr_t origin = high & ~(uintptr_t)(page - 1);
    for (uintptr_t distance = page; distance < ((uintptr_t)128 << 20); distance += (uintptr_t)1 << 20) {
        for (int side = 0; side < 2; ++side) {
            if ((!side && origin < distance) || (side && origin > UINTPTR_MAX - distance)) continue;
            const uintptr_t hint = side ? origin + distance : origin - distance;
            if (hint < begin || hint >= end || size > end - hint) continue;
            uint8_t *mapped = sr_near_try(hint, size, begin, end);
            if (mapped) return mapped;
        }
    }
    return NULL;
}

/* Address space near the code fills as the process allocates (a 3 GiB
   session found no free page in B reach after a few minutes), so a range
   is reserved early, in reach of all code. Its pages go out in order, each
   once: like sr_map_near's, a page is never rewritten once published. */
struct sr_near_reserve {
    uint8_t *base;
    size_t size, used;
};

static inline uint8_t *sr_near_take(struct sr_near_reserve *reserve, uintptr_t low,
                                    uintptr_t high, size_t bytes, size_t page) {
    size_t size;
    uintptr_t begin, end;
    if (!reserve->base || !sr_near_bounds(low, high, bytes, page, &size, &begin, &end) ||
        size > reserve->size - reserve->used) return NULL;
    uint8_t *taken = reserve->base + reserve->used;
    const uintptr_t at = (uintptr_t)taken;
    if (at < begin || at > end || size > end - at) return NULL;
    reserve->used += size;
    return taken;
}
#endif
