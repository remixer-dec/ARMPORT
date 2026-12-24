/* SR-C3 guest window: reservation, 64 KiB region commit, image mapping. */

#include "sr_runtime_internal.h"

#include <errno.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#ifdef SR_EMBEDDED_WINDOW
#include <link.h>

extern uint8_t sr_embedded_window_base[], sr_embedded_native_start[], sr_embedded_native_end[];
extern uint8_t sr_embedded_ro_end[], sr_embedded_rx_start[], sr_embedded_rx_end[];
extern uint8_t sr_embedded_relro_start[], sr_embedded_relro_end[], sr_embedded_rw_start[];
static uintptr_t sr_granule_down(uintptr_t value) { return value & ~(uintptr_t)(SR_WINDOW_GRANULE - 1); }
static uintptr_t sr_granule_up(uintptr_t value) { return sr_granule_down(value + SR_WINDOW_GRANULE - 1); }
static int sr_window_reserve_embedded(void);
#endif

struct sr_runtime_state sr_state = {
    .window_lock = PTHREAD_MUTEX_INITIALIZER,
};

const struct sr_window_permissions sr_rt_window_permissions = {
    .readable = sr_state.readable,
    .writable = sr_state.writable,
};

/* An interior code patch disables every region before its cold entry is
 * edited. This word is part of the same checked framework patch transaction. */
uint32_t sr_rt_region_cache_enabled = 1;

int sr_window_reserve(void) {
    if (sr_state.window != NULL) return 0;
#ifdef SR_EMBEDDED_WINDOW
    return sr_window_reserve_embedded();
#else
    /* Over-reserve one granule so the base can be 64 KiB aligned: guest
       granules then coincide with host 4 KiB and 16 KiB page boundaries. */
    const size_t size = (size_t)SR_WINDOW_RESERVATION + SR_WINDOW_GRANULE;
    uint8_t *raw = mmap(NULL, size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (raw == MAP_FAILED) return errno != 0 ? errno : ENOMEM;
    const uintptr_t aligned = ((uintptr_t)raw + SR_WINDOW_GRANULE - 1) &
        ~(uintptr_t)(SR_WINDOW_GRANULE - 1);
    const size_t head = aligned - (uintptr_t)raw;
    const size_t tail = size - head - (size_t)SR_WINDOW_RESERVATION;
    if (head != 0) munmap(raw, head);
    if (tail != 0) munmap((uint8_t *)aligned + SR_WINDOW_RESERVATION, tail);
    sr_state.window = (uint8_t *)aligned;
    return 0;
#endif
}

void *sr_window_base(void) {
    return sr_state.window;
}

void *sr_guest_pointer(uint32_t guest) {
    return sr_state.window + guest;
}

/* Commit only between the null guard and the high guard. */
static bool sr_window_range_valid(uint32_t low, uint32_t high) {
#ifdef SR_EMBEDDED_WINDOW
    /* Guest heap/image services must never replace the owner's code or data. */
    const uintptr_t native_low = sr_granule_down((uintptr_t)sr_embedded_native_start) - (uintptr_t)sr_state.window;
    const uintptr_t native_high = sr_granule_up((uintptr_t)sr_embedded_native_end) - (uintptr_t)sr_state.window;
    if (low < native_high && native_low < high) return false;
#endif
    return sr_state.window != NULL && low < high && low % SR_WINDOW_GRANULE == 0 &&
        high % SR_WINDOW_GRANULE == 0 && low >= SR_GUEST_BOUNDARY_LO &&
        high <= SR_GUEST_HEAP_HI;
}

static bool sr_bit(_Atomic uint64_t *bits, uint32_t granule) {
    return (atomic_load_explicit(&bits[granule / 64], memory_order_acquire) >>
            (granule % 64)) & 1U;
}

static void sr_set_bit(_Atomic uint64_t *bits, uint32_t granule, bool value) {
    const uint64_t mask = UINT64_C(1) << (granule % 64);
    if (value) {
        atomic_fetch_or_explicit(&bits[granule / 64], mask, memory_order_release);
    } else {
        atomic_fetch_and_explicit(&bits[granule / 64], ~mask, memory_order_release);
    }
}

static void sr_update_granules(uint32_t low, uint32_t high, bool readable, bool writable) {
    for (uint32_t granule = low / SR_WINDOW_GRANULE; granule < high / SR_WINDOW_GRANULE;
         ++granule) {
        const bool was_readable = sr_bit(sr_state.readable, granule);
        if (readable && !was_readable) {
            atomic_fetch_add(&sr_state.committed_bytes, SR_WINDOW_GRANULE);
        } else if (!readable && was_readable) {
            atomic_fetch_sub(&sr_state.committed_bytes, SR_WINDOW_GRANULE);
        }
        sr_set_bit(sr_state.readable, granule, readable);
        sr_set_bit(sr_state.writable, granule, writable);
    }
}

#ifdef SR_EMBEDDED_WINDOW
struct sr_embedded_image {
    const ElfW(Phdr) *headers;
    size_t count;
    uintptr_t bias;
    unsigned matches;
};

static int sr_find_embedded_image(struct dl_phdr_info *info, size_t size, void *argument) {
    (void)size;
    struct sr_embedded_image *image = argument;
    if (info->dlpi_addr + SR_WINDOW_GRANULE != (uintptr_t)sr_embedded_window_base) return 0;
    image->headers = info->dlpi_phdr;
    image->count = info->dlpi_phnum;
    image->bias = info->dlpi_addr;
    ++image->matches;
    return 0;
}

static int sr_window_reserve_embedded(void) {
    struct sr_embedded_image image = {0};
    dl_iterate_phdr(sr_find_embedded_image, &image);
    const uintptr_t raw = (uintptr_t)sr_embedded_window_base;
    const uintptr_t base = sr_granule_up(raw);
    const uintptr_t low = sr_granule_down((uintptr_t)sr_embedded_native_start);
    const uintptr_t high = sr_granule_up((uintptr_t)sr_embedded_native_end);
    if (image.matches != 1 || (uintptr_t)sr_embedded_native_start - raw != 0x01010000 ||
        high <= low || low < base + SR_GUEST_BOUNDARY_HI ||
        high - base >= SR_GUEST_IMAGES_LO) return ENOEXEC;
    uintptr_t extent = 0;
    for (size_t i = 0; i < image.count; ++i) {
        const ElfW(Phdr) *p = &image.headers[i];
        if (p->p_type != PT_LOAD) continue;
        if (p->p_vaddr > UINTPTR_MAX - p->p_memsz) return ENOEXEC;
        if (p->p_vaddr + p->p_memsz > extent) extent = p->p_vaddr + p->p_memsz;
    }
    if (extent != 2 * SR_WINDOW_GRANULE + SR_WINDOW_RESERVATION) return ENOEXEC;
    static const struct {
        const uint8_t *start, *end;
        int protection;
    } spans[] = {
        {sr_embedded_native_start, sr_embedded_ro_end, PROT_READ},
        {sr_embedded_rx_start, sr_embedded_rx_end, PROT_READ | PROT_EXEC},
        {sr_embedded_relro_start, sr_embedded_relro_end, PROT_READ},
        {sr_embedded_rw_start, sr_embedded_native_end, PROT_READ | PROT_WRITE},
    };
    uintptr_t previous = low;
    for (size_t i = 0; i < sizeof(spans) / sizeof(spans[0]); ++i) {
        uintptr_t start = sr_granule_down((uintptr_t)spans[i].start);
        uintptr_t end = sr_granule_up((uintptr_t)spans[i].end);
        if (start < previous || start >= end || end > high) return ENOEXEC;
        previous = end;
    }
    if (mprotect((void *)base, low - base, PROT_NONE) ||
        mprotect((void *)high, base + SR_WINDOW_RESERVATION - high, PROT_NONE)) return errno;
    sr_state.window = (uint8_t *)base;
    /* Permission changes retain execution throughout. Padded transitions
     * let us preserve RELRO even when Android's load bias is only 4/16 KiB
     * aligned, while the guest window itself remains 64 KiB aligned. */
    previous = low;
    for (size_t i = 0; i < sizeof(spans) / sizeof(spans[0]); ++i) {
        uintptr_t start = sr_granule_down((uintptr_t)spans[i].start);
        uintptr_t end = sr_granule_up((uintptr_t)spans[i].end);
        if (i && previous < start && mprotect((void *)previous, start - previous, PROT_NONE)) return errno;
        if (mprotect((void *)start, end - start, spans[i].protection)) return errno;
        sr_update_granules(start - base, end - base, true, (spans[i].protection & PROT_WRITE) != 0);
        previous = end;
    }
    return 0;
}
#endif

int sr_window_commit(uint32_t guest_low, uint32_t guest_high, int protection) {
    int host_protection;
    if (protection == SR_PROT_READ_WRITE) {
        host_protection = PROT_READ | PROT_WRITE;
    } else if (protection == SR_PROT_READ) {
        host_protection = PROT_READ;
    } else if (protection == SR_PROT_NONE) {
        host_protection = PROT_NONE;
    } else {
        return EINVAL;
    }
    if (!sr_window_range_valid(guest_low, guest_high)) return EINVAL;
    pthread_mutex_lock(&sr_state.window_lock);
    int result = 0;
    if (mprotect(sr_state.window + guest_low, (size_t)(guest_high - guest_low),
                 host_protection) != 0) {
        result = errno != 0 ? errno : EINVAL;
    } else {
        sr_update_granules(guest_low, guest_high, host_protection != PROT_NONE,
                           (host_protection & PROT_WRITE) != 0);
    }
    pthread_mutex_unlock(&sr_state.window_lock);
    return result;
}

int sr_window_release(uint32_t guest_low, uint32_t guest_high) {
    if (!sr_window_range_valid(guest_low, guest_high)) return EINVAL;
    pthread_mutex_lock(&sr_state.window_lock);
    /* MAP_FIXED replaces only pages this process already reserved, with
       fresh zero PROT_NONE pages, releasing their memory. */
    void *target = sr_state.window + guest_low;
    void *mapped = mmap(target, (size_t)(guest_high - guest_low), PROT_NONE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED, -1, 0);
    int result = 0;
    if (mapped != target) {
        result = errno != 0 ? errno : EINVAL;
    } else {
        sr_update_granules(guest_low, guest_high, false, false);
    }
    pthread_mutex_unlock(&sr_state.window_lock);
    return result;
}

static bool sr_window_granules(const _Atomic uint64_t *bits, uint32_t address, uint32_t size) {
    if (sr_state.window == NULL || size == 0) return false;
    const uint64_t end = (uint64_t)address + size;
    if (end > SR_WINDOW_BYTES) return false;
    for (uint64_t granule = address / SR_WINDOW_GRANULE;
         granule <= (end - 1) / SR_WINDOW_GRANULE; ++granule) {
        if (!sr_bit((_Atomic uint64_t *)bits, (uint32_t)granule)) return false;
    }
    return true;
}

int sr_window_readable(uint32_t address, uint32_t size) {
    return sr_window_granules(sr_state.readable, address, size);
}

int sr_window_writable(uint32_t address, uint32_t size) {
    return sr_window_granules(sr_state.writable, address, size);
}

bool sr_guest_read_u32(uint32_t address, uint32_t *value) {
    if (!sr_window_readable(address, 4)) return false;
    memcpy(value, sr_state.window + address, sizeof(*value));
    return true;
}

bool sr_guest_address_in_window(uintptr_t host, uint32_t *guest) {
    const uintptr_t base = (uintptr_t)sr_state.window;
    if (base == 0 || host < base || host - base >= SR_WINDOW_RESERVATION) return false;
    const uint64_t offset = host - base;
    *guest = offset >= SR_WINDOW_BYTES ? UINT32_MAX : (uint32_t)offset;
    return true;
}

static uint32_t sr_round_granule(uint64_t value) {
    return (uint32_t)((value + SR_WINDOW_GRANULE - 1) & ~(uint64_t)(SR_WINDOW_GRANULE - 1));
}

bool sr_image_runs_valid(const struct sr_image_descriptor *image) {
    if (image->run_count == 0) return image->runs == NULL;
    if (image->runs == NULL) return false;
    uint64_t next = 0, total = 0;
    for (uint32_t index = 0; index < image->run_count; ++index) {
        const struct sr_image_run *run = &image->runs[index];
        const uint64_t end = (uint64_t)run->offset + run->size;
        if (run->size == 0 || run->offset < next || end > image->span) return false;
        next = end;
        total += run->size;
    }
    return total == image->byte_count;
}

int sr_window_map_image(const struct sr_image_descriptor *image) {
    const uint64_t end = (uint64_t)image->guest_base + image->span;
    if (image->guest_base % SR_WINDOW_GRANULE != 0 || image->span == 0 ||
        image->byte_count > image->span || image->guest_base < SR_GUEST_IMAGES_LO ||
        end > SR_GUEST_IMAGES_HI || (image->byte_count != 0 && image->bytes == NULL) ||
        !sr_image_runs_valid(image)) {
        return EINVAL;
    }
    const uint32_t high = sr_round_granule(end);
    if (sr_window_readable(image->guest_base, 1) || sr_window_readable(high - 1, 1)) {
        return EEXIST;
    }
    int result = sr_window_commit(image->guest_base, high, SR_PROT_READ_WRITE);
    if (result != 0) return result;
    if (image->run_count == 0) {
        memcpy(sr_state.window + image->guest_base, image->bytes, image->byte_count);
    } else {
        /* Freshly committed window bytes are zero; only the runs differ. */
        const uint8_t *bytes = image->bytes;
        for (uint32_t index = 0; index < image->run_count; ++index) {
            const struct sr_image_run *run = &image->runs[index];
            memcpy(sr_state.window + image->guest_base + run->offset, bytes, run->size);
            bytes += run->size;
        }
    }
    if (image->readonly_high > image->readonly_low) {
        if (image->readonly_low < image->guest_base || image->readonly_high > high ||
            image->readonly_low % SR_WINDOW_GRANULE != 0 ||
            image->readonly_high % SR_WINDOW_GRANULE != 0) {
            return EINVAL;
        }
        result = sr_window_commit(image->readonly_low, image->readonly_high, SR_PROT_READ);
    }
    return result;
}

int sr_window_map_boundary(uint32_t guest_base, const uint8_t *bytes, uint32_t size) {
    if (size == 0) return 0;
    const uint64_t end = (uint64_t)guest_base + size;
    if (bytes == NULL || guest_base < SR_GUEST_BOUNDARY_LO || end > SR_GUEST_BOUNDARY_HI ||
        guest_base % SR_WINDOW_GRANULE != 0) return EINVAL;
    const uint32_t high = sr_round_granule(end);
    if (sr_window_readable(guest_base, 1) || sr_window_readable(high - 1, 1)) return EEXIST;
    const int result = sr_window_commit(guest_base, high, SR_PROT_READ_WRITE);
    if (result != 0) return result;
    memcpy(sr_state.window + guest_base, bytes, size);
    return 0;
}

/* SR-C4: one EHABI index entry for the host-boundary range (see
   SR_GUEST_RUNTIME_EH_BASE).  Words, all guest-relative prel31:
     +0  fnstart  -> SR_EH_BOUNDARY_RANGE_LO
     +4  content  -> +8 (generic model)
     +8  personality -> SR_EH_BOUNDARY_PERSONALITY
     +12 0 additional words; "finish" opcodes
   The granule is read-only once written. */
static uint32_t sr_prel31(uint32_t place, uint32_t target) {
    return (target - place) & 0x7FFFFFFFU;
}

int sr_window_install_eh_boundary(void) {
    const uint32_t base = SR_GUEST_RUNTIME_EH_BASE;
    if (sr_window_readable(base, 16)) return 0;
    int result = sr_window_commit(base, base + SR_WINDOW_GRANULE, SR_PROT_READ_WRITE);
    if (result != 0) return result;
    const uint32_t words[4] = {
        sr_prel31(base, SR_EH_BOUNDARY_RANGE_LO),
        sr_prel31(base + 4, base + 8),
        sr_prel31(base + 8, SR_EH_BOUNDARY_PERSONALITY),
        0x00B0B0B0U,
    };
    memcpy(sr_state.window + base, words, sizeof(words));
    return sr_window_commit(base, base + SR_WINDOW_GRANULE, SR_PROT_READ);
}

/* The helpers themselves are dispatch targets (sr_dispatch.c); this page holds
   the version word that code reads before it calls one. Only the host page
   with the word is readable, and the granule stays unreadable to bridges, so
   the top addresses remain invalid as pointers. */
int sr_window_install_kuser_page(void) {
    const long page = sysconf(_SC_PAGESIZE);
    if (page <= 0 || page > SR_WINDOW_GRANULE) return EINVAL;
    uint8_t *base = sr_state.window + SR_KUSER_PAGE;
    if (mprotect(base, (size_t)page, PROT_READ | PROT_WRITE) != 0) return errno;
    const uint32_t version = SR_KUSER_VERSION;
    memcpy(sr_state.window + SR_KUSER_VERSION_WORD, &version, sizeof(version));
    return mprotect(base, (size_t)page, PROT_READ) != 0 ? errno : 0;
}

/* Replaces one word of a mapped image, also in its read-only data. False if it
   does not hold ``expected`` or its page cannot be opened. */
bool sr_window_replace_word(uint32_t address, uint32_t expected, uint32_t value) {
    uint32_t now;
    if (address % 4 != 0 || !sr_guest_read_u32(address, &now) || now != expected) return false;
    const bool writable = sr_window_writable(address, 4) != 0;
    const uintptr_t page = (uintptr_t)sysconf(_SC_PAGESIZE);
    uint8_t *target = sr_state.window + address;
    void *base = (void *)((uintptr_t)target & ~(page - 1));
    if (!writable && mprotect(base, page, PROT_READ | PROT_WRITE) != 0) return false;
    memcpy(target, &value, sizeof(value));
    return writable || mprotect(base, page, PROT_READ) == 0;
}

const struct sr_image_descriptor *sr_image_containing(uint32_t guest) {
    const struct sr_runtime_tables *tables = sr_tables_for_guest(guest);
    if (tables == NULL) return NULL;
    for (uint32_t index = 0; index < tables->image_count; ++index) {
        const struct sr_image_descriptor *image = &tables->images[index];
        if (guest >= image->guest_base && guest - image->guest_base < image->span) return image;
    }
    return NULL;
}

uint32_t sr_guest_base(const char *image_name) {
    if (image_name == NULL) return 0;
    const uint32_t count = atomic_load_explicit(&sr_state.registration_count,
                                                memory_order_acquire);
    for (uint32_t table_index = 0; table_index < count; ++table_index) {
        const struct sr_runtime_tables *tables = sr_state.registrations[table_index];
        for (uint32_t index = 0; index < tables->image_count; ++index) {
            if (tables->images[index].name != NULL &&
                strcmp(tables->images[index].name, image_name) == 0) {
                return tables->images[index].guest_base;
            }
        }
    }
    return 0;
}
