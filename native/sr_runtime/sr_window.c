/* SR-C3 guest window: reservation, 64 KiB region commit, image mapping. */

#include "sr_runtime_internal.h"

#include <errno.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

struct sr_runtime_state sr_state = {
    .window_lock = PTHREAD_MUTEX_INITIALIZER,
};

int sr_window_reserve(void) {
    if (sr_state.window != NULL) return 0;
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
}

void *sr_window_base(void) {
    return sr_state.window;
}

void *sr_guest_pointer(uint32_t guest) {
    return sr_state.window + guest;
}

/* Commit only between the null guard and the high guard. */
static bool sr_window_range_valid(uint32_t low, uint32_t high) {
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

int sr_window_map_image(const struct sr_image_descriptor *image) {
    const uint64_t end = (uint64_t)image->guest_base + image->span;
    if (image->guest_base % SR_WINDOW_GRANULE != 0 || image->span == 0 ||
        image->byte_count > image->span || image->guest_base < SR_GUEST_IMAGES_LO ||
        end > SR_GUEST_IMAGES_HI || (image->byte_count != 0 && image->bytes == NULL)) {
        return EINVAL;
    }
    const uint32_t high = sr_round_granule(end);
    if (sr_window_readable(image->guest_base, 1) || sr_window_readable(high - 1, 1)) {
        return EEXIST;
    }
    int result = sr_window_commit(image->guest_base, high, SR_PROT_READ_WRITE);
    if (result != 0) return result;
    memcpy(sr_state.window + image->guest_base, image->bytes, image->byte_count);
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
