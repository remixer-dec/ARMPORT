#pragma once

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <sys/mman.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

namespace armport::oracle {

struct RangeSegment {
    uintptr_t start;
    uintptr_t end;
};

inline constexpr size_t kRangeGranule = 0x10000U;
inline constexpr std::array<RangeSegment, 2> kRangeSegments{{
    {0x00010000U, 0x01000000U},
    {0x10000000U, 0x2c000000U},
}};

inline bool range_is_owned(uint32_t address, uint32_t size) {
    if (size == 0U || address > UINT32_MAX - size) return false;
    const uintptr_t end = static_cast<uintptr_t>(address) + size;
    for (const RangeSegment& segment : kRangeSegments) {
        if (address >= segment.start && end <= segment.end) return true;
    }
    return false;
}

inline bool supports_map_fixed_noreplace() {
    constexpr int flags = MAP_PRIVATE | MAP_ANONYMOUS;
    void* occupied = mmap(nullptr, kRangeGranule, PROT_NONE, flags, -1, 0);
    if (occupied == MAP_FAILED) return false;
    void* duplicate = mmap(occupied, kRangeGranule, PROT_NONE,
                           flags | MAP_FIXED_NOREPLACE, -1, 0);
    const bool supported = duplicate == MAP_FAILED && errno == EEXIST;
    if (duplicate != MAP_FAILED) munmap(duplicate, kRangeGranule);
    munmap(occupied, kRangeGranule);
    return supported;
}

// Older kernels can treat MAP_FIXED_NOREPLACE as a hint. Verify the address
// before allowing any caller to replace pages inside the reservation.
inline void* reserve_exact(uintptr_t address, size_t size, bool fixed_noreplace,
                           int* failure_errno = nullptr, int extra_flags = 0) {
    const int flags = MAP_PRIVATE | MAP_ANONYMOUS | extra_flags |
        (fixed_noreplace ? MAP_FIXED_NOREPLACE : 0);
    void* mapped = mmap(reinterpret_cast<void*>(address), size, PROT_NONE, flags, -1, 0);
    if (mapped != MAP_FAILED && reinterpret_cast<uintptr_t>(mapped) == address) return mapped;
    if (failure_errno != nullptr) *failure_errno = mapped == MAP_FAILED ? errno : 0;
    if (mapped != MAP_FAILED) munmap(mapped, size);
    return MAP_FAILED;
}

}  // namespace armport::oracle
