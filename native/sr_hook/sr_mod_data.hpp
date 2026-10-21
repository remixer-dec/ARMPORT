#pragma once
/* Explicit views of ARM32 game data for native mods. No native pointer is
   stored in guest bytes. Game structures keep their original four-byte slots. */
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <type_traits>

extern "C" void* sr_rt_window_base();
extern "C" int sr_rt_window_readable(uint32_t, uint32_t);
extern "C" int sr_rt_window_writable(uint32_t, uint32_t);

// The embedded runtime's window state (sr_mod_window_view.c): the launcher's
// accessors check its granule bitmaps inline, as sr_rt_window_readable/writable
// do, instead of calling the runtime for every field. Absent (weak) in builds
// without the embedded runtime, which keep the calls.
struct sr_mod_window_view {
    uint8_t* const* window;
    const uint64_t* readable;
    const uint64_t* writable;
};
extern "C" const sr_mod_window_view sr_mod_window_view __attribute__((weak, visibility("hidden")));

namespace sr_mod {
inline void* window_base() {
    return &sr_mod_window_view ? *sr_mod_window_view.window : sr_rt_window_base();
}
// One bit per 64 KiB granule; every granule of [address, address + size) set.
inline bool window_granules(const uint64_t* bits, uint32_t address, uint32_t size) {
    if (!*sr_mod_window_view.window || !size) return false;
    const uint64_t end = uint64_t(address) + size;
    if (end > UINT64_C(0x100000000)) return false;
    for (uint64_t granule = address >> 16; granule <= (end - 1) >> 16; ++granule)
        if (!((__atomic_load_n(&bits[granule / 64], __ATOMIC_ACQUIRE) >> (granule % 64)) & 1)) return false;
    return true;
}
inline bool window_readable(uint32_t address, uint32_t size) {
    return &sr_mod_window_view ? window_granules(sr_mod_window_view.readable, address, size)
                               : sr_rt_window_readable(address, size) != 0;
}
inline bool window_writable(uint32_t address, uint32_t size) {
    return &sr_mod_window_view ? window_granules(sr_mod_window_view.writable, address, size)
                               : sr_rt_window_writable(address, size) != 0;
}
// An address is a C pointer value, not proof that memory is accessible.
// Opaque tokens, one-past pointers and ignored source arguments can name
// unmapped bytes. Accessors below enforce the actual read/write contract.
inline bool encode_address(const volatile void* pointer, uint32_t* result) {
    if (!result) return false;
    if (!pointer) { *result = 0; return true; }
    uintptr_t base = reinterpret_cast<uintptr_t>(window_base());
    uintptr_t value = reinterpret_cast<uintptr_t>(pointer);
    if (!base || value <= base || value - base > UINT32_MAX) return false;
    uint32_t guest = static_cast<uint32_t>(value - base);
    *result = guest;
    return true;
}
inline void* decode_address(uint32_t guest) {
    if (!guest) return nullptr;
    uintptr_t base = reinterpret_cast<uintptr_t>(window_base());
    if (!base || guest > UINTPTR_MAX - base) return nullptr;
    return reinterpret_cast<void*>(base + guest);
}
inline bool encode_pointer(const volatile void* pointer, uint32_t* result) {
    uint32_t guest;
    if (!result || !encode_address(pointer, &guest) ||
        (guest && !window_readable(guest, 1))) return false;
    *result = guest;
    return true;
}
inline void* decode_pointer(uint32_t guest, size_t bytes, bool writable = false) {
    if (!guest || !bytes || bytes > UINT32_MAX ||
        bytes > UINT64_C(0x100000000) - guest) return nullptr;
    uintptr_t base;
    if (&sr_mod_window_view) {
        base = reinterpret_cast<uintptr_t>(*sr_mod_window_view.window);
        if (!base) return nullptr;
        // Read and write permissions cover the same extent. Walk it once,
        // with fresh acquire loads, instead of repeating all range arithmetic
        // and the window lookup for each permission map.
        const uint64_t last = (uint64_t(guest)+bytes-1)>>16;
        for (uint64_t granule=guest>>16; granule<=last; ++granule) {
            const uint64_t mask=UINT64_C(1)<<(granule%64);
            if (!(__atomic_load_n(&sr_mod_window_view.readable[granule/64], __ATOMIC_ACQUIRE)&mask) ||
                (writable && !(__atomic_load_n(&sr_mod_window_view.writable[granule/64], __ATOMIC_ACQUIRE)&mask)))
                return nullptr;
        }
    } else {
        if (!window_readable(guest, static_cast<uint32_t>(bytes)) ||
            (writable && !window_writable(guest, static_cast<uint32_t>(bytes)))) return nullptr;
        base = reinterpret_cast<uintptr_t>(window_base());
    }
    if (!base || guest > UINTPTR_MAX - base || bytes - 1 > UINTPTR_MAX - base - guest) return nullptr;
    return reinterpret_cast<void*>(base + guest);
}

// Preserve both the object's base-read contract and the actual field extent.
// With the embedded runtime, a field in the same permission granule proves
// the base readable too. Generic backends may have finer ranges and retain
// their independent base check. No permission result survives this access.
inline void* decode_field(uint32_t guest, size_t offset, size_t bytes, bool writable = false) {
    if (!guest || offset>UINT32_MAX-guest) return nullptr;
    const uint32_t field=guest+static_cast<uint32_t>(offset);
    if (offset && (!&sr_mod_window_view || guest>>16 != field>>16) &&
        !window_readable(guest,1)) return nullptr;
    return decode_pointer(field,bytes,writable);
}

template<class T> struct Pointer32 {
    static_assert(!std::is_function_v<T>, "Code addresses require a call adapter");
    uint32_t address;
    T* get(size_t count = 1, bool writable = false) const {
        constexpr size_t width = [] { if constexpr (std::is_void_v<T>) return size_t{1};
                                     else return sizeof(T); }();
        if (count > UINT32_MAX / width) return nullptr;
        return static_cast<T*>(decode_pointer(address, count * width, writable));
    }
    bool set(T* pointer) { return encode_pointer(pointer, &address); }
};
static_assert(sizeof(Pointer32<void>) == 4);

template<class T> bool read_field(const void* object, size_t offset, T* result) {
    static_assert(std::is_trivially_copyable_v<T> && !std::is_pointer_v<T>,
                  "Use Pointer32 for guest pointer fields");
    uint32_t guest;
    if (!result || !object || !encode_address(object, &guest) ||
        offset > UINT32_MAX - guest) return false;
    void* source = decode_field(guest, offset, sizeof(T));
    if (!source) return false;
    std::memcpy(result, source, sizeof(T));
    return true;
}
template<class T> bool write_field(void* object, size_t offset, const T& value) {
    static_assert(std::is_trivially_copyable_v<T> && !std::is_pointer_v<T>,
                  "Use Pointer32 for guest pointer fields");
    uint32_t guest;
    if (!object || !encode_address(object, &guest) || offset > UINT32_MAX - guest) return false;
    void* target = decode_field(guest, offset, sizeof(T), true);
    if (!target) return false;
    std::memcpy(target, &value, sizeof(T));
    return true;
}

template<class T> struct Vector32 {
    static_assert(std::is_trivially_copyable_v<T> && !std::is_pointer_v<T>,
                  "Pointer vectors use Pointer32 elements");
    Pointer32<T> begin, end, capacity;
    bool bounds(size_t* result) const {
        if (!result || end.address < begin.address || capacity.address < end.address ||
            (end.address - begin.address) % sizeof(T) ||
            (capacity.address - begin.address) % sizeof(T) ||
            (!begin.address && (end.address || capacity.address))) return false;
        size_t bytes = end.address - begin.address;
        *result = bytes / sizeof(T);
        return true;
    }
    bool size(size_t* result) const {
        return bounds(result) && (!*result || decode_pointer(begin.address,*result*sizeof(T)));
    }
    bool read(size_t index, T* result) const {
        size_t count;
        if (!result || !bounds(&count) || index >= count) return false;
        const auto* source = static_cast<const unsigned char*>(decode_pointer(begin.address,count*sizeof(T)));
        if (!source) return false;
        std::memcpy(result, source+index*sizeof(T), sizeof(T));
        return true;
    }
};
static_assert(sizeof(Vector32<int>) == 12);
} // namespace sr_mod
