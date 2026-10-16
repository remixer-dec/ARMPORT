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

namespace sr_mod {
// An address is a C pointer value, not proof that memory is accessible.
// Opaque tokens, one-past pointers and ignored source arguments can name
// unmapped bytes. Accessors below enforce the actual read/write contract.
inline bool encode_address(const volatile void* pointer, uint32_t* result) {
    if (!result) return false;
    if (!pointer) { *result = 0; return true; }
    uintptr_t base = reinterpret_cast<uintptr_t>(sr_rt_window_base());
    uintptr_t value = reinterpret_cast<uintptr_t>(pointer);
    if (!base || value <= base || value - base > UINT32_MAX) return false;
    uint32_t guest = static_cast<uint32_t>(value - base);
    *result = guest;
    return true;
}
inline void* decode_address(uint32_t guest) {
    if (!guest) return nullptr;
    uintptr_t base = reinterpret_cast<uintptr_t>(sr_rt_window_base());
    if (!base || guest > UINTPTR_MAX - base) return nullptr;
    return reinterpret_cast<void*>(base + guest);
}
inline bool encode_pointer(const volatile void* pointer, uint32_t* result) {
    uint32_t guest;
    if (!result || !encode_address(pointer, &guest) ||
        (guest && !sr_rt_window_readable(guest, 1))) return false;
    *result = guest;
    return true;
}
inline void* decode_pointer(uint32_t guest, size_t bytes, bool writable = false) {
    if (!guest || !bytes || bytes > UINT32_MAX ||
        bytes > UINT64_C(0x100000000) - guest ||
        !sr_rt_window_readable(guest, static_cast<uint32_t>(bytes)) ||
        (writable && !sr_rt_window_writable(guest, static_cast<uint32_t>(bytes)))) return nullptr;
    uintptr_t base = reinterpret_cast<uintptr_t>(sr_rt_window_base());
    if (!base || guest > UINTPTR_MAX - base || bytes - 1 > UINTPTR_MAX - base - guest) return nullptr;
    return reinterpret_cast<void*>(base + guest);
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
    if (!result || !object || !encode_pointer(object, &guest) ||
        offset > UINT32_MAX - guest) return false;
    void* source = decode_pointer(guest + static_cast<uint32_t>(offset), sizeof(T));
    if (!source) return false;
    std::memcpy(result, source, sizeof(T));
    return true;
}
template<class T> bool write_field(void* object, size_t offset, const T& value) {
    static_assert(std::is_trivially_copyable_v<T> && !std::is_pointer_v<T>,
                  "Use Pointer32 for guest pointer fields");
    uint32_t guest;
    if (!object || !encode_pointer(object, &guest) || offset > UINT32_MAX - guest) return false;
    void* target = decode_pointer(guest + static_cast<uint32_t>(offset), sizeof(T), true);
    if (!target) return false;
    std::memcpy(target, &value, sizeof(T));
    return true;
}

template<class T> struct Vector32 {
    static_assert(std::is_trivially_copyable_v<T> && !std::is_pointer_v<T>,
                  "Pointer vectors use Pointer32 elements");
    Pointer32<T> begin, end, capacity;
    bool size(size_t* result) const {
        if (!result || end.address < begin.address || capacity.address < end.address ||
            (end.address - begin.address) % sizeof(T) ||
            (capacity.address - begin.address) % sizeof(T) ||
            (!begin.address && (end.address || capacity.address))) return false;
        size_t bytes = end.address - begin.address;
        if (bytes && !decode_pointer(begin.address, bytes)) return false;
        *result = bytes / sizeof(T);
        return true;
    }
    bool read(size_t index, T* result) const {
        size_t count;
        if (!result || !size(&count) || index >= count) return false;
        void* source = decode_pointer(begin.address + static_cast<uint32_t>(index * sizeof(T)), sizeof(T));
        if (!source) return false;
        std::memcpy(result, source, sizeof(T));
        return true;
    }
};
static_assert(sizeof(Vector32<int>) == 12);
} // namespace sr_mod
