#pragma once
#include "sr_mod_data.hpp"
#include <cstdlib>
#include <iterator>

namespace sr_mod {
// A source cast to a pointer slot must validate the whole four-byte extent,
// not merely the first byte of its containing callback object.
template<class Slot, class Pointer> Slot* guest_slot_cast(Pointer pointer) {
    static_assert(std::is_pointer_v<Pointer> && sizeof(Slot) == 4);
    uint32_t address;
    if (!encode_address(pointer, &address) || address % alignof(Slot)) std::abort();
    auto* slot = static_cast<Slot*>(decode_pointer(address, sizeof(Slot), !std::is_const_v<Slot>));
    if (!slot) std::abort();
    return slot;
}
// A generated guest-record field. Native local pointers keep their C++ type;
// only fields the compiler contract identifies as game storage use this view.
template<class T, bool = std::is_void_v<T>> struct GuestIteratorTraits {};
template<class T> struct GuestIteratorTraits<T, false> {
    using value_type = std::remove_cv_t<T>;
    using difference_type = std::ptrdiff_t;
    using pointer = T*;
    using reference = T&;
    using iterator_category = std::random_access_iterator_tag;
};
template<class T> struct GuestPointer : GuestIteratorTraits<T> {
    static_assert(!std::is_pointer_v<T> && !std::is_function_v<T>,
                  "Nested guest pointers require recursively represented slots");
    std::uint32_t address = 0;
    GuestPointer() = default;
    GuestPointer(std::nullptr_t) : address(0) {}
    template<class U, std::enable_if_t<std::is_convertible_v<U*,T*>,int> = 0>
    GuestPointer(const GuestPointer<U>& pointer) : address(pointer.address) {}
    GuestPointer(T* pointer) { assign(pointer); }
    void assign(T* pointer) {
        if (!encode_address(pointer, &address)) std::abort();
    }
    GuestPointer& operator=(T* pointer) { assign(pointer); return *this; }
    T* get() const volatile {
        auto* result = static_cast<T*>(decode_address(address));
        if (address && !result) std::abort();
        return result;
    }
    // Converting/storing a pointer does not access its pointee. Dereferencing
    // a represented slot does, and retains the full extent/permission checks.
    T* checked() const volatile {
        if (!address) return nullptr;
        constexpr size_t size = [] { if constexpr (std::is_void_v<T>) return size_t{1}; else return sizeof(T); }();
        constexpr size_t alignment = [] { if constexpr (std::is_void_v<T>) return size_t{1}; else return alignof(T); }();
        if (address % alignment) std::abort();
        auto* result = static_cast<T*>(decode_pointer(address, size, !std::is_const_v<T>));
        if (!result) std::abort();
        return result;
    }
    operator T*() const volatile { return get(); }
    T* operator->() const { return checked(); }
    template<class U = T> U& operator*() const { auto* p=checked(); if (!p) std::abort(); return *p; }
    GuestPointer& operator++() {
        static_assert(!std::is_void_v<T>);
        if (!address || address > UINT32_MAX-sizeof(T)) std::abort();
        address += sizeof(T); return *this;
    }
    GuestPointer operator++(int) { GuestPointer previous = *this; ++*this; return previous; }
    GuestPointer& operator+=(std::ptrdiff_t count) {
        static_assert(!std::is_void_v<T>);
        if (!address && count) std::abort();
        if (count>0 && static_cast<uint64_t>(count)>(UINT32_MAX-address)/sizeof(T)) std::abort();
        if (count<0 && static_cast<uint64_t>(-(count+1))+1>address/sizeof(T)) std::abort();
        address=static_cast<uint32_t>(static_cast<int64_t>(address)+count*static_cast<int64_t>(sizeof(T)));
        return *this;
    }
    GuestPointer operator+(std::ptrdiff_t count) const { auto result=*this; result+=count; return result; }
    GuestPointer& operator-=(std::ptrdiff_t count) {
        if (count == std::numeric_limits<std::ptrdiff_t>::min()) std::abort();
        return *this += -count;
    }
    GuestPointer operator-(std::ptrdiff_t count) const { auto result=*this; result-=count; return result; }
    GuestPointer& operator--() { return *this -= 1; }
    GuestPointer operator--(int) { auto previous=*this; --*this; return previous; }
    friend std::ptrdiff_t operator-(GuestPointer left, GuestPointer right) {
        static_assert(!std::is_void_v<T>);
        int64_t bytes = static_cast<int64_t>(left.address)-right.address;
        if ((!left.address || !right.address) && left.address != right.address) std::abort();
        if (bytes % static_cast<int64_t>(sizeof(T))) std::abort();
        return static_cast<std::ptrdiff_t>(bytes / static_cast<int64_t>(sizeof(T)));
    }
    friend bool operator<(GuestPointer left, GuestPointer right) { return left.address < right.address; }
    friend bool operator<=(GuestPointer left, GuestPointer right) { return !(right < left); }
    friend bool operator>(GuestPointer left, GuestPointer right) { return right < left; }
    friend bool operator>=(GuestPointer left, GuestPointer right) { return !(left < right); }
    friend GuestPointer operator+(std::ptrdiff_t count, GuestPointer pointer) { return pointer+count; }
    template<class U = T> U& operator[](std::ptrdiff_t index) const { return *(*this+index); }
    friend bool operator==(GuestPointer left, GuestPointer right) { return left.address == right.address; }
    friend bool operator!=(GuestPointer left, GuestPointer right) { return !(left == right); }
    // Identity comparisons need no readable memory (code locations, one-past).
    // A value outside the window that fits 32 bits is a game code location
    // (sr_mod_game_code_pointer): host mappings lie above 4 GiB.
    static bool same(T* pointer, std::uint32_t address) {
        std::uint32_t value;
        if (encode_address(pointer, &value)) return value == address;
        const auto raw = reinterpret_cast<std::uintptr_t>(pointer);
        return raw <= UINT32_MAX && raw == address;
    }
    // Bounds against native cursors compare window addresses (one-past ends
    // need not be readable).
    static std::uintptr_t host(std::uint32_t address) {
        return reinterpret_cast<std::uintptr_t>(decode_address(address));
    }
    friend bool operator<(T* left, GuestPointer right) { return reinterpret_cast<std::uintptr_t>(left) < host(right.address); }
    friend bool operator<(GuestPointer left, T* right) { return host(left.address) < reinterpret_cast<std::uintptr_t>(right); }
    friend bool operator<=(T* left, GuestPointer right) { return !(right < left); }
    friend bool operator<=(GuestPointer left, T* right) { return !(right < left); }
    friend bool operator>(T* left, GuestPointer right) { return right < left; }
    friend bool operator>(GuestPointer left, T* right) { return right < left; }
    friend bool operator>=(T* left, GuestPointer right) { return !(left < right); }
    friend bool operator>=(GuestPointer left, T* right) { return !(left < right); }
    friend bool operator==(T* left, GuestPointer right) { return same(left, right.address); }
    friend bool operator!=(T* left, GuestPointer right) { return !same(left, right.address); }
    friend bool operator==(GuestPointer left, T* right) { return same(right, left.address); }
    friend bool operator!=(GuestPointer left, T* right) { return !same(right, left.address); }
    friend bool operator==(const volatile GuestPointer& left, std::nullptr_t) { return left.address == 0; }
    friend bool operator!=(const volatile GuestPointer& left, std::nullptr_t) { return left.address != 0; }
};
static_assert(sizeof(GuestPointer<void>) == 4 && alignof(GuestPointer<void>) == 4);

template<class T> struct GuestStorage { using type = T; };
template<class T> struct GuestStorage<T*> { using type = GuestPointer<typename GuestStorage<T>::type>; };
template<class T> struct GuestStorage<const T> { using type = const typename GuestStorage<T>::type; };
template<class T> struct GuestStorage<volatile T> { using type = volatile typename GuestStorage<T>::type; };
template<class T> struct GuestStorage<const volatile T> { using type = const volatile typename GuestStorage<T>::type; };
template<class T, class Offset> typename GuestStorage<T>::type& guest_field_at(uint32_t base, Offset offset) {
    static_assert(std::is_integral_v<Offset>);
    using Storage = typename GuestStorage<T>::type;
    static_assert(!std::is_void_v<Storage> && !std::is_function_v<Storage>);
    if constexpr (std::is_signed_v<Offset>) { if (offset < 0) std::abort(); }
    if (!base || static_cast<uint64_t>(offset) > UINT32_MAX-base) std::abort();
    const uint32_t address=base+static_cast<uint32_t>(offset);
    if (address % alignof(Storage)) std::abort();
    auto* result = static_cast<Storage*>(decode_field(base, static_cast<size_t>(offset), sizeof(Storage), !std::is_const_v<Storage>));
    if (!result) std::abort();
    return *result;
}
template<class T, class Pointer, class Offset> typename GuestStorage<T>::type& guest_field(Pointer base, Offset offset) {
    static_assert(std::is_pointer_v<Pointer>);
    uint32_t address;
    if (!encode_address(base,&address)) std::abort();
    return guest_field_at<T>(address,offset);
}
template<class T, class U, class Offset> typename GuestStorage<T>::type& guest_field(GuestPointer<U> base, Offset offset) {
    // Reading a field through a cursor must not require write permission on
    // the cursor's first byte. The actual field type and extent determine it.
    return guest_field_at<T>(base.address,offset);
}

template<class Slot, class Pointer> GuestPointer<Slot> guest_view_cast(Pointer pointer) {
    return GuestPointer<Slot>(guest_slot_cast<Slot>(pointer));
}

template<class Pointer, class Integer> Pointer guest_pointer_cast(Integer address) {
    static_assert(std::is_pointer_v<Pointer> && std::is_integral_v<Integer>);
    if constexpr (std::is_signed_v<Integer>) { if (address < 0) std::abort(); }
    if (static_cast<uint64_t>(address) > UINT32_MAX) std::abort();
    if (!address) return nullptr;
    auto* result = static_cast<Pointer>(decode_address(static_cast<uint32_t>(address)));
    if (!result) std::abort();
    return result;
}
}
