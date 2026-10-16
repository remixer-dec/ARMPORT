#pragma once
/* Typed ARM32 base AAPCS (softfp) adapters for native ARM64 C functions.
   Scalars use core words, aligned pairs and the checked ARM32 stack. Game
   structures belong to generated guest views. Aggregates/varargs/code pointers
   need separate contracts and are deliberately rejected. */
#include "sr_mod_data.hpp"
#include "sr_hook.h"
#include "modding/callbacks.h"
#include <array>
#include <cstdlib>
#include <type_traits>
#include <utility>

namespace sr_mod {
template<class T> constexpr bool core_word =
    ((std::is_integral_v<T> || std::is_enum_v<T>) && sizeof(T) <= 8) ||
    std::is_same_v<T, float> || std::is_same_v<T, double> ||
    (std::is_pointer_v<T> && !std::is_function_v<std::remove_pointer_t<T>>);
template<class T> constexpr size_t source_words = std::is_pointer_v<T> ? 1 : (sizeof(T)+3)/4;

template<class T> T from_bits(uint64_t bits) {
    static_assert(core_word<T>, "Unsupported ARM32 core-register type");
    if constexpr (std::is_pointer_v<T>) {
        if (!static_cast<uint32_t>(bits)) return nullptr;
        void* pointer = decode_address(static_cast<uint32_t>(bits));
        if (!pointer) std::abort();
        return static_cast<T>(pointer);
    } else if constexpr (std::is_floating_point_v<T>) {
        T result; std::memcpy(&result, &bits, sizeof(result)); return result;
    // A one-word value lives in the low word (r1 above a one-word result is
    // undefined); a bool in its low byte.
    } else if constexpr (std::is_same_v<std::remove_cv_t<T>, bool>) return static_cast<uint8_t>(bits) != 0;
    else if constexpr (sizeof(T) <= 4) return static_cast<T>(static_cast<uint32_t>(bits));
    else return static_cast<T>(bits);
}
template<class T> uint64_t to_bits(T value) {
    static_assert(core_word<T>, "Unsupported ARM32 core-register type");
    if constexpr (std::is_pointer_v<T>) {
        uint32_t result;
        if (!encode_address(value, &result)) std::abort();
        return result;
    } else if constexpr (std::is_floating_point_v<T>) {
        uint64_t result = 0; std::memcpy(&result, &value, sizeof(value)); return result;
    } else if constexpr (sizeof(T) <= 4) return static_cast<uint32_t>(value);
    else return static_cast<uint64_t>(value);
}
template<class T> T from_word(uint32_t word) { return from_bits<T>(word); }
template<class T> uint32_t to_word(T value) { return static_cast<uint32_t>(to_bits(value)); }

// A codec describes address semantics separately from the native C signature.
// Identical pointer typedefs can denote memory or distinct resource families.
struct PlainCoreCodec {
    template<size_t> static constexpr bool resource = false;
    template<size_t, class T> static T argument_decode(uint64_t bits) { return from_bits<T>(bits); }
    template<size_t, class T> static uint64_t argument_encode(T value) { return to_bits(value); }
    template<class T> static T result_decode(uint64_t bits) { return from_bits<T>(bits); }
    template<class T> static uint64_t result_encode(T value) { return to_bits(value); }
};
template<class Signature, auto Replacement, class Tag, class Codec=PlainCoreCodec> struct CoreHook;
template<class Result, class... Args, auto Replacement, class Tag, class Codec>
struct CoreHook<Result (*)(Args...), Replacement, Tag, Codec> {
    static_assert((core_word<Args> && ...), "Unsupported ARM32 core-register type");
    static_assert([] { if constexpr (std::is_void_v<Result>) return true;
                        else return core_word<Result>; }(), "Unsupported ARM32 return type");
    inline static void* previous_raw = nullptr;
    inline static constexpr auto offsets = [] {
        std::array<size_t, sizeof...(Args)+1> result{};
        size_t position = 0, index = 0;
        ((position = (position + source_words<Args>-1) & ~(source_words<Args>-1),
          result[index++] = position, position += source_words<Args>), ...);
        result[index] = position;
        return result;
    }();
    static constexpr size_t words_count = offsets[sizeof...(Args)] < 4 ? 4 : offsets[sizeof...(Args)];
    static_assert(words_count <= 64, "ARM32 prototype exceeds the bounded adapter contract");
    using Words = std::array<uint32_t, words_count>;
    template<class T> static T decode(const Words& words, size_t index) {
        uint64_t value = words[index];
        if constexpr (source_words<T> == 2) value |= uint64_t(words[index+1]) << 32;
        return from_bits<T>(value);
    }
    template<class T> static void encode(Words& words, size_t index, T value) {
        uint64_t bits = to_bits(value);
        words[index] = static_cast<uint32_t>(bits);
        if constexpr (source_words<T> == 2) words[index+1] = static_cast<uint32_t>(bits >> 32);
    }
    template<size_t... Indices>
    static uint64_t invoke(const Words& words, std::index_sequence<Indices...>) {
        auto argument = [&](auto position, auto* type) {
            constexpr size_t index = decltype(position)::value;
            using T = std::remove_pointer_t<decltype(type)>;
            uint64_t bits = words[offsets[index]];
            if constexpr (source_words<T> == 2) bits |= uint64_t(words[offsets[index]+1]) << 32;
            return Codec::template argument_decode<index,T>(bits);
        };
        if constexpr (std::is_void_v<Result>) {
            modding::invoke_callback(Replacement, argument(std::integral_constant<size_t,Indices>{}, static_cast<Args*>(nullptr))...); return 0;
        } else return Codec::result_encode(modding::invoke_callback(Replacement,
            argument(std::integral_constant<size_t,Indices>{}, static_cast<Args*>(nullptr))...));
    }
    static uint64_t entry(uint32_t r0, uint32_t r1, uint32_t r2, uint32_t r3) {
        Words words{};
        words[0]=r0; words[1]=r1; words[2]=r2; words[3]=r3;
        for (size_t index=4; index<words_count; ++index)
            if (!sr_hook_stack_read(static_cast<uint32_t>(index-4), &words[index])) std::abort();
        return invoke(words, std::index_sequence_for<Args...>{});
    }
    template<size_t... Indices> static Words encode_arguments(std::index_sequence<Indices...>, Args... args) {
        Words words{};
        auto argument = [&](auto position, auto value) {
            constexpr size_t index = decltype(position)::value;
            uint64_t bits = Codec::template argument_encode<index>(value);
            words[offsets[index]] = static_cast<uint32_t>(bits);
            if constexpr (source_words<decltype(value)> == 2) words[offsets[index]+1] = static_cast<uint32_t>(bits >> 32);
        };
        (argument(std::integral_constant<size_t,Indices>{}, args), ...); return words;
    }
    struct StackRestore {
        std::array<uint32_t, words_count-4> saved{};
        size_t changed = 0;
        ~StackRestore() {
            for (size_t index=0; index<changed; ++index)
                if (!sr_hook_stack_write(static_cast<uint32_t>(index), saved[index])) std::abort();
        }
    };
    static Result previous(Args... args) {
        auto original = reinterpret_cast<sr_hook_function>(__atomic_load_n(&previous_raw, __ATOMIC_ACQUIRE));
        if (!original) std::abort();
        Words words = encode_arguments(std::index_sequence_for<Args...>{}, args...);
        StackRestore restore;
        for (size_t index=4; index<words_count; ++index) {
            if (!sr_hook_stack_read(static_cast<uint32_t>(index-4), &restore.saved[index-4]) ||
                !sr_hook_stack_write(static_cast<uint32_t>(index-4), words[index])) std::abort();
            ++restore.changed;
        }
        uint64_t result = original(words[0], words[1], words[2], words[3]);
        if constexpr (!std::is_void_v<Result>) return Codec::template result_decode<Result>(result);
    }
};

template<auto Replacement, class Tag = std::integral_constant<decltype(Replacement), Replacement>, class Codec=PlainCoreCodec>
using NativeHook = CoreHook<decltype(Replacement), Replacement, Tag, Codec>;
// Patch bytes name a native callout by token: the same typed ARM32
// adapter a hook replacement gets (see sr_mod_patch.h).
extern "C" uint32_t sr_mod_patch_callout(sr_hook_function adapter);
template<auto Callback> std::uintptr_t patch_callout() {
    const uint32_t token = sr_mod_patch_callout(&NativeHook<Callback>::entry);
    if (!token) std::abort();
    return token;
}
} // namespace sr_mod
