#pragma once
#include "sr_mod_abi.hpp"
#include "sr_mod_handle.hpp"

namespace sr_mod {
template<sr_marshal_handle_kind ResultKind, sr_marshal_handle_kind... ArgumentKinds>
struct ResourceCoreCodec : PlainCoreCodec {
    inline static constexpr std::array<sr_marshal_handle_kind,sizeof...(ArgumentKinds)> kinds={ArgumentKinds...};
    template<size_t Index> static constexpr bool resource = kinds[Index] != SR_HANDLE_INVALID;
    template<class T, sr_marshal_handle_kind Kind> static T decode(uint64_t bits) {
        if constexpr (Kind == SR_HANDLE_INVALID) return from_bits<T>(bits);
        else {
            static_assert(std::is_pointer_v<T> && !std::is_function_v<std::remove_pointer_t<T>>);
            if (bits > UINT32_MAX) std::abort();
            return static_cast<T>(sr_mod_handle_decode(static_cast<uint32_t>(bits),Kind));
        }
    }
    template<sr_marshal_handle_kind Kind, class T> static uint64_t encode(T value) {
        if constexpr (Kind == SR_HANDLE_INVALID) return to_bits(value);
        else {
            static_assert(std::is_pointer_v<T> && !std::is_function_v<std::remove_pointer_t<T>>);
            return sr_mod_handle_encode(const_cast<void*>(static_cast<const void*>(value)),Kind);
        }
    }
    template<size_t Index, class T> static T argument_decode(uint64_t bits) { return decode<T,kinds[Index]>(bits); }
    template<size_t Index, class T> static uint64_t argument_encode(T value) { return encode<kinds[Index]>(value); }
    template<class T> static T result_decode(uint64_t bits) {
        // A one-word AAPCS result does not define r1.
        if constexpr (ResultKind != SR_HANDLE_INVALID) bits = static_cast<uint32_t>(bits);
        return decode<T,ResultKind>(bits);
    }
    template<class T> static uint64_t result_encode(T value) { return encode<ResultKind>(value); }
};
}
