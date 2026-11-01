#pragma once
/* Typed calls into translated game entries. Default calls require actual
   guest-addressable storage; compiler sizes never imply a borrowing lifetime.
   Scoped copying is available only through an explicit BorrowedGuestCall. */
#include "sr_mod_abi.hpp"
#include "sr_runtime.h"
#include <tuple>

namespace sr_mod {
inline constexpr size_t c_string_span=UINT32_MAX;
extern "C" uint32_t sr_mod_scratch_alloc(uint32_t);
extern "C" void sr_mod_scratch_free(uint32_t);
class DirectPointer {
    uint32_t guest=0;
public:
    explicit DirectPointer(const void* pointer, size_t size=0, bool writable=false) {
        if (!encode_pointer(pointer,&guest) ||
            (guest && size && !decode_pointer(guest,size,writable))) std::abort();
    }
    uint32_t address() const { return guest; }
};
// A synchronous const-string argument. The caller retains ownership; the
// callee may read/copy it during the call, never retain this borrowed buffer.
class BorrowedCString {
    uint32_t guest=0;
    bool staged=false;
public:
    explicit BorrowedCString(const char* pointer) {
        if (!pointer) return;
        constexpr size_t maximum=65536;
        if (encode_pointer(pointer,&guest)) {
            for (size_t size=0;size<maximum;++size) {
                auto* byte=static_cast<const char*>(decode_pointer(guest,size+1));
                if (!byte) std::abort();
                if (!byte[size]) return;
            }
            std::abort();
        }
        size_t length=strnlen(pointer,maximum);
        if (length==maximum) std::abort();
        guest=sr_mod_scratch_alloc(static_cast<uint32_t>(length+1));
        void* storage=decode_pointer(guest,length+1,true);
        if (!guest || !storage) std::abort();
        staged=true; std::memcpy(storage,pointer,length+1);
    }
    BorrowedCString(const BorrowedCString&)=delete;
    BorrowedCString& operator=(const BorrowedCString&)=delete;
    BorrowedCString(BorrowedCString&& other) noexcept :guest(other.guest),staged(other.staged) { other.staged=false; }
    ~BorrowedCString() { if (staged) sr_mod_scratch_free(guest); }
    uint32_t address() const { return guest; }
};
template<size_t Bytes, bool Writable> class BorrowedPointer {
    uint32_t guest = 0;
    void* native = nullptr;
    bool staged = false;
public:
    explicit BorrowedPointer(const void* pointer) {
        static_assert(Bytes > 0 && Bytes <= UINT32_MAX);
        if (!pointer) return;
        if (encode_pointer(pointer,&guest)) {
            if (!decode_pointer(guest,Bytes,Writable)) std::abort();
            return;
        }
        guest=sr_mod_scratch_alloc(static_cast<uint32_t>(Bytes));
        void* storage=decode_pointer(guest,Bytes,true);
        if (!guest || !storage) std::abort();
        native=const_cast<void*>(pointer); staged=true;
        std::memcpy(storage,pointer,Bytes);
    }
    BorrowedPointer(const BorrowedPointer&)=delete;
    BorrowedPointer& operator=(const BorrowedPointer&)=delete;
    BorrowedPointer(BorrowedPointer&& other) noexcept
        : guest(other.guest),native(other.native),staged(other.staged) { other.staged=false; }
    ~BorrowedPointer() {
        if (!staged) return;
        if constexpr (Writable) {
            void* storage=decode_pointer(guest,Bytes);
            if (!storage) std::abort();
            std::memcpy(native,storage,Bytes);
        }
        sr_mod_scratch_free(guest);
    }
    uint32_t address() const { return guest; }
};
template<class Signature, class Tag, bool Borrowed, class Codec, size_t... PointerBytes> struct TypedGuestCall;
template<class Result, class... Args, class Tag, bool Borrowed, class Codec, size_t... PointerBytes>
struct TypedGuestCall<Result (*)(Args...),Tag,Borrowed,Codec,PointerBytes...> {
    static_assert(sizeof...(Args)==sizeof...(PointerBytes));
    using Core=CoreHook<Result (*)(Args...),nullptr,Tag,Codec>;
    inline static uint32_t target=0;
    static constexpr std::array<size_t,sizeof...(Args)> sizes={PointerBytes...};
    template<size_t Index,class T> static auto hold(T value) {
        if constexpr (Codec::template resource<Index>) {
            static_assert(sizes[Index]==0,"Opaque resources are not memory spans");
            return static_cast<uint32_t>(Codec::template argument_encode<Index>(value));
        } else if constexpr (std::is_pointer_v<T>) {
            if constexpr (!Borrowed) {
                static_assert(sizes[Index]!=c_string_span,"String copying requires an explicit borrowing contract");
                return DirectPointer(value,sizes[Index],!std::is_const_v<std::remove_pointer_t<T>>);
            } else if constexpr (sizes[Index]==c_string_span) {
                static_assert(std::is_same_v<T,const char*>,"String borrowing requires a const character pointer");
                return BorrowedCString(value);
            } else if constexpr (sizes[Index]>0)
                return BorrowedPointer<sizes[Index],!std::is_const_v<std::remove_pointer_t<T>>>(value);
            else return DirectPointer(value);
        } else {
            static_assert(sizes[Index]==0);
            return value;
        }
    }
    template<size_t Index,class T,class Held> static void encode(typename Core::Words& words,Held& held) {
        if constexpr (Codec::template resource<Index>) words[Core::offsets[Index]]=held;
        else if constexpr (std::is_pointer_v<T>) words[Core::offsets[Index]]=held.address();
        else Core::template encode<T>(words,Core::offsets[Index],held);
    }
    template<size_t... Index> static Result invoke_target(uint32_t destination,std::index_sequence<Index...>,Args... args) {
        // Tuple construction retains scoped holders until the guest returns.
        std::tuple<decltype(hold<Index>(args))...> held{hold<Index>(args)...};
        typename Core::Words words{};
        (encode<Index,Args>(words,std::get<Index>(held)),...);
        if constexpr (Core::words_count==4) {
            // Register-only call: no argument block leaves this frame.
            if (!destination) std::abort();
            const sr_hook_guest_result call=sr_hook_call_guest4(destination,words[0],words[1],words[2],words[3]);
            if (call.status!=SR_CALL_OK) std::abort();
            if constexpr (!std::is_void_v<Result>) return Codec::template result_decode<Result>(call.result);
        } else {
            sr_guest_call call{};
            call.target=destination;
            for (size_t i=0;i<4;++i) call.arguments[i]=words[i];
            call.stack_argument_count=static_cast<uint32_t>(Core::words_count-4);
            call.stack_arguments=words.data()+4;
            if (!destination || sr_rt_call_guest(&call)!=SR_CALL_OK) std::abort();
            if constexpr (!std::is_void_v<Result>) return Codec::template result_decode<Result>(uint64_t(call.result[0]) | uint64_t(call.result[1])<<32);
        }
    }
    static Result entry(Args... args) { return invoke_target(target,std::index_sequence_for<Args...>{},args...); }
};
// A vtable entry is a guest code address, never a native executable pointer.
// Keep its target on the individual callable so nested/concurrent dispatch
// cannot overwrite another invocation's destination.
template<class Signature, class Codec=PlainCoreCodec> class DynamicGuestCall;
template<class Result, class... Args, class Codec>
class DynamicGuestCall<Result (*)(Args...),Codec> {
    uint32_t destination;
    using Call=TypedGuestCall<Result (*)(Args...),DynamicGuestCall,false,Codec,(sizeof(Args)*0)...>;
public:
    explicit DynamicGuestCall(uint32_t address):destination(address) { if (!address) std::abort(); }
    Result operator()(Args... args) const {
        return Call::invoke_target(destination,std::index_sequence_for<Args...>{},args...);
    }
};
template<class Signature, class Tag, size_t... PointerBytes>
using GuestCall=TypedGuestCall<Signature,Tag,false,PlainCoreCodec,PointerBytes...>;
template<class Signature, class Tag, size_t... PointerBytes>
using BorrowedGuestCall=TypedGuestCall<Signature,Tag,true,PlainCoreCodec,PointerBytes...>;
template<class Signature, class Tag, class Codec, size_t... PointerBytes>
using ResourceGuestCall=TypedGuestCall<Signature,Tag,false,Codec,PointerBytes...>;
} // namespace sr_mod
