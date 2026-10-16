/* Linked privately into the native mod host. These operators must stay local
   to its DSO; never interpose the game's or Android's allocation operators. */
#include "sr_mod_memory.h"
#include <cstddef>
#include <cstdlib>
#include <new>

namespace {
void* allocate(size_t size, size_t alignment) noexcept {
    if (sr_mod_memory_ready()) return sr_mod_memory_allocate(size, alignment);
    if (!size) size=1;
    if (alignment<=alignof(std::max_align_t)) return std::malloc(size);
    void* pointer=nullptr;
    return posix_memalign(&pointer, alignment, size) ? nullptr : pointer;
}
void release(void* pointer) noexcept {
    if (!sr_mod_memory_free(pointer)) std::free(pointer);
}
void* required(size_t size, size_t alignment) {
    for (;;) {
        if (void* pointer=allocate(size, alignment)) return pointer;
        auto handler=std::get_new_handler();
        if (!handler) std::abort();
        handler();
    }
}
}
void* operator new(size_t size) { return required(size, alignof(std::max_align_t)); }
void* operator new[](size_t size) { return ::operator new(size); }
void* operator new(size_t size, const std::nothrow_t&) noexcept { return allocate(size, alignof(std::max_align_t)); }
void* operator new[](size_t size, const std::nothrow_t& tag) noexcept { return ::operator new(size, tag); }
void* operator new(size_t size, std::align_val_t alignment) { return required(size, static_cast<size_t>(alignment)); }
void* operator new[](size_t size, std::align_val_t alignment) { return ::operator new(size, alignment); }
void* operator new(size_t size, std::align_val_t alignment, const std::nothrow_t&) noexcept { return allocate(size, static_cast<size_t>(alignment)); }
void* operator new[](size_t size, std::align_val_t alignment, const std::nothrow_t& tag) noexcept { return ::operator new(size, alignment, tag); }
void operator delete(void* pointer) noexcept { release(pointer); }
void operator delete[](void* pointer) noexcept { release(pointer); }
void operator delete(void* pointer, size_t) noexcept { release(pointer); }
void operator delete[](void* pointer, size_t) noexcept { release(pointer); }
void operator delete(void* pointer, const std::nothrow_t&) noexcept { release(pointer); }
void operator delete[](void* pointer, const std::nothrow_t&) noexcept { release(pointer); }
void operator delete(void* pointer, std::align_val_t) noexcept { release(pointer); }
void operator delete[](void* pointer, std::align_val_t) noexcept { release(pointer); }
void operator delete(void* pointer, size_t, std::align_val_t) noexcept { release(pointer); }
void operator delete[](void* pointer, size_t, std::align_val_t) noexcept { release(pointer); }
void operator delete(void* pointer, std::align_val_t, const std::nothrow_t&) noexcept { release(pointer); }
void operator delete[](void* pointer, std::align_val_t, const std::nothrow_t&) noexcept { release(pointer); }
