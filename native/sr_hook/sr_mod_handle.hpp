#pragma once
#include "sr_marshal.h"
#include <cstdint>
#include <cstdlib>
#include <type_traits>

// Use the game's existing typed handle table. Tokens are not guest pointers,
// and native resource addresses must never be truncated into guest storage.
struct sr_mod_handle_backend {
    void* (*context)();
    void* (*resolve)(sr_marshal_frame*, uint32_t, uint32_t);
    uint32_t (*create)(sr_marshal_frame*, void*, uint32_t, uint32_t);
    int (*close_file)(void*);
};
bool sr_mod_handles_bind(const sr_mod_handle_backend*);
void* sr_mod_handle_decode(uint32_t token, sr_marshal_handle_kind kind);
uint32_t sr_mod_handle_encode(void* handle, sr_marshal_handle_kind kind);

namespace sr_mod {
template<class Handle, sr_marshal_handle_kind Kind> struct GuestHandle {
    static_assert(std::is_pointer_v<Handle> && !std::is_function_v<std::remove_pointer_t<Handle>>);
    uint32_t token = 0;
    Handle get() const { return static_cast<Handle>(sr_mod_handle_decode(token, Kind)); }
    operator Handle() const { return get(); }
    GuestHandle& operator=(Handle handle) {
        // Reassigning the same borrowed resource keeps the existing token;
        // its lifetime belongs to the resource, not to this field's writes.
        if (token && get() == handle) return *this;
        token = sr_mod_handle_encode(handle, Kind); return *this;
    }
};
static_assert(sizeof(GuestHandle<void*, SR_HANDLE_EGL_DISPLAY>) == 4);
static_assert(alignof(GuestHandle<void*, SR_HANDLE_EGL_DISPLAY>) == 4);
}
