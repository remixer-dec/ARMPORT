#include "sr_mod_handle.hpp"
#include "sr_runtime.h"
#include <cstdio>
#include <mutex>

namespace {
sr_mod_handle_backend backend{};
std::mutex binding_mutex;
sr_marshal_frame frame() {
    sr_marshal_frame result{};
    result.window = static_cast<uint8_t*>(sr_rt_window_base());
    result.context = static_cast<sr_thread_context*>(backend.context());
    if (!result.context) std::abort();
    return result;
}
}
bool sr_mod_handles_bind(const sr_mod_handle_backend* replacement) {
    std::lock_guard<std::mutex> lock(binding_mutex);
    if (backend.context || !replacement || !replacement->context ||
        !replacement->resolve || !replacement->create || !replacement->close_file) return false;
    backend = *replacement;
    return true;
}
void* sr_mod_handle_decode(uint32_t token, sr_marshal_handle_kind kind) {
    if (!token) return nullptr;
    if (!backend.context) std::abort();
    auto call = frame();
    void* result = backend.resolve(&call, token, kind);
    if (!result || call.status) std::abort();
    return result;
}
uint32_t sr_mod_handle_encode(void* handle, sr_marshal_handle_kind kind) {
    if (!handle) return 0;
    if (!backend.context) std::abort();
    auto call = frame();
    uint32_t result = backend.create(&call, handle, kind, SR_LIFETIME_BORROWED);
    if (!result || call.status) std::abort();
    return result;
}

// Native built-ins may close a FILE obtained from the game. The host linker
// wraps fclose for the entire cohort so the provider retires views and aliases
// before libc can recycle the native FILE address.
extern "C" int __wrap_fclose(FILE* file) {
    if (!backend.close_file) std::abort();
    return backend.close_file(file);
}
