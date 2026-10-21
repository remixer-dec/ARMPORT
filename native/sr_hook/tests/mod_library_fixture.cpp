#include "sr_mod_memory.h"
#include "modding/callbacks.h"
#include <cassert>
#include <cstdint>
#include <cstring>
#include <string>

namespace {
sr_mod_memory_backend memory{};
const char literal[] = "a library literal";
char global[] = "a writable global";
void* native_private_pointer = reinterpret_cast<void*>(uintptr_t{0x123456789});
unsigned calls = 0;
char* retained = nullptr;
bool in_window(const void* pointer, size_t size, bool writable) {
    const auto base = reinterpret_cast<uintptr_t>(memory.window);
    const auto value = reinterpret_cast<uintptr_t>(pointer);
    if (value < base || value - base > UINT32_MAX || !size || size > UINT32_MAX - (value - base)) return false;
    uint32_t address = static_cast<uint32_t>(value - base);
    return memory.readable(address, size) && (!writable || memory.writable(address, size));
}
void exercise() {
    char stack[] = "a native stack";
    std::string small = "short", large(4096, 'z');
    assert(in_window(literal, sizeof(literal), false));
    assert(!memory.writable(static_cast<uint32_t>(reinterpret_cast<uintptr_t>(literal) -
                                                 reinterpret_cast<uintptr_t>(memory.window)), sizeof(literal)));
    assert(in_window(global, sizeof(global), true));
    assert(in_window(stack, sizeof(stack), true));
    // Safe-stack build: escaping locals are in the window, sp is not.
    assert(!in_window(__builtin_frame_address(0), 1, false));
    assert(in_window(small.c_str(), small.size() + 1, true));
    assert(in_window(large.c_str(), large.size() + 1, true));
    assert(native_private_pointer == reinterpret_cast<void*>(uintptr_t{0x123456789}));
    if (!retained) {
        retained = new char[32];
        std::strcpy(retained, literal);
    }
    assert(in_window(retained, 32, true) && std::strcmp(retained, literal) == 0);
    ++calls;
}
}
extern "C" __attribute__((visibility("default")))
int sr_mod_fixture_bind(const sr_mod_memory_backend* backend) {
    int error = sr_mod_memory_bind(backend);
    if (error) return error;
    memory = *backend;
    return 0;
}
extern "C" __attribute__((visibility("default")))
int sr_mod_fixture_run() {
    for (unsigned i = 0; i < 10000; ++i) modding::invoke_callback(exercise);
    assert(calls == 10000);
    delete[] retained;
    retained = nullptr;
    return 0;
}
