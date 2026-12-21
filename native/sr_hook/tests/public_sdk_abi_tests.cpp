// Public headers and platform headers only: no framework implementation inputs.
#include "mod_compat.hpp"
#include <cassert>
#include <climits>

namespace {
uint32_t stack[60];
int payload = 91;
unsigned callbacks, decodes, encodes;
bool allow_pointer = true;
mf_mod_context_v1 context{sizeof(context), MF_NATIVE_ABI_VERSION, "external.words", "1",
                          nullptr, "test", 0, nullptr};
void log(const mf_mod_context_v1* ctx, mf_log_priority_v1 level, const char* reason) {
    assert(ctx == &context && level == MF_LOG_ERROR && reason && *reason);
}
mf_result_v1 read(const mf_mod_context_v1* ctx, uint32_t index, uint32_t* value) {
    assert(ctx == &context && index < 60); *value = stack[index]; return MF_OK;
}
mf_result_v1 write(const mf_mod_context_v1* ctx, uint32_t index, uint32_t value) {
    assert(ctx == &context && index < 60); stack[index] = value; return MF_OK;
}
void* decode(const mf_mod_context_v1* ctx, uint32_t address, size_t size, uint32_t access) {
    // Typed pointer arguments are C casts. Dereference services validate
    // memory separately; a one-past/opaque pointer must remain representable.
    assert(ctx == &context && address == 0xabc00400 && size == 0 && access == 0);
    ++decodes; return allow_pointer ? &payload : nullptr;
}
mf_result_v1 encode(const mf_mod_context_v1* ctx, const void* pointer, uint32_t* address) {
    assert(ctx == &context && pointer == &payload); ++encodes;
    if (!allow_pointer) return MF_ERROR_DENIED;
    *address = 0xabc00400; return MF_OK;
}
mf_result_v1 execute(const mf_mod_context_v1* ctx, void (*callback)(void*), void* opaque) {
    assert(ctx == &context); ++callbacks; callback(opaque); return MF_OK;
}
mf_result_v1 install(const mf_mod_context_v1*, const mf_function_hook_v1*, const mf_game_hook_adapter_v1*) {
    return MF_OK;
}
// Later members off: no window base, no word-run stack access, deferred callbacks.
mf_game_services_v1 game{sizeof(game), MF_GAME_ABI_ARM32_BASE, read, write, decode, encode, nullptr,
                         0, nullptr, nullptr, 0};
const mf_game_services_v1* services(const mf_mod_context_v1* ctx) { assert(ctx == &context); return &game; }
mf_api_v1 api{};

long replacement(long, uint64_t, float, double, const int*, int);
using Source = int32_t (*)(int32_t, uint64_t, float, double, const int*, int);
using Wide = mf::compat::GameHook<Source, replacement>;
uint64_t original(uint32_t first, uint32_t padding, uint32_t low, uint32_t high) {
    assert(first == 0xfffffffd && padding == 0 && low == 0x55667788 && high == 0x11223344);
    assert(stack[0] == 0xc0200000 && stack[1] == 0); // -2.5f, alignment hole
    assert(stack[2] == 0 && stack[3] == 0x40040000); // 2.5 double
    assert(stack[4] == 0xabc00400 && stack[5] == 0xfffffff9);
    return 0x80000001;
}
long replacement(long first, uint64_t pair, float scalar, double fraction, const int* pointer, int tail) {
    assert(first == INT32_MIN && pair == UINT64_C(0xaabbccddeeff0011));
    assert(scalar == 1.25f && fraction == -2.5 && pointer == &payload && tail == -3);
    uint32_t saved[6]; for (unsigned i=0; i<6; ++i) saved[i] = stack[i];
    const long result = Wide::previous(-3, UINT64_C(0x1122334455667788), -2.5f, 2.5, pointer, -7);
    assert(result == -2147483647L); // Source r0 sign-extends to native LP64 long.
    for (unsigned i=0; i<6; ++i) assert(stack[i] == saved[i]);
    return result;
}
const int* pointer_replacement(const int* value) { assert(value == &payload); return value; }
using Pointer = mf::compat::GameHook<const int* (*)(const int*), pointer_replacement>;
const int* null_replacement(const int* value) { assert(!value); return nullptr; }
using Null = mf::compat::GameHook<const int* (*)(const int*), null_replacement>;
unsigned void_calls;
void void_replacement() { ++void_calls; }
using Void = mf::compat::GameHook<void (*)(), void_replacement>;
}

int main(int argc, char**) {
    api.struct_size = sizeof(api); api.abi_version = MF_NATIVE_ABI_VERSION;
    api.log = log;
    api.get_game_services = services; api.invoke_callback = execute; api.hook_function_compatible = install;
    auto missing = api;
    missing.struct_size = offsetof(mf_api_v1, get_game_services);
    assert(!Wide::services.bind(&missing, &context));
    game.source_abi = 99;
    assert(!Wide::services.bind(&api, &context));
    game.source_abi = MF_GAME_ABI_ARM32_BASE;
    assert(Wide::services.bind(&api, &context));
    auto second = context;
    assert(!Wide::services.bind(&api, &second)); // A tag cannot steal another owner's binding.
    assert(Pointer::services.bind(&api, &context));
    assert(Null::services.bind(&api, &context));
    assert(Void::services.bind(&api, &context));
    if (argc > 1) { allow_pointer = false; Pointer::entry(0xabc00400, 0, 0, 0); return 7; }
    stack[0] = 0x3fa00000; stack[1] = 0xdeadbeef; // 1.25f, untouched source padding
    stack[2] = 0; stack[3] = 0xc0040000; // -2.5 double
    stack[4] = 0xabc00400; stack[5] = uint32_t(-3);
    Wide::previous_raw = reinterpret_cast<void*>(original);
    assert(Wide::entry(0x80000000, 0xdeadbeef, 0xeeff0011, 0xaabbccdd) == 0x80000001);
    assert(callbacks == 1 && decodes == 1 && encodes == 1);
    assert(Pointer::entry(0xabc00400, 0, 0, 0) == 0xabc00400);
    assert(Null::entry(0, 0, 0, 0) == 0);
    assert(Void::entry(0, 0, 0, 0) == 0 && void_calls == 1);
    assert(callbacks == 4 && decodes == 2 && encodes == 2);
    return 0;
}
