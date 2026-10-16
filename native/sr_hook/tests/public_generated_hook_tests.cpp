/* Independent word expectations for a compiler-generated public-only object.
 * This exercises object loading and ABI routing, not game/patch qualification. */
#include "mod_api.h"
#include "modframework/elf_loader.h"
#include <cassert>
#include <cstring>
#include <cstdio>

namespace {
uint32_t stack_words[5];
const mf_game_hook_adapter_v1* binding;
void** native_slot;
unsigned callback_count;
mf_result_v1 read_stack(const mf_mod_context_v1*, uint32_t index, uint32_t* value) {
    if (index >= 5 || !value) return MF_ERROR_DENIED;
    *value = stack_words[index]; return MF_OK;
}
mf_result_v1 write_stack(const mf_mod_context_v1*, uint32_t index, uint32_t value) {
    if (index >= 5) return MF_ERROR_DENIED;
    stack_words[index] = value; return MF_OK;
}
uint64_t original(uint32_t a, uint32_t padding, uint32_t c, uint32_t d) {
    // ARM32 base AAPCS: long=r0; aligned double=r2:r3; int=stack[0];
    // aligned uint64=stack[2:3]; final int=stack[4]. The native LP64 callback
    // must reconstruct exactly this layout when calling its original.
    assert(padding == 0 && stack_words[1] == 0);
    uint64_t bits = uint64_t(c) | uint64_t(d) << 32;
    double fraction; memcpy(&fraction, &bits, sizeof(fraction));
    const uint64_t wide = uint64_t(stack_words[2]) | uint64_t(stack_words[3]) << 32;
    const int64_t result = int32_t(a) + int32_t(stack_words[0]) + int32_t(stack_words[4]) +
                          int64_t(fraction * 4) + int64_t(wide >> 32);
    return uint32_t(result);
}
mf_result_v1 invoke(const mf_mod_context_v1*, void (*callback)(void*), void* argument) {
    ++callback_count; callback(argument); return MF_OK;
}
const mf_game_services_v1 services{sizeof(services), MF_GAME_ABI_ARM32_BASE,
                                  read_stack, write_stack, nullptr, nullptr, nullptr};
const mf_game_services_v1* get_services(const mf_mod_context_v1*) { return &services; }
mf_result_v1 hook(const mf_mod_context_v1*, const mf_function_hook_v1* request,
                  const mf_game_hook_adapter_v1* adapter) {
    assert(request && adapter && request->original && request->offset == 0x140);
    assert(!strcmp(request->target_library, "libIndependentGame.so"));
    assert(adapter->struct_size == sizeof(*adapter) && adapter->source_abi == MF_GAME_ABI_ARM32_BASE);
    assert(adapter->native_replacement == request->replacement);
    binding = adapter; native_slot = request->original;
    *adapter->previous_core = reinterpret_cast<void*>(original);
    *request->original = adapter->native_original;
    return MF_OK;
}
}

int main(int argc, char** argv) {
    assert(argc == 2);
    std::string error;
    auto object = modframework::LoadedElf::load(argv[1], nullptr, nullptr, &error);
    if (!object) { fprintf(stderr, "generated_hook_gate=load reason=%s\n", error.c_str()); return 1; }
    auto start = reinterpret_cast<mf_result_v1 (*)(const mf_api_v1*, const mf_mod_context_v1*)>(
        object->find_symbol("mod_start"));
    assert(start && object->contains_executable_address(reinterpret_cast<void*>(start)));
    mf_api_v1 api{};
    api.struct_size = sizeof(api); api.abi_version = MF_NATIVE_ABI_VERSION;
    api.hook_function_compatible = hook; api.invoke_callback = invoke; api.get_game_services = get_services;
    int owner;
    assert(start(&api, reinterpret_cast<const mf_mod_context_v1*>(&owner)) == MF_OK);
    assert(binding && native_slot);
    assert(object->contains_executable_address(reinterpret_cast<void*>(binding->core_entry)));
    assert(object->contains_executable_address(binding->native_original));
    assert(object->contains_executable_address(binding->native_replacement));
    assert(object->contains_writable_range(binding->previous_core, sizeof(void*)));
    assert(object->contains_writable_range(native_slot, sizeof(void*)));
    unsigned cases = 0;
    for (int32_t value : {-2147483647, -29, 0, 17, 2147483000}) {
        for (double fraction : {-3.5, 0.25, 17.75}) {
            for (int32_t sign : {-31, 0, 27}) {
                const uint64_t wide = UINT64_C(0x00000123456789ab);
                const int32_t tail = -43;
                stack_words[0] = uint32_t(sign); stack_words[1] = 0xabcdef12;
                stack_words[2] = uint32_t(wide); stack_words[3] = uint32_t(wide >> 32);
                stack_words[4] = uint32_t(tail);
                uint32_t saved[5]; memcpy(saved, stack_words, sizeof(saved));
                uint64_t bits; memcpy(&bits, &fraction, sizeof(bits));
                const auto actual = binding->core_entry(uint32_t(value), 0xdeadbeef,
                                                       uint32_t(bits), uint32_t(bits >> 32));
                const auto expected = uint32_t(int64_t(value) + sign + tail + int64_t(fraction * 4) +
                                              int64_t(wide >> 32) + 2);
                assert(uint32_t(actual) == expected && actual >> 32 == 0);
                assert(!memcmp(saved, stack_words, sizeof(saved)));
                ++cases;
            }
        }
    }
    assert(cases == 45 && callback_count == cases);
    *binding->previous_core = nullptr; *native_slot = nullptr;
    printf("generated_public_hook=PASS independent_cases=%u loader=PASS native_long=64 source_long=32 stack_restore=PASS game_parity=NOT_RUN\n", cases);
}
