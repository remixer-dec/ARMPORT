// Independent package fixture: only the distributed SDK and platform headers.
#include "mod_compat.hpp"
extern "C" unsigned sdk_hook_state();
extern "C" unsigned sdk_callback_count();

namespace independent_package {
const mf_api_v1* api;
const mf_mod_context_v1* context;
using Native = double (*)(int, double);
Native original_a, original_b, original_replace, original_exclusive, original_bad;
void *core_bad;
unsigned callbacks;
double replacement_a(int v, double d) { ++callbacks; return original_a(v + 1, d + 2) + 100; }
double replacement_b(int v, double d) { ++callbacks; return original_b(v * 2, d * 3) + 200; }
double replacement_replace(int v, double d) { ++callbacks; return v + d + 400; }
double replacement_exclusive(int v, double d) { ++callbacks; return v - d + 500; }
using A = mf::compat::GameHook<Native, replacement_a>;
using B = mf::compat::GameHook<Native, replacement_b>;
using Replace = mf::compat::GameHook<Native, replacement_replace>;
using Exclusive = mf::compat::GameHook<Native, replacement_exclusive>;

#define ADAPTER(name, abi, callback, entry, slot, original) \
    const mf_game_hook_adapter_v1 name{sizeof(mf_game_hook_adapter_v1), abi, \
        reinterpret_cast<void*>(callback), entry, slot, reinterpret_cast<void*>(original)}
ADAPTER(wrong_abi, 99, replacement_replace, Replace::entry, &core_bad, Replace::previous);
ADAPTER(alias_core, MF_GAME_ABI_ARM32_BASE, replacement_replace, Replace::entry,
        reinterpret_cast<void**>(&original_bad), Replace::previous);
ADAPTER(failed_install, MF_GAME_ABI_ARM32_BASE, replacement_replace, Replace::entry, &core_bad, Replace::previous);

mf_result_v1 bind(const char* id, uintptr_t offset, mf_hook_behavior_v1 behavior,
                  Native callback, Native* original, const mf_game_hook_adapter_v1* adapter) {
    mf_function_hook_v1 request{sizeof(request), behavior, id, "libMBExpMobile.so", nullptr,
        offset, reinterpret_cast<void*>(callback), reinterpret_cast<void**>(original)};
    return adapter ? api->hook_function_compatible(context, &request, adapter) : api->hook_function(context, &request);
}
}

MF_MOD_START(independent)(const mf_api_v1* api, const mf_mod_context_v1* context) {
    using namespace independent_package;
    if (!A::services.bind(api, context) || !B::services.bind(api, context) ||
        !Replace::services.bind(api, context) || !Exclusive::services.bind(api, context)) return MF_ERROR_DENIED;
    independent_package::api = api; independent_package::context = context;
    if (bind("raw", 0x1600, MF_HOOK_CHAIN, replacement_replace, &original_bad, nullptr) != MF_ERROR_DENIED ||
        bind("wrong-abi", 0x1600, MF_HOOK_CHAIN, replacement_replace, &original_bad, &wrong_abi) != MF_ERROR_DENIED ||
        bind("alias-core", 0x1600, MF_HOOK_CHAIN, replacement_replace, &original_bad, &alias_core) != MF_ERROR_CONFLICT ||
        bind("disabled", 0x1600, MF_HOOK_CHAIN, replacement_replace, &original_bad, &failed_install) != MF_ERROR_DENIED)
        return MF_ERROR_INVALID_ARGUMENT;
    if (bind("chain-a", 0x1000, MF_HOOK_CHAIN, replacement_a, &original_a, &A::adapter) != MF_OK ||
        bind("chain-b", 0x1000, MF_HOOK_CHAIN, replacement_b, &original_b, &B::adapter) != MF_OK ||
        bind("replace", 0x1100, MF_HOOK_REPLACE, replacement_replace, &original_replace, &Replace::adapter) != MF_OK ||
        bind("exclusive", 0x1200, MF_HOOK_EXCLUSIVE, replacement_exclusive, &original_exclusive, &Exclusive::adapter) != MF_OK)
        return MF_ERROR_HOOK_FAILED;
    if (bind("replace-conflict", 0x1100, MF_HOOK_CHAIN, replacement_replace, &original_bad, &failed_install) != MF_ERROR_CONFLICT ||
        bind("exclusive-conflict", 0x1200, MF_HOOK_CHAIN, replacement_replace, &original_bad, &failed_install) != MF_ERROR_CONFLICT ||
        bind("reuse-slot", 0x1400, MF_HOOK_CHAIN, replacement_a, &original_a, &A::adapter) != MF_ERROR_CONFLICT ||
        bind("install-failure", 0x1700, MF_HOOK_CHAIN, replacement_replace, &original_bad, &failed_install) != MF_ERROR_HOOK_FAILED)
        return MF_ERROR_INVALID_ARGUMENT;
    if (core_bad || original_bad) return MF_ERROR_CONFLICT;
    using Observe = void (*)(unsigned (*)(), unsigned (*)());
    auto observe = reinterpret_cast<Observe>(api->resolve_mod_symbol(context, "builtin.sdk-observer", "sdk_observe"));
    if (!observe) return MF_ERROR_NOT_FOUND;
    observe(sdk_hook_state, sdk_callback_count);
    return MF_OK;
}

extern "C" unsigned sdk_hook_state() {
    using namespace independent_package;
    return (original_a != nullptr) | (original_b != nullptr) << 1 |
           (original_replace != nullptr) << 2 | (original_exclusive != nullptr) << 3 |
           (A::previous_raw != nullptr) << 4 | (B::previous_raw != nullptr) << 5 |
           (Replace::previous_raw != nullptr) << 6 | (Exclusive::previous_raw != nullptr) << 7;
}
extern "C" unsigned sdk_callback_count() { return independent_package::callbacks; }
