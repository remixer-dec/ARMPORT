#include "modframework/runtime.h"
#include "modframework/elf_loader.h"
#include "modding/callbacks.h"
#include <cassert>
#include <cstring>
#include <dlfcn.h>
#include <cstdio>
#include <limits>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>

namespace {
struct Installed { void* target; void* replacement; bool active; };
std::vector<Installed> installed;
void* targets[5];
unsigned executor_calls;
unsigned (*state)();
unsigned (*callback_count)();
bool partial_failure;
void execute(void (*callback)(void*), void* argument) { ++executor_calls; callback(argument); }
void* allocate(std::size_t size) {
    void* result = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return result == MAP_FAILED ? nullptr : result;
}
int protect(void* address, std::size_t size, int permission) { return mprotect(address, size, permission); }
void release(void* address, std::size_t size) { assert(!munmap(address, size)); }
void* resolve(const char* library, const char* symbol, uint64_t offset) {
    if (strcmp(library, "libMBExpMobile.so") || symbol) return nullptr;
    if (offset == 0x1000) return targets[0];
    if (offset == 0x1100) return targets[1];
    if (offset == 0x1200) return targets[2];
    if (offset == 0x1400 || offset == 0x1600) return targets[3];
    if (offset == 0x1700) return targets[4];
    return nullptr;
}
bool entry(const void* address) {
    for (const auto* target : targets) if (address == target) return true;
    return false;
}
void* install(void* target, void* replacement, void** original) {
    *original = target;
    if (target == targets[4]) return nullptr; // Exercise output rollback.
    assert(installed.size() < 3);
    installed.push_back({target, replacement, true});
    return &installed.back();
}
int uninstall(void* opaque) {
    auto* item = static_cast<Installed*>(opaque);
    if (partial_failure && item == &installed[1]) { partial_failure = false; return 7; }
    assert(item->active); item->active = false; return 0;
}
mf_result_v1 observer_start(const mf_api_v1*, const mf_mod_context_v1*) { return MF_OK; }
double invoke(std::size_t index, int value, double fraction) {
    uint64_t pair;
    memcpy(&pair, &fraction, 8);
    uint64_t result = reinterpret_cast<mf_game_core_function_v1>(installed[index].replacement)(
        static_cast<uint32_t>(value), 0xdeadbeef, static_cast<uint32_t>(pair), static_cast<uint32_t>(pair >> 32));
    double native;
    memcpy(&native, &result, 8);
    return native;
}
}

extern "C" void sdk_observe(unsigned (*read_state)(), unsigned (*read_count)()) {
    state = read_state; callback_count = read_count;
}

extern "C" int run_framework_sdk_hook_tests(const char* root, bool fail_uninstall) {
    installed.reserve(3);
    partial_failure = fail_uninstall;
    const std::string directory(root);
    void* game = dlopen((directory + "/libMBExpMobile.so").c_str(), RTLD_NOW);
    assert(game);
    for (unsigned i = 0; i < 5; ++i)
        targets[i] = dlsym(game, ("sdk_game_" + std::to_string(i)).c_str());
    for (const auto* target : targets) assert(target);
    assert(modding::set_callback_executor(execute));
    const auto page_size = sysconf(_SC_PAGESIZE);
    assert(page_size > 0);
    modframework::ImageMemoryServices memory{static_cast<std::size_t>(page_size), allocate, protect, release};
    modframework::GameCompatibility compatibility{resolve, entry, install, uninstall};
    compatibility.module_memory = &memory;
    auto& runtime = modframework::Runtime::instance();
    assert(runtime.set_game_compatibility(&compatibility));
    assert(runtime.initialize_hook_backends(false));
    modframework::BuiltInSelection observer{};
    observer.id = "builtin.sdk-observer"; observer.version = "1"; observer.enabled = true;
    modframework::NativeModSpec mod{};
    mod.id = "external.independent"; mod.version = "1";
    mod.package_sha256 = std::string(64, 'a');
    mod.object_path = directory + "/public-sdk-hook-client.o"; mod.storage_path = directory + "/sdk-storage";
    mod.review_status = modframework::ReviewStatus::kReviewed;
    mod.offset_access_allowed = true;
    mod.exports = {"sdk_hook_state", "sdk_callback_count"};
    mod.imports = {{observer.id, "sdk_observe"}};
    auto hook = [&](const char* id, uint64_t offset, int behavior, bool enabled = true) {
        mod.hooks.push_back({id, modframework::HookMechanism::kShadowHookUnique, behavior,
                            "", "libMBExpMobile.so", "", offset, std::numeric_limits<uint32_t>::max(), enabled});
    };
    hook("chain-a", 0x1000, MF_HOOK_CHAIN); hook("chain-b", 0x1000, MF_HOOK_CHAIN);
    hook("replace", 0x1100, MF_HOOK_REPLACE); hook("exclusive", 0x1200, MF_HOOK_EXCLUSIVE);
    hook("replace-conflict", 0x1100, MF_HOOK_CHAIN); hook("exclusive-conflict", 0x1200, MF_HOOK_CHAIN);
    hook("reuse-slot", 0x1400, MF_HOOK_CHAIN); hook("install-failure", 0x1700, MF_HOOK_CHAIN);
    for (const auto* id : {"raw", "wrong-abi", "alias-core"}) hook(id, 0x1600, MF_HOOK_CHAIN);
    hook("disabled", 0x1600, MF_HOOK_CHAIN, false);
    if (!runtime.configure(directory, directory, directory, "sdk-test", false, {}, {observer}, {mod})) {
        fprintf(stderr, "sdk_gate=configure reason=%s\n", runtime.last_error().c_str()); return 1;
    }
    assert(runtime.register_built_in({observer.id.c_str(), "1", nullptr, nullptr, observer_start}));
    if (!runtime.prepare()) {
        fprintf(stderr, "sdk_gate=prepare reason=%s\n", runtime.last_error().c_str()); return 1;
    }
    if (!runtime.on_game_libraries_loaded()) {
        fprintf(stderr, "sdk_gate=start reason=%s\n", runtime.last_error().c_str()); return 1;
    }
    assert(state && callback_count && state() == 255 && installed.size() == 3);
    for (int value : {-17, 0, 29}) {
        for (double fraction : {-3.75, 0.25, 19.5}) {
            assert(invoke(0, value, fraction) == ((value + 1) * 2) * 10.0 + (fraction + 2) * 3 + 300);
            assert(invoke(1, value, fraction) == value + fraction + 400);
            assert(invoke(2, value, fraction) == value - fraction + 500);
        }
    }
    assert(callback_count() == 36 && executor_calls >= 38);
    if (fail_uninstall) {
        assert(!runtime.uninstall_function_hooks());
        assert(state() == 119 && installed[0].active && installed[1].active && !installed[2].active);
        assert(invoke(0, 2, 0.25) == 366.75);
    }
    assert(runtime.uninstall_function_hooks());
    assert(state() == 0);
    for (const auto& item : installed) assert(!item.active);
    assert(runtime.uninstall_function_hooks());
    dlclose(game);
    return 0;
}
