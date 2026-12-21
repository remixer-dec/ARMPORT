#include "modframework/runtime.h"
#include <shadowhook.h>
#include <bytehook.h>
#include <cassert>
#include <cstring>
#include <dlfcn.h>
#include <cstdarg>
#include <sys/mman.h>
#include <unistd.h>

extern "C" int __android_log_print(int, const char*, const char*, ...) { return 0; }
// Device services need the Android looper/sensor APIs; this host library only
// routes hooks and data.
#include "modframework/device_services.h"
namespace modframework::device {
mf_result_v1 vibrate(std::uint32_t, std::uint32_t) { return MF_ERROR_DENIED; }
mf_result_v1 read_motion(mf_motion_v1*) { return MF_ERROR_DENIED; }
}
extern "C" int __android_log_vprint(int, const char*, const char*, va_list) { return 0; }
extern "C" void (*eglGetProcAddress(const char*))(void) { return nullptr; }
#if defined(__aarch64__)
// runtime.cpp resolves it for safe-stack mod code; sr_mod_memory.cpp owns it in the game.
extern "C" void** __safestack_pointer_address() { static thread_local void* pointer; return &pointer; }
#endif
extern "C" int shadowhook_init(shadowhook_mode_t, bool) { return 0; }
extern "C" shadowhook_mode_t shadowhook_get_mode() { return SHADOWHOOK_MODE_UNIQUE; }
extern "C" int shadowhook_get_errno() { return 0; }
extern "C" const char* shadowhook_to_errmsg(int) { return "stub"; }
extern "C" void* shadowhook_hook_func_addr(void*, void*, void**) { return nullptr; }
extern "C" int shadowhook_unhook(void*) { return 0; }
extern "C" void* shadowhook_dlopen(const char* name) { return dlopen(name, RTLD_NOW); }
extern "C" void shadowhook_dlclose(void* handle) { dlclose(handle); }
extern "C" void* shadowhook_dlsym(void* handle, const char* name) { return dlsym(handle, name); }
extern "C" int bytehook_get_mode() { return BYTEHOOK_MODE_MANUAL; }
extern "C" bytehook_stub_t bytehook_hook_single(const char*, const char*, const char*, void*,
                                                bytehook_hooked_t, void*) { return nullptr; }
extern "C" int bytehook_unhook(bytehook_stub_t) { return 0; }
extern "C" void* bytehook_get_prev_func(void*) { return nullptr; }
extern "C" void bytehook_pop_stack(void*) {}

namespace {
using modframework::Runtime;
const char* library = "libMBExpMobile.so";
int data_calls;
int object;
unsigned original, replacement = 0xffffffff, wrong_source = 17;
const mf_api_v1* api;
const mf_mod_context_v1* context;
const mf_mod_context_v1* contender_context;
unsigned* patch_copies;
std::size_t patch_page;
int patch_mode;
modframework::GamePatchEdit patch_edits[2];
mf_result_v1 patch_plan(const char* name, uint64_t offset, const void* before,
                       const void* after, size_t size, modframework::GamePatchPlan* plan) {
    if (strcmp(name, library) || offset != 0x2000 || size != 4 || !plan)
        return MF_ERROR_DENIED;
    const bool reverting = !memcmp(before, &replacement, 4) && !memcmp(after, &original, 4);
    if (!reverting && (memcmp(before, &original, 4) || memcmp(after, &replacement, 4)))
        return MF_ERROR_PATCH_MISMATCH;
    static const unsigned native_before[] = {0x12345678, 0xabcdef12};
    static const unsigned native_after[] = {0x01020304, 0xfedcba98};
    for (int i = 0; i != 2; ++i)
        patch_edits[i] = {patch_copies + i * patch_page / sizeof(unsigned),
                         reverting ? &native_after[i] : &native_before[i],
                         reverting ? &native_before[i] : &native_after[i], 4, PROT_READ};
    if (patch_mode == 3) patch_edits[1].address = patch_edits[0].address;
    if (patch_mode == 4) patch_edits[1].byte_count = 0;
    *plan = {patch_edits, 2};
    return MF_OK;
}
void* data(const char* name, uint64_t offset, size_t size, bool write) {
    ++data_calls;
    return !strcmp(name, library) && offset == 0x2000 && size == 4 && write ? &object : nullptr;
}
void* resolve(const char*, const char*, uint64_t) { return nullptr; }
bool entry(const void*) { return false; }
void* install(void*, void*, void**) { return nullptr; }
int uninstall(void*) { return 0; }
uint32_t guest_call(const char* name,uint64_t offset) {
    return !strcmp(name,library) && offset==0x1000 ? 0x10001000 : 0;
}
bool prepared() { return true; }
bool loaded() { return true; }
mf_result_v1 start(const mf_api_v1* a, const mf_mod_context_v1* c) {
    api = a;
    if (!strcmp(c->mod_id, "builtin.compat-contender")) contender_context = c;
    else context = c;
    return MF_OK;
}
}

int run_framework_compat_tests_impl(const char* root, bool with_data, int mode) {
    modframework::GameCompatibility compat{resolve, entry, install, uninstall,
                                           with_data ? data : nullptr, with_data ? guest_call : nullptr};
    if (mode) {
        patch_mode = mode;
        patch_page = static_cast<std::size_t>(sysconf(_SC_PAGESIZE));
        patch_copies = static_cast<unsigned*>(mmap(nullptr, patch_page * 2, PROT_READ | PROT_WRITE,
                                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
        assert(patch_copies != MAP_FAILED);
        patch_copies[0] = 0x12345678;
        patch_copies[patch_page / sizeof(unsigned)] = mode == 2 ? 0x11111111 : 0xabcdef12;
        assert(!mprotect(patch_copies, patch_page * 2, PROT_READ));
        compat.resolve_patch = patch_plan;
    }
    auto& runtime = Runtime::instance();
    assert(runtime.set_game_compatibility(&compat));
    assert(runtime.initialize_hook_backends(false));
    modframework::BuiltInSelection plain{}, hosted{};
    plain.id = "builtin.compat-data"; hosted.id = "builtin.compat-api";
    plain.version = hosted.version = "1"; plain.enabled = hosted.enabled = true;
    hosted.hooks.push_back({"patch", modframework::HookMechanism::kPatch, MF_HOOK_REPLACE,
                            "", library, "", 0x2000, 4, true});
    auto contender = hosted;
    contender.id = "builtin.compat-contender";
    assert(runtime.configure(root, root, root, "test", false, {}, {plain, hosted, contender}, {}));
    assert(!runtime.resolve_built_in_guest_call_target("builtin.compat-data",library,0x1000));
    assert(runtime.register_built_in({"builtin.compat-data", "1", prepared, loaded}));
    assert(runtime.register_built_in({"builtin.compat-api", "1", nullptr, nullptr, start}));
    assert(runtime.register_built_in({"builtin.compat-contender", "1", nullptr, nullptr, start}));
    assert(runtime.prepare());
    assert(runtime.on_game_libraries_loaded());
    assert(runtime.resolve_built_in_game_data("builtin.compat-data", library, 0x2000, 4, true)
           == (with_data ? &object : nullptr));
    assert(!runtime.resolve_built_in_game_data("builtin.inactive", library, 0x2000, 4, true));
    assert(!runtime.resolve_built_in_game_function("builtin.compat-data", library, 0x1000));
    assert(runtime.resolve_built_in_guest_call_target("builtin.compat-data",library,0x1000)==(with_data ? 0x10001000u : 0));
    assert(!runtime.resolve_built_in_guest_call_target("builtin.inactive",library,0x1000));
    assert(!runtime.resolve_built_in_guest_call_target("builtin.compat-data",library,0x1004));
    assert(!runtime.resolve_built_in_guest_call_target("builtin.compat-data","libfmodex.so",0x1000));
    bool applied = false;
    assert(!runtime.patch_built_in_bytes("builtin.inactive", library, 0x2000,
                                         &original, &replacement, 4, &applied));
    assert(!applied);
    assert(api && context);
    assert(api->resolve_game_address(context, library, 0x2000, 4, MF_MEMORY_READ | MF_MEMORY_WRITE)
           == (with_data ? &object : nullptr));
    int before = data_calls;
    assert(!api->resolve_game_address(context, library, 0x2000, 4, MF_MEMORY_EXECUTE));
    assert(!api->resolve_game_symbol(context, library, "anything"));
    assert(data_calls == before);
    mf_byte_patch_v1 patch{sizeof(patch), MF_HOOK_REPLACE, "patch", library, 0x2000,
                           &original, &replacement, 4};
    if (!mode) {
        assert(!runtime.patch_built_in_bytes("builtin.compat-data", library, 0x2000,
                                            &original, &replacement, 4, &applied));
        assert(api->patch_bytes(context, &patch) == MF_ERROR_DENIED);
    } else {
        const auto expected_result = mode == 1 ? MF_OK : mode == 2 ? MF_ERROR_PATCH_MISMATCH :
                                     mode == 3 ? MF_ERROR_CONFLICT : MF_ERROR_DENIED;
        assert(api->patch_bytes(context, &patch) == expected_result);
        assert(patch_copies[0] == (mode == 1 ? 0x01020304u : 0x12345678u));
        assert(patch_copies[patch_page / sizeof(unsigned)] ==
               (mode == 1 ? 0xfedcba98u : mode == 2 ? 0x11111111u : 0xabcdef12u));
        if (mode == 1) {
            // Exact ownership permits a checked reversal, never a stale
            // reapplication or another owner's overlapping physical copies.
            assert(api->patch_bytes(context, &patch) == MF_ERROR_PATCH_MISMATCH);
            assert(contender_context);
            assert(api->patch_bytes(contender_context, &patch) == MF_ERROR_CONFLICT);
            patch.expected_bytes = &replacement;
            patch.replacement_bytes = &original;
            assert(api->patch_bytes(context, &patch) == MF_OK);
            assert(patch_copies[0] == 0x12345678u);
            assert(patch_copies[patch_page / sizeof(unsigned)] == 0xabcdef12u);
            assert(api->patch_bytes(contender_context, &patch) == MF_ERROR_CONFLICT);
            patch.expected_bytes = &original;
            patch.replacement_bytes = &replacement;
            assert(api->patch_bytes(context, &patch) == MF_OK);
        }
        patch.expected_bytes = &wrong_source;
        assert(api->patch_bytes(context, &patch) == MF_ERROR_PATCH_MISMATCH);
        assert(!munmap(patch_copies, patch_page * 2));
    }
    mf_mod_context_v1 invalid = *context;
    invalid.runtime_handle = nullptr;
    assert(!api->resolve_game_address(&invalid, library, 0x2000, 4, MF_MEMORY_READ));
    assert(object == 0);
    return 0;
}

extern "C" int run_framework_compat_tests(const char* root, bool with_data) {
    return run_framework_compat_tests_impl(root, with_data, 0);
}
extern "C" int run_framework_patch_tests(const char* root, int mode) {
    return run_framework_compat_tests_impl(root, true, mode);
}
