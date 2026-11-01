/* Typed adapter linked to sr_hook.c, the real trampoline and window services. */
#include "sr_mod_abi.hpp"
#include "sr_runtime.h"
#include <cstdio>
#include <unistd.h>

namespace {
thread_local bool nested;
thread_local bool failed;
uint32_t replacement(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t);
using Adapter = sr_mod::NativeHook<replacement>;

uint32_t replacement(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e, uint32_t f) {
    uint32_t before[2], after[2];
    if (!sr_hook_stack_read_words(0, before, 2) || before[0] != e || before[1] != f) failed = true;
    if (!nested) {
        nested = true;
        sr_guest_call call{};
        call.target = 0x10002000;
        call.arguments[0] = 19;
        if (sr_rt_call_guest(&call) != SR_CALL_OK || call.result[0] != 49) failed = true;
        nested = false;
    }
    const uint32_t result = Adapter::previous(a, b, c, d, e + 11, f + 22);
    if (!sr_hook_stack_read_words(0, after, 2) || std::memcmp(before, after, sizeof(before))) failed = true;
    return result;
}

// An older hook under the typed one: while the typed hook's original runs,
// the caller's argument words become read-only.
uint64_t revoke_permissions(uint32_t, uint32_t, uint32_t, uint32_t) {
    auto* context = sr_rt_thread_context_current();
    auto* record = context ? reinterpret_cast<const sr_shadow_record*>(context->shadow_stack_pointer) : nullptr;
    if (!record || record->kind != SR_SHADOW_HOOK) _exit(3);
    const uint32_t low = record->guest_sp_high & ~uint32_t{SR_WINDOW_GRANULE - 1};
    if (sr_window_commit(low, low + SR_WINDOW_GRANULE, SR_PROT_READ)) _exit(4);
    return 0;
}
}

extern "C" int hook_typed_stack_test(int revoke) {
    if (revoke) {
        sr_hook *older = nullptr, *newer = nullptr;
        sr_hook_function ignored = nullptr, original = nullptr;
        if (sr_hook_install_guest(0x10001000, revoke_permissions, &ignored, &older) ||
            sr_hook_install_guest(0x10001000, &Adapter::entry, &original, &newer)) return 1;
        Adapter::previous_raw = reinterpret_cast<void*>(original);
        nested = true;
        sr_guest_call call{};
        call.target = 0x10002000;
        (void)sr_rt_call_guest(&call);
        return 2; // Restoration must reject the changed permissions and abort.
    }
    sr_hook* hook = nullptr;
    sr_hook_function original = nullptr;
    if (sr_hook_install_guest(0x10001000, &Adapter::entry, &original, &hook)) return 1;
    Adapter::previous_raw = reinterpret_cast<void*>(original);
    sr_guest_call call{};
    call.target = 0x10002000;
    call.arguments[0] = 1; call.arguments[1] = 2; call.arguments[2] = 3; call.arguments[3] = 4;
    if (sr_rt_call_guest(&call) != SR_CALL_OK || call.result[0] != 22 || failed) return 1;
    if (sr_hook_uninstall(hook)) return 1;
    std::puts("typed_stack=PASS nesting=1 restoration=1");
    return 0;
}
