#pragma once

// Debug APK diagnostics for the translated stock FMOD path. Each probe calls
// its original with the guest registers and stack unchanged, preserving r1:r0.
// Install before guest entry, only when Alternative Audio is disabled.
#include "sr_hook.h"
#include "sr_runtime.h"
#include <android/log.h>
#include <atomic>
#include <cerrno>
#include <cstring>

namespace sr_stock_audio_diagnostics {
enum Index { Create, Drivers, Output, Init, Sound, Stream, Play, OpenState, Count };
struct Probe {
    const char* name;
    uint32_t offset;
    unsigned limit;
    sr_hook_function replacement;
    sr_hook_function original = nullptr;
    sr_hook* handle = nullptr;
    std::atomic<unsigned> calls{0};
};
template<Index I> uint64_t trace(uint32_t, uint32_t, uint32_t, uint32_t);
// Original ARM32 libfmodex exported entries, also used by Alternative Audio.
static Probe probes[] = {
    {"System_Create", 0x16fd4, 8, trace<Create>},
    {"getNumDrivers", 0xa4630, 8, trace<Drivers>},
    {"setOutput", 0xa4690, 96, trace<Output>},
    {"init", 0xa3f88, 96, trace<Init>},
    {"createSound", 0xa39d8, 12, trace<Sound>},
    {"createStream", 0xa3990, 12, trace<Stream>},
    {"playSound", 0xa3838, 12, trace<Play>},
    {"getOpenState", 0xa2344, 12, trace<OpenState>},
};

// FMOD pointer slots are guest words, never native pointer-to-pointer views.
static bool read_word(uint32_t address, uint32_t& value) {
    if (!address || !sr_rt_window_readable(address, sizeof(value))) return false;
    std::memcpy(&value, sr_hook_pointer(address), sizeof(value));
    return true;
}

template<Index I> uint64_t trace(uint32_t r0, uint32_t r1, uint32_t r2, uint32_t r3) {
    Probe& probe = probes[I];
    const unsigned call = probe.calls.fetch_add(1, std::memory_order_relaxed) + 1;
    const bool log = call <= probe.limit;
    uint32_t output = 0;
    const int entry_errno = errno;
    if (log) {
        if constexpr (I == Create) output = r0;
        if constexpr (I == Drivers || I == OpenState) output = r1;
        if constexpr (I == Sound || I == Stream || I == Play)
            sr_hook_stack_read(0, &output);
        // For init: channels/flags; output: driver type; sound: name/mode;
        // play: channel/sound. No guest memory or argument is changed.
        __android_log_print(ANDROID_LOG_INFO, "StockAudio", "%s #%u enter arg1=%u arg2=0x%x",
                            probe.name, call, r1, r2);
    }
    errno = entry_errno;
    const uint64_t result = probe.original(r0, r1, r2, r3);
    const int result_errno = errno;
    if (log) {
        const int32_t status = static_cast<int32_t>(result);
        uint32_t value = 0;
        const bool valid = status == 0 && read_word(output, value);
        __android_log_print(status ? ANDROID_LOG_WARN : ANDROID_LOG_INFO, "StockAudio",
                            "%s #%u return result=%d output_valid=%d output=%u",
                            probe.name, call, status, valid, value);
        if (call == probe.limit)
            __android_log_print(ANDROID_LOG_INFO, "StockAudio", "%s capture limit reached (%u calls)",
                                probe.name, probe.limit);
    }
    errno = result_errno;
    return result;
}

static void install() {
    const uint32_t base = sr_rt_guest_base("libfmodex.so");
    unsigned installed = 0;
    int error = 0;
    if (!base) error = ENOENT;
    for (; !error && installed < Count; ++installed) {
        Probe& probe = probes[installed];
        if (probe.offset > UINT32_MAX - base) {
            error = EINVAL;
            break;
        }
        error = sr_hook_install_guest(base + probe.offset, probe.replacement,
                                      &probe.original, &probe.handle);
        if (error) break;
    }
    if (error) {
        __android_log_print(ANDROID_LOG_ERROR, "StockAudio", "probe installation failed stage=%s error=%d",
                            installed < Count ? probes[installed].name : "library", error);
        while (installed) sr_hook_uninstall(probes[--installed].handle);
        return;
    }
    __android_log_print(ANDROID_LOG_INFO, "StockAudio", "stock FMOD probes ready (%u); per-operation capture limits enabled", installed);
}
} // namespace sr_stock_audio_diagnostics
