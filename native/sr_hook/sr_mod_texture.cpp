// Native host adapter: no game pointers or launcher dependency enter libmbtextures.
#define MF_TRANSLATED_ARM64 1
#include "textures/texture_native.h"
#include "sr_mod_memory.h"
extern "C" mbt_native_result mbt_native_configure_bound(int enabled) {
    const uintptr_t window = sr_mod_memory_window();
    if (enabled && !window) return MBTN_BAD_WINDOW;
    return mbt_native_configure(enabled, window, UINT64_C(0x100000000));
}
