// The launcher's leaf adapter (modframework/leaf_hook.h) behind the real
// leaf stub: words 0-3 from registers, the fifth from the ARM32 stack.
#include "modframework/leaf_hook.h"

namespace {
std::uint32_t five(std::uint32_t a, std::uint32_t b, int c, std::uint32_t d, std::uint32_t e) {
    return a + b + static_cast<std::uint32_t>(c) + d + e + 5000U;
}
}  // namespace

extern "C" void* leaf_adapter_five(void) { return MF_LEAF_HOOK(five); }
