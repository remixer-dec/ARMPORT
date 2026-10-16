// Native adapters for the game functions packages call (mf_game_function_v1).
// A fixed pool of entry stubs; each saves the AArch64 argument registers, and
// the marshaller lays them out as ARM32 base-AAPCS (soft-float) words of the
// source prototype, calls the translated function and converts its result.
#include "sr_mod_game_call.h"
#include "sr_runtime.h"
#include "sr_mod_data.hpp"
#include <android/log.h>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <mutex>

namespace {
constexpr std::size_t kSlots = 256;  // distinct (function, prototype) pairs, all packages
constexpr std::size_t kSlotBytes = 8;
constexpr std::size_t kMaximumArguments = 32;
constexpr std::size_t kMaximumWords = 64;
constexpr char kResults[] = "vbcCsSiIlLfdp";

struct Slot {
    std::uint32_t target;
    char signature[kMaximumArguments + 2];
};
Slot slots[kSlots];
std::atomic<std::size_t> slot_count{0};
std::mutex bind_mutex;

bool wide(char letter) { return letter == 'l' || letter == 'L' || letter == 'd'; }

bool valid(const char* signature) {
    const std::size_t length = signature ? std::strlen(signature) : 0;
    if (length == 0 || length > kMaximumArguments + 1 || !std::strchr(kResults, signature[0])) return false;
    std::size_t words = 0;
    for (const char* letter = signature + 1; *letter; ++letter) {
        if (*letter == 'v' || !std::strchr(kResults, *letter)) return false;
        words = wide(*letter) ? ((words + 1) & ~std::size_t{1}) + 2 : words + 1;
    }
    return words <= kMaximumWords;
}
}  // namespace

extern "C" char sr_mod_game_call_slots[];

// x16 = slot; the common stub saves x0-x7 and d0-d7 (the argument registers),
// hands the marshaller the caller's stack arguments, and returns x0 and d0.
asm(R"(
    .text
    .p2align 3
    .globl sr_mod_game_call_slots
    .hidden sr_mod_game_call_slots
    .type sr_mod_game_call_slots, %function
sr_mod_game_call_slots:
    .set sr_mod_game_call_slot, 0
    .rept 256
    mov x16, #sr_mod_game_call_slot
    b sr_mod_game_call_common
    .set sr_mod_game_call_slot, sr_mod_game_call_slot + 1
    .endr
    .size sr_mod_game_call_slots, . - sr_mod_game_call_slots

    .p2align 2
    .type sr_mod_game_call_common, %function
sr_mod_game_call_common:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    sub sp, sp, #128
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp d0, d1, [sp, #64]
    stp d2, d3, [sp, #80]
    stp d4, d5, [sp, #96]
    stp d6, d7, [sp, #112]
    mov x0, x16
    mov x1, sp
    add x2, x29, #16
    bl sr_mod_game_call_marshal
    ldr d0, [sp, #64]
    mov sp, x29
    ldp x29, x30, [sp], #16
    ret
    .size sr_mod_game_call_common, . - sr_mod_game_call_common
)");

// saved: x0-x7 then d0-d7; stack: the caller's stack arguments (8-byte slots).
// A float or double result goes back through saved d0.
extern "C" __attribute__((visibility("hidden"))) std::uint64_t sr_mod_game_call_marshal(
        std::uint64_t index, std::uint64_t* saved, const std::uint64_t* stack) {
    const Slot& slot = slots[index];
    std::uint32_t words[kMaximumWords] = {};
    std::size_t count = 0, general = 0, vector = 0, stacked = 0;
    for (const char* letter = slot.signature + 1; *letter; ++letter) {
        const bool floating = *letter == 'f' || *letter == 'd';
        const std::uint64_t value = floating ? (vector < 8 ? saved[8 + vector++] : stack[stacked++])
                                             : (general < 8 ? saved[general++] : stack[stacked++]);
        if (wide(*letter)) count = (count + 1) & ~std::size_t{1};
        switch (*letter) {
            case 'b': words[count++] = (value & 0xFF) != 0; break;
            case 'c': words[count++] = static_cast<std::uint32_t>(static_cast<std::int8_t>(value)); break;
            case 'C': words[count++] = static_cast<std::uint8_t>(value); break;
            case 's': words[count++] = static_cast<std::uint32_t>(static_cast<std::int16_t>(value)); break;
            case 'S': words[count++] = static_cast<std::uint16_t>(value); break;
            case 'p': {
                std::uint32_t address = 0;
                if (value && !sr_mod::encode_address(reinterpret_cast<const void*>(value), &address)) {
                    __android_log_print(ANDROID_LOG_ERROR, "SR-M1P",
                        "game call 0x%08x: argument %zu points at memory the game cannot see (a native stack variable?); "
                        "use a static or heap buffer",
                        slot.target, static_cast<std::size_t>(letter - slot.signature - 1));
                    std::abort();
                }
                words[count++] = address;
                break;
            }
            case 'l': case 'L': case 'd':
                words[count++] = static_cast<std::uint32_t>(value);
                words[count++] = static_cast<std::uint32_t>(value >> 32);
                break;
            default: words[count++] = static_cast<std::uint32_t>(value); break;  // i, I, f
        }
    }
    sr_guest_call call{};
    call.target = slot.target;
    for (std::size_t i = 0; i < 4; ++i) call.arguments[i] = words[i];
    call.stack_argument_count = count > 4 ? static_cast<std::uint32_t>(count - 4) : 0;
    call.stack_arguments = count > 4 ? words + 4 : nullptr;
    if (sr_call_guest(&call) != SR_CALL_OK) std::abort();  // the call wrapper logged why
    const std::uint64_t bits = std::uint64_t{call.result[0]} | std::uint64_t{call.result[1]} << 32;
    switch (slot.signature[0]) {
        case 'v': return 0;
        case 'b': return (bits & 0xFF) != 0;
        case 'c': return static_cast<std::uint64_t>(static_cast<std::int8_t>(bits));
        case 'C': return static_cast<std::uint8_t>(bits);
        case 's': return static_cast<std::uint64_t>(static_cast<std::int16_t>(bits));
        case 'S': return static_cast<std::uint16_t>(bits);
        case 'i': return static_cast<std::uint64_t>(static_cast<std::int32_t>(bits));
        case 'I': return static_cast<std::uint32_t>(bits);
        case 'f': saved[8] = static_cast<std::uint32_t>(bits); return 0;
        case 'd': saved[8] = bits; return 0;
        case 'p': return reinterpret_cast<std::uintptr_t>(sr_mod::decode_address(static_cast<std::uint32_t>(bits)));
        default: return bits;  // l, L
    }
}

void* sr_mod_game_call_bind(std::uint32_t target, const char* signature) {
    if (!target || !valid(signature)) return nullptr;
    std::lock_guard<std::mutex> lock(bind_mutex);
    const std::size_t count = slot_count.load(std::memory_order_relaxed);
    for (std::size_t i = 0; i < count; ++i) {
        if (slots[i].target == target && !std::strcmp(slots[i].signature, signature))
            return sr_mod_game_call_slots + i * kSlotBytes;
    }
    if (count == kSlots) {
        __android_log_print(ANDROID_LOG_ERROR, "SR-M1P", "all %zu game call adapters are in use", kSlots);
        return nullptr;
    }
    slots[count].target = target;
    std::strcpy(slots[count].signature, signature);
    slot_count.store(count + 1, std::memory_order_release);
    return sr_mod_game_call_slots + count * kSlotBytes;
}
