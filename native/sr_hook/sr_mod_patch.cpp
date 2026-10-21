/* Byte patches on translated game code; see sr_mod_patch.h.

   The patched guest span is translated again from its replacement bytes,
   with the SR register contract (r0-r3 = w0-w3, r4-r11 = w19-w26,
   r12 = w9, sp = w27, lr = w10, window = x28, flags = NZCV). SRCM v1
   enters independent PC bodies directly. SRCM v2 enters retained independent
   cold bodies and disables shared-state regions in the patch transaction.
   SRCM v3 instead redirects only affected region-entry guards to cold code;
   unrelated regions and libraries keep their optimized paths.
   Supported forms are the ones byte patches use:
   data processing, MOVW/MOVT, loads/stores, B/BL, hints and the literal
   `ldr pc` callout. Anything else rejects the patch. */
#include "sr_mod_patch.h"
#include "sr_near_memory.h"
#include "sr_runtime.h"
#include "modframework/runtime.h"
#include <android/log.h>
#include <sys/mman.h>
#include <unistd.h>
#include <cstring>
#include <algorithm>
#include <limits>
#include <mutex>
#include <vector>

extern "C" void sr_hook_entry_common(void);
extern "C" void* sr_rt_guest_entry(uint32_t guest);
extern "C" void* sr_rt_window_base();
extern "C" int sr_rt_window_readable(uint32_t, uint32_t);
extern "C" sr_thread_context* sr_rt_thread_context_current();
uintptr_t sr_mod_compat_import_host(uint32_t source_guest);

namespace {
constexpr uint32_t kMapMagic = 0x4d435253;  // "SRCM"
constexpr uint32_t kTokenBase = 0xfff00000;  // high guard: never a guest address
constexpr uint32_t kTokenCount = 4096;
constexpr char kTag[] = "SR-M1P";

struct ThumbRange { uint32_t begin, end; };
struct ColdEntry { uint32_t guest, host_offset; };
struct ScopedColdEntry { uint32_t guest, host_offset, guard_offset, guard_cold_offset; };
struct OutlinedColdEntry { uint32_t guest, host_offset, host_end, guard_offset, guard_cold_offset; };
const sr_mod_code_map_header* map_header;
const sr_mod_code_run* map_runs;
const uint8_t* map_lengths;
const sr_mod_code_long* map_longs;
const ThumbRange* map_thumb;
uint32_t map_thumb_count;
const uint8_t* map_cold;
size_t cold_entry_bytes() {
    return map_header->version >= 4 ? sizeof(OutlinedColdEntry) :
        map_header->version == 3 ? sizeof(ScopedColdEntry) : sizeof(ColdEntry);
}
ColdEntry cold_entry(uint32_t index) {
    ColdEntry entry;
    std::memcpy(&entry, map_cold + index * cold_entry_bytes(), sizeof(entry));
    return entry;
}
ScopedColdEntry scoped_entry(uint32_t index) {
    if (map_header->version >= 4) {
        OutlinedColdEntry entry;
        std::memcpy(&entry, map_cold + index * sizeof(entry), sizeof(entry));
        return {entry.guest, entry.host_offset, entry.guard_offset, entry.guard_cold_offset};
    }
    ScopedColdEntry entry;
    std::memcpy(&entry, map_cold + index * sizeof(entry), sizeof(entry));
    return entry;
}
uint32_t map_cold_count;
uintptr_t bound_host;
uint32_t bound_guest;
std::mutex patch_mutex;

// Hook-record layout read by sr_hook_entry_common: function, next, window.
struct CalloutRecord { uint64_t function, next, window; };
CalloutRecord callouts[kTokenCount];
uint32_t callout_count;
std::mutex callout_mutex;

uint32_t host_words(uint32_t index) {
    const uint8_t value = map_lengths[index];
    if (value) return value;
    size_t low = 0, high = map_header->long_count;
    while (low < high) {
        const size_t middle = low + (high - low) / 2;
        if (map_longs[middle].index < index) low = middle + 1;
        else high = middle;
    }
    return low < map_header->long_count && map_longs[low].index == index ? map_longs[low].words : 0;
}

struct Location { uintptr_t host; uint32_t function; uint32_t bytes; };
struct BoundGuard {
    uint32_t offset, expected, replacement;
    bool relaxed;
    uint32_t tail;
};
std::vector<BoundGuard> bound_guards;

bool branch_word(uint32_t from, uint32_t to, unsigned bits, uint32_t base, uint32_t* out) {
    const int64_t words = (int64_t{to} - from) / 4;
    if ((from | to) % 4 || words < -(int64_t{1} << (bits-1)) || words >= (int64_t{1} << (bits-1)))
        return false;
    *out = base | (static_cast<uint32_t>(words) & ((uint32_t{1}<<bits)-1)) << (bits == 19 ? 5 : 0);
    return true;
}

// Decode exactly the producer's policy guard. The same validated encoding is
// checked again when planning a patch; no changed prefix or relaxed tail is
// silently accepted. Deoptimization changes only the conditional word.
bool decode_guard(const ScopedColdEntry& item, const Location& first, BoundGuard* out) {
    if (item.guard_offset != first.host-bound_host+12 || first.bytes < 16) return false;
    uint32_t prefix[3], current, direct, replacement;
    std::memcpy(prefix, reinterpret_cast<void*>(first.host), sizeof(prefix));
    std::memcpy(&current, reinterpret_cast<void*>(bound_host+item.guard_offset), 4);
    if ((prefix[0]&0x9f00001fu)!=0x9000000bu ||
        (prefix[1]&0xffc003ffu)!=0xf940016bu || prefix[2]!=0xb940016bu ||
        !branch_word(item.guard_offset,item.guard_cold_offset,26,0x14000000u,&replacement)) return false;
    if (branch_word(item.guard_offset,item.guard_cold_offset,19,0x3400000bu,&direct) && current == direct) {
        *out = {item.guard_offset,current,replacement,false,0};
        return true;
    }
    uint32_t tail;
    if (map_header->version < 4 || first.bytes < 20 || current != 0x3500004bu ||
        !branch_word(item.guard_offset+4,item.guard_cold_offset,26,0x14000000u,&tail)) return false;
    uint32_t actual_tail;
    std::memcpy(&actual_tail,reinterpret_cast<void*>(bound_host+item.guard_offset+4),4);
    if (tail != actual_tail) return false;
    *out = {item.guard_offset,current,replacement,true,tail};
    return true;
}

// Host code of the A32 instruction at guest image address `guest`.
bool locate(uint32_t guest, Location* out, bool cold = true) {
    if (!map_header) return false;
    size_t low = 0, high = map_header->run_count;
    while (low < high) {
        const size_t middle = low + (high - low) / 2;
        if (map_runs[middle].guest <= guest) low = middle + 1;
        else high = middle;
    }
    if (!low) return false;
    const sr_mod_code_run& run = map_runs[low - 1];
    const uint32_t delta = guest - run.guest;
    if (delta & 3 || delta / 4 >= run.count) return false;
    uintptr_t host = bound_host + run.host_offset;
    for (uint32_t index = 0; index < delta / 4; ++index) host += 4u * host_words(run.first_length + index);
    if (cold) {
        size_t first = 0, last = map_cold_count;
        while (first < last) {
            const size_t middle = first + (last-first)/2;
            if (cold_entry(middle).guest < guest) first = middle+1;
            else last = middle;
        }
        if (first < map_cold_count && cold_entry(first).guest == guest)
            host = bound_host + cold_entry(first).host_offset;
    }
    uint32_t bytes = 4u * host_words(run.first_length + delta/4);
    if (cold && map_header->version >= 4) {
        // The hot body's length says nothing about its outlined cold extent.
        size_t first=0,last=map_cold_count;
        while (first<last) { const size_t mid=first+(last-first)/2;
            if (cold_entry(mid).guest<guest) first=mid+1; else last=mid; }
        if (first<map_cold_count && cold_entry(first).guest==guest) {
            OutlinedColdEntry entry;
            std::memcpy(&entry,map_cold+first*sizeof(entry),sizeof(entry));
            bytes=entry.host_end-entry.host_offset;
        }
    }
    *out = {host, run.function, bytes};
    return true;
}

bool in_thumb(uint32_t guest) {
    for (uint32_t index = 0; index < map_thumb_count; ++index)
        if (guest >= map_thumb[index].begin && guest < map_thumb[index].end) return true;
    return false;
}

// ---- AArch64 encoding --------------------------------------------------------
constexpr unsigned kZr = 31;
unsigned host_register(unsigned arm) {
    static const unsigned table[15] = {0, 1, 2, 3, 19, 20, 21, 22, 23, 24, 25, 26, 9, 27, 10};
    return table[arm];
}

struct Code {
    std::vector<uint32_t> words;
    void put(uint32_t word) { words.push_back(word); }
    void mov32(unsigned rd, uint32_t value) {
        put(0x52800000u | (value & 0xffff) << 5 | rd);
        if (value >> 16) put(0x72a00000u | (value >> 16) << 5 | rd);
    }
    void mov64(unsigned rd, uint64_t value) {
        put(0xd2800000u | static_cast<uint32_t>(value & 0xffff) << 5 | rd);
        for (unsigned part = 1; part < 4; ++part)
            if ((value >> (16 * part)) & 0xffff)
                put(0xf2800000u | part << 21 | static_cast<uint32_t>((value >> (16 * part)) & 0xffff) << 5 | rd);
    }
    // ADD/SUB/logical (shifted register) family: base | shift | rm | amount | rn | rd.
    void shifted(uint32_t base, unsigned rd, unsigned rn, unsigned rm, unsigned shift = 0, unsigned amount = 0) {
        put(base | shift << 22 | rm << 16 | amount << 10 | rn << 5 | rd);
    }
    void mov(unsigned rd, unsigned rm) { if (rd != rm) shifted(0x2a000000u, rd, kZr, rm); }
    void jump(uint64_t target) { mov64(16, target); put(0xd61f0200u); }      // br x16
    void call(uint64_t target) { mov64(16, target); put(0xd63f0200u); }      // blr x16
};
enum : uint32_t {
    kAnd = 0x0a000000, kAnds = 0x6a000000, kBic = 0x0a200000, kOrr = 0x2a000000, kOrn = 0x2a200000,
    kEor = 0x4a000000, kAdd = 0x0b000000, kAdds = 0x2b000000, kSub = 0x4b000000, kSubs = 0x6b000000,
    kAdc = 0x1a000000, kAdcs = 0x3a000000, kSbc = 0x5a000000, kSbcs = 0x7a000000,
};

uint32_t rotate(uint32_t value, unsigned amount) {
    amount &= 31;
    return amount ? value >> amount | value << (32 - amount) : value;
}

// ---- ARM32 translation -----------------------------------------------------------
struct Span {
    uint32_t site;                 // guest address of word 0
    const uint32_t* words;         // replacement
    uint32_t count;
    uint32_t function;             // translated owner of the site
    std::vector<bool> literal;     // words consumed as `ldr pc` literals
};

enum class Step { kNext, kEnd, kContinue, kReject };

struct Translator {
    const Span& span;
    Code code;
    int64_t lr = -1;               // statically known guest lr, else -1
    uint32_t resume = 0;           // kContinue: next guest PC to translate
    const char* reason = nullptr;

    Step reject(const char* why) { reason = why; return Step::kReject; }

    // Value of ARM register `arm` at guest `pc` in a host register.
    unsigned read(unsigned arm, uint32_t pc, unsigned scratch) {
        if (arm != 15) return host_register(arm);
        code.mov32(scratch, pc + 8);
        return scratch;
    }

    // Operand 2 of a data-processing instruction into a host register. Sets
    // `carry` to 0/1 for a known shifter carry-out, 2 = unchanged, 3 = other.
    bool operand(uint32_t word, uint32_t pc, unsigned scratch, unsigned* out, int* carry) {
        if (word & (1u << 25)) {
            const unsigned amount = ((word >> 8) & 15) * 2;
            const uint32_t value = rotate(word & 0xff, amount);
            code.mov32(scratch, value);
            *out = scratch;
            *carry = amount ? static_cast<int>(value >> 31) : 2;
            return true;
        }
        if (word & 0x10) return false;  // register-shifted register
        const unsigned rm = read(word & 15, pc, scratch);
        const unsigned type = (word >> 5) & 3, amount = (word >> 7) & 31;
        if (!amount && !type) { *out = rm; *carry = 2; return true; }
        *carry = 3;
        if (!amount && type == 3) return false;                       // RRX
        if (!amount && type == 1) code.mov32(scratch, 0);             // LSR #32
        else code.shifted(kOrr, scratch, kZr, rm, type, !amount && type == 2 ? 31 : amount);
        *out = scratch;
        return true;
    }

    // N and Z from w14; C from `carry` (0/1 or 2 = keep); V kept.
    void logical_flags(int carry) {
        code.put(0xd53b420du);                       // mrs x13, nzcv
        code.mov32(11, carry == 2 ? 0x30000000u : 0x10000000u);
        code.shifted(kAnd, 13, 13, 11);
        if (carry == 1) { code.mov32(11, 0x20000000u); code.shifted(kOrr, 13, 13, 11); }
        code.shifted(kAnds, kZr, 14, 14);            // tst w14, w14
        code.put(0xd53b420cu);                       // mrs x12, nzcv
        code.shifted(kOrr, 12, 12, 13);
        code.put(0xd51b420cu);                       // msr nzcv, x12
    }

    Step data_processing(uint32_t word, uint32_t pc) {
        const unsigned opcode = (word >> 21) & 15, rn = (word >> 16) & 15, rd = (word >> 12) & 15;
        const bool flags = word & (1u << 20);
        if (opcode >= 8 && opcode <= 11 && !flags) return reject("misc-instruction");
        if (rd == 15 && !(opcode >= 8 && opcode <= 11)) return reject("pc-destination");
        unsigned op2;
        int carry;
        if (!operand(word, pc, 17, &op2, &carry)) return reject("operand-form");
        const unsigned n = read(rn, pc, 16);
        const unsigned d = rd == 15 ? kZr : host_register(rd);
        const bool logical = opcode <= 1 || opcode == 8 || opcode == 9 || opcode >= 12;
        if (logical && flags) {
            if (carry == 3) return reject("shifter-carry");
            switch (opcode) {
                case 0: case 8: code.shifted(kAnd, 14, n, op2); break;
                case 1: case 9: code.shifted(kEor, 14, n, op2); break;
                case 12: code.shifted(kOrr, 14, n, op2); break;
                case 13: code.mov(14, op2); break;
                case 14: code.shifted(kBic, 14, n, op2); break;
                default: code.shifted(kOrn, 14, kZr, op2); break;
            }
            logical_flags(carry);
            if (opcode != 8 && opcode != 9) code.mov(d, 14);
        } else {
            switch (opcode) {
                case 0: code.shifted(kAnd, d, n, op2); break;
                case 1: code.shifted(kEor, d, n, op2); break;
                case 2: code.shifted(flags ? kSubs : kSub, d, n, op2); break;
                case 3: code.shifted(flags ? kSubs : kSub, d, op2, n); break;
                case 4: code.shifted(flags ? kAdds : kAdd, d, n, op2); break;
                case 5: code.shifted(flags ? kAdcs : kAdc, d, n, op2); break;
                case 6: code.shifted(flags ? kSbcs : kSbc, d, n, op2); break;
                case 7: code.shifted(flags ? kSbcs : kSbc, d, op2, n); break;
                case 10: code.shifted(kSubs, kZr, n, op2); break;
                case 11: code.shifted(kAdds, kZr, n, op2); break;
                case 12: code.shifted(kOrr, d, n, op2); break;
                case 13: code.mov(d, op2); break;
                case 14: code.shifted(kBic, d, n, op2); break;
                case 15: code.shifted(kOrn, d, kZr, op2); break;
            }
        }
        if (rd == 14) {
            // Only `add/sub/mov lr, pc|#imm` produce a statically known lr.
            const bool immediate = word & (1u << 25);
            const uint32_t value = rotate(word & 0xff, ((word >> 8) & 15) * 2);
            lr = -1;
            if (immediate && opcode == 13) lr = value;
            else if (immediate && rn == 15 && opcode == 4) lr = pc + 8 + value;
            else if (immediate && rn == 15 && opcode == 2) lr = pc + 8 - value;
        }
        return Step::kNext;
    }

    // Shared addressing of word/byte and halfword transfers. `offset` holds
    // the offset register (17). Returns the host register with the address.
    Step transfer(uint32_t word, uint32_t pc, unsigned offset, uint32_t load_store) {
        const bool pre = word & (1u << 24), up = word & (1u << 23), write = word & (1u << 21);
        const unsigned rn = (word >> 16) & 15, rt = (word >> 12) & 15;
        const bool load = word & (1u << 20);
        if (rt == 15) return reject("pc-transfer");
        if (!pre && write) return reject("user-mode-transfer");
        const bool writeback = !pre || write;
        if (writeback && (rn == 15 || (load && rn == rt))) return reject("writeback-form");
        const unsigned base = read(rn, pc, 16);
        code.shifted(up ? kAdd : kSub, 16, base, offset);
        const unsigned address = pre ? 16 : base;
        code.put(load_store | address << 16 | 28u << 5 | host_register(rt));
        if (writeback) code.mov(host_register(rn), 16);
        if (load && rt == 14) lr = -1;
        return Step::kNext;
    }

    Step load_store(uint32_t word, uint32_t pc, uint32_t index) {
        const bool load = word & (1u << 20), byte = word & (1u << 22);
        const unsigned rn = (word >> 16) & 15, rt = (word >> 12) & 15;
        if (load && rt == 15) return load_pc(word, pc, index);
        if (word & (1u << 25)) {
            if (word & 0x10) return reject("media-instruction");
            const unsigned rm = read(word & 15, pc, 17);
            const unsigned type = (word >> 5) & 3, amount = (word >> 7) & 31;
            if (!amount && type == 3) return reject("rrx-offset");
            if (!amount && type == 1) code.mov32(17, 0);
            else code.shifted(kOrr, 17, kZr, rm, type, !amount && type == 2 ? 31 : amount);
        } else {
            code.mov32(17, word & 0xfff);
        }
        (void)rn;
        const uint32_t form = load ? (byte ? 0x38604800u : 0xb8604800u) : (byte ? 0x38204800u : 0xb8204800u);
        return transfer(word, pc, 17, form);
    }

    Step halfword(uint32_t word, uint32_t pc) {
        const bool load = word & (1u << 20);
        const unsigned kind = (word >> 5) & 3;
        if (!load && kind != 1) return reject("doubleword-transfer");
        if (word & (1u << 22)) code.mov32(17, (word >> 4 & 0xf0) | (word & 15));
        else code.mov(17, read(word & 15, pc, 17));
        static const uint32_t loads[4] = {0, 0x78604800u, 0x38e04800u, 0x78e04800u};
        return transfer(word, pc, 17, load ? loads[kind] : 0x78204800u);
    }

    Step multiple(uint32_t word, uint32_t pc) {
        const unsigned rn = (word >> 16) & 15;
        const uint32_t registers = word & 0xffff;
        const bool load = word & (1u << 20), writeback = word & (1u << 21);
        const bool up = word & (1u << 23), pre = word & (1u << 24);
        if (!registers || rn == 15 || (registers & 0x8000) || (word & (1u << 22)) ||
            (writeback && (registers & (1u << rn))))
            return reject("multiple-transfer-form");
        const unsigned count = __builtin_popcount(registers);
        const int start = up ? (pre ? 4 : 0) : -4 * static_cast<int>(count - !pre);
        code.mov(16, host_register(rn)); // freeze base, including non-writeback LDM base-in-list
        // UBFX and CBZ preserve guest NZCV. Match the ordinary block-transfer
        // alignment fault before changing architectural registers or memory.
        code.put(0x53000000u | 1u << 10 | 16u << 5 | 17u); // ubfx w17, w16, #0, #2
        code.put(0x34000000u | 4u << 5 | 17u);             // cbz w17, +16
        // The runtime's alignment BRK contract reads the rebased address in
        // x12. Scratch-only changes leave every guest register intact.
        code.put(0x8b204000u | 16u << 16 | 28u << 5 | 12u); // add x12,x28,w16,uxtw
        code.put(0xd4200000u | 32800u << 5);
        code.put(pc);
        unsigned index = 0;
        for (unsigned reg = 0; reg < 15; ++reg) {
            if (!(registers & (1u << reg))) continue;
            const int offset = start + 4 * static_cast<int>(index++);
            code.put((offset < 0 ? 0x51000000u : 0x11000000u) |
                     static_cast<uint32_t>(offset < 0 ? -offset : offset) << 10 | 16u << 5 | 17u);
            code.put((load ? 0xb8604800u : 0xb8204800u) |
                     17u << 16 | 28u << 5 | host_register(reg));
        }
        if (writeback)
            code.put((up ? 0x11000000u : 0x51000000u) |
                     (4 * count) << 10 | 16u << 5 | host_register(rn));
        if (load && (registers & (1u << 14))) lr = -1;
        return Step::kNext;
    }

    // `ldr pc, [pc, #imm]` whose literal lies in the patch: a call when lr
    // statically names where execution continues, else rejected.
    Step load_pc(uint32_t word, uint32_t pc, uint32_t index) {
        const unsigned rn = (word >> 16) & 15;
        if ((word & 0x0f200000) != 0x05000000 || rn != 15) return reject("pc-load-form");
        const uint32_t imm = word & 0xfff;
        const uint32_t literal = (word & (1u << 23)) ? pc + 8 + imm : pc + 8 - imm;
        if (literal < span.site || (literal - span.site) / 4 >= span.count || (literal - span.site) & 3)
            return reject("pc-load-outside-patch");
        if (lr < 0) return reject("pc-load-without-return");
        const_cast<Span&>(span).literal[(literal - span.site) / 4] = true;
        (void)index;
        const uint32_t target = span.words[(literal - span.site) / 4];
        if (target >= kTokenBase && target < kTokenBase + 8 * kTokenCount && !(target & 7)) {
            const uint32_t slot = (target - kTokenBase) / 8;
            {
                std::lock_guard<std::mutex> lock(callout_mutex);
                if (slot >= callout_count) return reject("unknown-callout");
            }
            code.mov64(17, reinterpret_cast<uintptr_t>(&callouts[slot]));
            code.call(reinterpret_cast<uintptr_t>(&sr_hook_entry_common));
        } else if (void* entry = (target & 1) ? nullptr : sr_rt_guest_entry(target)) {
            code.call(reinterpret_cast<uintptr_t>(entry));
        } else {
            return reject("pc-load-target");
        }
        resume = static_cast<uint32_t>(lr);
        lr = -1;  // the callee may change lr
        return Step::kContinue;
    }

    Step branch(uint32_t word, uint32_t pc) {
        const int32_t offset = static_cast<int32_t>(word << 8) >> 6;
        const uint32_t target = pc + 8 + static_cast<uint32_t>(offset);
        if (word & (1u << 24)) {
            uintptr_t host = reinterpret_cast<uintptr_t>(sr_rt_guest_entry(target));
            if (!host) host = sr_mod_compat_import_host(target);
            if (!host) return reject("call-target");
            code.mov32(10, pc + 4);
            code.call(host);
            lr = pc + 4;
            return Step::kNext;
        }
        Location location;
        if (!locate(target, &location) || location.function != span.function)
            return reject("branch-target");
        code.jump(location.host);
        return (word >> 28) == 14 ? Step::kEnd : Step::kNext;
    }

    Step one(uint32_t word, uint32_t pc, uint32_t index) {
        const uint32_t cond = word >> 28;
        if (cond == 15) return reject("unconditional-space");
        size_t skip = 0;
        if (cond != 14) { skip = code.words.size(); code.put(0); }
        Step step;
        if ((word & 0x0fffff00) == 0x0320f000) step = Step::kNext;                         // hints
        else if ((word & 0x0ff00000) == 0x03000000 || (word & 0x0ff00000) == 0x03400000) {   // movw/movt
            const unsigned rd = (word >> 12) & 15;
            const uint32_t value = (word >> 4 & 0xf000) | (word & 0xfff);
            if (rd == 15) return reject("pc-destination");
            if (word & 0x00400000) code.put(0x72a00000u | value << 5 | host_register(rd));
            else code.put(0x52800000u | value << 5 | host_register(rd));
            if (rd == 14) lr = -1;
            step = Step::kNext;
        } else if ((word & 0x0e000000) == 0x0a000000) step = branch(word, pc);
        else if ((word & 0x0e000000) == 0x08000000) step = multiple(word, pc);
        else if ((word & 0x0e000090) == 0x00000090 && (word & 0x60)) step = halfword(word, pc);
        else if ((word & 0x0c000000) == 0x04000000) step = load_store(word, pc, index);
        else if ((word & 0x0c000000) == 0 && !((word & 0x02000090) == 0x90)) step = data_processing(word, pc);
        else return reject("instruction-form");
        if (step == Step::kReject) return step;
        if (cond != 14) {
            if (step == Step::kContinue) return reject("conditional-callout");
            const uint32_t distance = static_cast<uint32_t>(code.words.size() - skip);
            code.words[skip] = 0x54000000u | (distance & 0x7ffff) << 5 | (cond ^ 1);
            if (step == Step::kEnd) step = Step::kNext;
        }
        return step;
    }

    // Translate from word `start` to the end of the span, then continue at
    // the original code after it.
    bool run(uint32_t start) {
        uint32_t index = start;
        while (index < span.count) {
            const uint32_t pc = span.site + 4 * index;
            const Step step = one(span.words[index], pc, index);
            if (step == Step::kReject) return false;
            if (step == Step::kEnd) return true;
            if (step == Step::kContinue) {
                if (resume > pc && resume < span.site + 4 * span.count) {
                    index = (resume - span.site) / 4;
                    if ((resume - span.site) & 3) { reason = "unaligned-return"; return false; }
                    continue;
                }
                break;
            }
            ++index;
        }
        const uint32_t next = index >= span.count ? span.site + 4 * span.count : resume;
        Location location;
        if (!locate(next, &location) || location.function != span.function) {
            reason = "resume-target";
            return false;
        }
        code.jump(location.host);
        return true;
    }
};

// One fresh page per patch within B reach of every site: islands are never
// rewritten while another thread may execute them.
uint8_t* map_near(uintptr_t low, uintptr_t high, size_t bytes) {
    return sr_map_near(low, high, bytes);
}

struct StoredPlan {
    std::vector<modframework::GamePatchEdit> edits;
    std::vector<uint32_t> expected, replacement;
    std::vector<uint8_t> guest_expected, guest_replacement;
    uint32_t region_expected = 1, region_replacement = 0;
    std::vector<uintptr_t> guard_sites;
    std::vector<uint32_t> guard_expected, guard_replacement;
};

mf_result_v1 fail(const char* why, uint64_t offset) {
    __android_log_print(ANDROID_LOG_ERROR, kTag, "patch 0x%llx rejected: %s",
                        static_cast<unsigned long long>(offset), why);
    return MF_ERROR_HOOK_FAILED;
}
}  // namespace

bool sr_mod_patch_bind(const void* blob, size_t bytes, uintptr_t host_base, uint32_t guest_base,
                       const uint32_t* entry_guests, const uintptr_t* entry_hosts, size_t entry_count) {
    const auto* header = static_cast<const sr_mod_code_map_header*>(blob);
    map_header = nullptr;
    map_cold = nullptr;
    map_cold_count = 0;
    bound_guards.clear();
    if (!blob || bytes < sizeof(*header) || header->magic != kMapMagic ||
        header->version < 1 || header->version > 4) return false;
    const size_t header_bytes = sizeof(*header) + (header->version >= 2 ? 8 : 0);
    if (bytes < header_bytes) return false;
    const size_t runs = header->run_count * sizeof(sr_mod_code_run);
    const size_t lengths = (size_t{header->length_count} + 3) & ~size_t{3};
    const size_t longs = header->long_count * sizeof(sr_mod_code_long);
    const auto* base = static_cast<const uint8_t*>(blob) + header_bytes;
    if (header_bytes + runs + lengths + longs > bytes) return false;
    size_t thumb_bytes = bytes - header_bytes - runs - lengths - longs;
    uint32_t cold_count = 0;
    if (header->version >= 2) {
        uint32_t counts[2];
        std::memcpy(counts, static_cast<const uint8_t*>(blob) + sizeof(*header), 8);
        const size_t cold_bytes = header->version >= 4 ? sizeof(OutlinedColdEntry) :
            header->version == 3 ? sizeof(ScopedColdEntry) : sizeof(ColdEntry);
        if (size_t{counts[0]} * sizeof(ThumbRange) + size_t{counts[1]} * cold_bytes != thumb_bytes)
            return false;
        thumb_bytes = size_t{counts[0]} * sizeof(ThumbRange);
        cold_count = counts[1];
    }
    if (thumb_bytes % sizeof(ThumbRange)) return false;
    map_header = header;
    map_runs = reinterpret_cast<const sr_mod_code_run*>(base);
    map_lengths = base + runs;
    map_longs = reinterpret_cast<const sr_mod_code_long*>(base + runs + lengths);
    map_thumb = reinterpret_cast<const ThumbRange*>(base + runs + lengths + longs);
    map_thumb_count = static_cast<uint32_t>(thumb_bytes / sizeof(ThumbRange));
    map_cold = base + runs + lengths + longs + thumb_bytes;
    map_cold_count = cold_count;
    bound_host = host_base;
    bound_guest = guest_base;
    // Validate the indexes before any binary search or length-table read.
    for (uint32_t i = 0; i < header->long_count; ++i)
        if (map_longs[i].index >= header->length_count || !map_longs[i].words ||
            map_longs[i].words > UINT32_MAX/4 ||
            (i && map_longs[i-1].index >= map_longs[i].index)) { map_header = nullptr; return false; }
    struct Extent { uint32_t begin, end; };
    std::vector<Extent> hot_extents, cold_extents;
    std::vector<Extent> owners(header->function_count, {UINT32_MAX,0});
    uint64_t previous_guest_end = 0;
    for (uint32_t i = 0; i < header->run_count; ++i) {
        const auto& run = map_runs[i];
        if (!run.count || run.guest % 4 || run.host_offset % 4 ||
            run.function >= header->function_count || run.guest < previous_guest_end ||
            uint64_t{run.guest}+4ull*run.count > (uint64_t{1}<<32) ||
            uint64_t{run.first_length}+run.count > header->length_count) { map_header = nullptr; return false; }
        previous_guest_end = uint64_t{run.guest}+4ull*run.count;
        uint64_t host_end = run.host_offset;
        for (uint32_t j = 0; j < run.count; ++j) {
            const auto words = host_words(run.first_length+j);
            host_end += 4ull*words;
            if (!words || host_end > UINT32_MAX) { map_header = nullptr; return false; }
        }
        if (host_end > UINTPTR_MAX-bound_host) { map_header=nullptr; return false; }
        hot_extents.push_back({run.host_offset,static_cast<uint32_t>(host_end)});
        auto& owner=owners[run.function];
        owner.begin=std::min(owner.begin,run.host_offset);
        owner.end=std::max(owner.end,static_cast<uint32_t>(host_end));
    }
    for (uint32_t i = 0; i < map_cold_count; ++i) {
        Location location;
        const auto item = cold_entry(i);
        if ((i && cold_entry(i-1).guest >= item.guest) || item.host_offset % 4 ||
            !locate(item.guest, &location, false) || item.host_offset > UINTPTR_MAX-bound_host) {
            map_header=nullptr; return false;
        }
        const uint64_t hot_begin=location.host-bound_host, hot_end=hot_begin+location.bytes;
        if (header->version < 4) {
            if (item.host_offset <= hot_begin || item.host_offset >= hot_end) {
                map_header=nullptr; return false;
            }
        } else {
            OutlinedColdEntry entry;
            std::memcpy(&entry,map_cold+i*sizeof(entry),sizeof(entry));
            if (entry.host_end % 4 || entry.host_offset >= entry.host_end ||
                entry.host_end > UINTPTR_MAX-bound_host || entry.host_offset <= hot_begin ||
                (entry.host_offset < hot_end && entry.host_end != hot_end)) {
                map_header=nullptr; return false;
            }
            // Inline legacy bodies are contained in their own PC span. An
            // outlined body must be disjoint from every hot span and cold PC.
            cold_extents.push_back({entry.host_offset,entry.host_end});
            if (entry.host_offset >= hot_end) hot_extents.push_back({entry.host_offset,entry.host_end});
            auto& owner=owners[location.function];
            owner.end=std::max(owner.end,entry.host_end);
        }
    }
    if (header->version >= 4) {
        const auto less=[](const Extent& a,const Extent& b) { return a.begin<b.begin; };
        const auto disjoint=[&](std::vector<Extent>& ranges) {
            std::sort(ranges.begin(),ranges.end(),less);
            for (size_t i=1;i<ranges.size();++i) if (ranges[i-1].end>ranges[i].begin) return false;
            return true;
        };
        // Bind one envelope per owner, including retained cold bodies. This
        // rejects extents or guards attributed across a function boundary.
        std::vector<Extent> active_owners;
        for (const auto& owner:owners) if (owner.end) active_owners.push_back(owner);
        if (!disjoint(hot_extents) || !disjoint(cold_extents) || !disjoint(active_owners)) {
            map_header=nullptr; return false;
        }
    }
    if (header->version >= 3) {
        uint32_t previous_guard=UINT32_MAX;
        uint32_t region_function=UINT32_MAX;
        ScopedColdEntry region_first{};
        for (uint32_t i = 0; i < map_cold_count; ++i) {
            const auto item = scoped_entry(i);
            Location member;
            if (item.guard_offset < 12 || item.guard_offset % 4 || item.guard_cold_offset % 4 ||
                item.guard_cold_offset <= item.guard_offset ||
                !locate(item.guest,&member,false)) { map_header=nullptr; return false; }
            if (item.guard_offset != previous_guard) {
                BoundGuard guard;
                if (item.host_offset != item.guard_cold_offset || !decode_guard(item,member,&guard)) {
                    map_header=nullptr; return false;
                }
                bound_guards.push_back(guard);
                previous_guard=item.guard_offset;
                region_function=member.function;
                region_first=item;
            }
            if (member.function != region_function || item.guard_cold_offset != region_first.guard_cold_offset) {
                map_header=nullptr; return false;
            }
        }
        std::sort(bound_guards.begin(),bound_guards.end(),[](const BoundGuard& a,const BoundGuard& b) {
            return a.offset<b.offset;
        });
        for (size_t i=1;i<bound_guards.size();++i) if (bound_guards[i-1].offset==bound_guards[i].offset) {
            map_header=nullptr; return false;
        }
    }
    // The map must describe this product: an entry instruction's code
    // follows its translated entry's frame setup (20 or 68 bytes for most).
    size_t covered = 0, framed = 0;
    for (size_t index = 0; index < entry_count; ++index) {
        Location location;
        if (entry_guests[index] & 1 || !locate(entry_guests[index], &location, false)) continue;
        const uintptr_t entry = host_base + entry_hosts[index];
        if (location.host < entry || location.host - entry > (1u << 20)) { map_header = nullptr; return false; }
        ++covered;
        if (location.host - entry == 20 || location.host - entry == 68) ++framed;
    }
    if (!covered || framed * 10 < covered * 9) map_header = nullptr;
    return map_header != nullptr;
}

mf_result_v1 sr_mod_patch_resolve(const char* library, uint64_t offset, const void* expected,
                                  const void* replacement, size_t size,
                                  modframework::GamePatchPlan* plan) {
    if (!map_header || !library || !expected || !replacement || !plan || !size ||
        offset > UINT32_MAX - bound_guest || size > UINT32_MAX - offset - bound_guest)
        return MF_ERROR_INVALID_ARGUMENT;
    std::lock_guard<std::mutex> lock(patch_mutex);
    const uint32_t site = bound_guest + static_cast<uint32_t>(offset);
    auto* window = static_cast<uint8_t*>(sr_rt_window_base());
    // The framework also verifies these bytes against the request.
    if (!window || !sr_rt_window_readable(site, static_cast<uint32_t>(size)))
        return MF_ERROR_NOT_FOUND;
    auto* stored = new StoredPlan;
    stored->guest_expected.assign(static_cast<const uint8_t*>(expected), static_cast<const uint8_t*>(expected) + size);
    stored->guest_replacement.assign(static_cast<const uint8_t*>(replacement), static_cast<const uint8_t*>(replacement) + size);
    Location first;
    const bool code = locate(site & ~3u, &first);
    if (in_thumb(site)) { delete stored; return fail("thumb-code", offset); }
    if (code) {
        if (site & 3 || size & 3) { delete stored; return fail("partial-instruction", offset); }
        if (sr_rt_guest_entry(site)) { delete stored; return fail("function-entry (use a hook)", offset); }
        Span span{site, nullptr, static_cast<uint32_t>(size / 4), first.function, {}};
        std::vector<uint32_t> words(span.count);
        std::memcpy(words.data(), replacement, size);
        span.words = words.data();
        span.literal.assign(span.count, false);
        Translator main{span};
        if (!main.run(0)) { const char* why = main.reason; delete stored; return fail(why, offset); }
        // Every patched instruction gets an island, so a branch into the
        // middle of the span runs the replacement from there.
        std::vector<std::vector<uint32_t>> islands{main.code.words};
        std::vector<uintptr_t> sites{first.host};
        for (uint32_t index = 1; index < span.count; ++index) {
            Location location;
            if (!locate(site + 4 * index, &location)) continue;
            Translator suffix{span};
            if (span.literal[index] || !suffix.run(index)) suffix.code.words = {0xd4200000u | 0x5350u << 5};  // brk
            islands.push_back(suffix.code.words);
            sites.push_back(location.host);
        }
        if (map_header->version >= 3) {
            for (uint32_t i=0; i<map_cold_count; ++i) {
                const auto entry=scoped_entry(i);
                if (entry.guest < site || entry.guest >= uint64_t{site}+size) continue;
                const uintptr_t guard=bound_host+entry.guard_offset;
                bool seen=false;
                for (auto value:stored->guard_sites) seen |= value==guard;
                if (seen) continue;
                const auto qualified=std::lower_bound(bound_guards.begin(),bound_guards.end(),entry.guard_offset,
                    [](const BoundGuard& value,uint32_t offset) { return value.offset<offset; });
                if (qualified==bound_guards.end() || qualified->offset!=entry.guard_offset) {
                    delete stored; return fail("region-guard-unbound",offset);
                }
                uint32_t prefix[3], tail=0;
                std::memcpy(prefix,reinterpret_cast<void*>(guard-12),sizeof(prefix));
                if (qualified->relaxed) std::memcpy(&tail,reinterpret_cast<void*>(guard+4),4);
                if ((prefix[0]&0x9f00001fu)!=0x9000000bu ||
                    (prefix[1]&0xffc003ffu)!=0xf940016bu || prefix[2]!=0xb940016bu ||
                    (qualified->relaxed && tail!=qualified->tail)) {
                    delete stored; return fail("region-guard-changed",offset);
                }
                const uint32_t branch=qualified->replacement;
                uint32_t current;
                std::memcpy(&current,reinterpret_cast<void*>(guard),4);
                if (current==branch) continue;
                const uint32_t expected=qualified->expected;
                if (current!=expected) { delete stored; return fail("region-guard-changed",offset); }
                stored->guard_sites.push_back(guard);
                stored->guard_expected.push_back(expected);
                stored->guard_replacement.push_back(branch);
            }
        }
        size_t total = 0;
        for (const auto& island : islands) total += island.size() * 4;
        uintptr_t low = sites[0], high = sites[0];
        for (uintptr_t value : sites) { low = value < low ? value : low; high = value > high ? value : high; }
        uint8_t* page = map_near(low, high, total);
        if (!page) { delete stored; return fail("no-island-memory", offset); }
        stored->expected.resize(sites.size());
        stored->replacement.resize(sites.size());
        size_t used = 0;
        for (size_t index = 0; index < islands.size(); ++index) {
            uint8_t* island = page + used;
            std::memcpy(island, islands[index].data(), islands[index].size() * 4);
            used += islands[index].size() * 4;
            std::memcpy(&stored->expected[index], reinterpret_cast<void*>(sites[index]), 4);
            const int64_t delta = (reinterpret_cast<intptr_t>(island) - static_cast<intptr_t>(sites[index])) / 4;
            stored->replacement[index] = 0x14000000u | (static_cast<uint32_t>(delta) & 0x03ffffffu);
        }
        __builtin___clear_cache(reinterpret_cast<char*>(page), reinterpret_cast<char*>(page + used));
        if (mprotect(page, (used + sysconf(_SC_PAGESIZE) - 1) & ~static_cast<size_t>(sysconf(_SC_PAGESIZE) - 1),
                     PROT_READ | PROT_EXEC)) {
            munmap(page, (total + sysconf(_SC_PAGESIZE) - 1) & ~static_cast<size_t>(sysconf(_SC_PAGESIZE) - 1));
            delete stored; return fail("island-protection", offset);
        }
        for (size_t index=0; index<stored->guard_sites.size(); ++index)
            stored->edits.push_back({reinterpret_cast<void*>(stored->guard_sites[index]),
                &stored->guard_expected[index], &stored->guard_replacement[index],4,PROT_READ|PROT_EXEC});
        for (size_t index = 0; index < sites.size(); ++index)
            stored->edits.push_back({reinterpret_cast<void*>(sites[index]), &stored->expected[index],
                                     &stored->replacement[index], 4, PROT_READ | PROT_EXEC});
        // Publish the cold-path policy in the same transaction as the code
        // edits. Later patches observe zero and do not claim the word again.
        if (map_header->version == 2 && sr_rt_region_cache_enabled != 0)
            stored->edits.push_back({&sr_rt_region_cache_enabled, &stored->region_expected,
                                     &stored->region_replacement, 4, PROT_READ | PROT_WRITE});
    }
    // Guest bytes: data patches, and self-reads of patched code.
    stored->edits.push_back({window + site, stored->guest_expected.data(), stored->guest_replacement.data(),
                             size, PROT_READ | PROT_WRITE});
    plan->edits = stored->edits.data();
    plan->count = stored->edits.size();
    return MF_OK;
}

extern "C" uint32_t sr_mod_patch_callout(sr_hook_function adapter) {
    if (!adapter) return 0;
    std::lock_guard<std::mutex> lock(callout_mutex);
    for (uint32_t index = 0; index < callout_count; ++index)
        if (callouts[index].function == reinterpret_cast<uintptr_t>(adapter)) return kTokenBase + 8 * index;
    if (callout_count == kTokenCount) return 0;
    callouts[callout_count] = {reinterpret_cast<uintptr_t>(adapter), 0,
                               reinterpret_cast<uintptr_t>(sr_rt_window_base())};
    return kTokenBase + 8 * callout_count++;
}

extern "C" uint32_t sr_mod_hook_guest_return(void) {
    sr_thread_context* context = sr_rt_thread_context_current();
    if (!context) return 0;
    for (auto* record = reinterpret_cast<const sr_shadow_record*>(context->shadow_stack_pointer);
         record; record = record->link)
        if (record->kind == SR_SHADOW_HOOK) {
            uint32_t value;
            std::memcpy(&value, reinterpret_cast<const uint8_t*>(record->host_sp) + 120, 4);
            return value;
        }
    return 0;
}
