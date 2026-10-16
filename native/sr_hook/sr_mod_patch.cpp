/* Byte patches on translated game code; see sr_mod_patch.h.

   The patched guest span is translated again from its replacement bytes,
   with the SR register contract (r0-r3 = w0-w3, r4-r11 = w19-w26,
   r12 = w9, sp = w27, lr = w10, window = x28, flags = NZCV). Every guest
   instruction keeps self-contained host code (the range optimizer never
   crosses a guest PC), so each instruction's host range can be entered and
   left at its first byte. Supported forms are the ones byte patches use:
   data processing, MOVW/MOVT, loads/stores, B/BL, hints and the literal
   `ldr pc` callout. Anything else rejects the patch. */
#include "sr_mod_patch.h"
#include "sr_runtime.h"
#include "modframework/runtime.h"
#include <android/log.h>
#include <sys/mman.h>
#include <unistd.h>
#include <cstring>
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
constexpr int64_t kBranchReach = (int64_t{128} << 20) - 4;
constexpr char kTag[] = "SR-M1P";

struct ThumbRange { uint32_t begin, end; };
const sr_mod_code_map_header* map_header;
const sr_mod_code_run* map_runs;
const uint8_t* map_lengths;
const sr_mod_code_long* map_longs;
const ThumbRange* map_thumb;
uint32_t map_thumb_count;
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

struct Location { uintptr_t host; uint32_t function; };

// Host code of the A32 instruction at guest image address `guest`.
bool locate(uint32_t guest, Location* out) {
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
    *out = {host, run.function};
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
    const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    const size_t size = (bytes + page - 1) & ~(page - 1);
    const uintptr_t origin = high & ~(uintptr_t)(page - 1);
    for (uintptr_t distance = page; distance < static_cast<uintptr_t>(kBranchReach); distance += 1u << 20) {
        for (int side = 0; side < 2; ++side) {
            const uintptr_t hint = side ? origin + distance : (low > distance ? (low & ~(uintptr_t)(page - 1)) - distance : 0);
            if (!hint) continue;
            void* mapped = mmap(reinterpret_cast<void*>(hint), size, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (mapped == MAP_FAILED) continue;
            const auto address = reinterpret_cast<uintptr_t>(mapped);
            if (static_cast<int64_t>(address + size - low) <= kBranchReach &&
                static_cast<int64_t>(high - address) <= kBranchReach)
                return static_cast<uint8_t*>(mapped);
            munmap(mapped, size);
        }
    }
    return nullptr;
}

struct StoredPlan {
    std::vector<modframework::GamePatchEdit> edits;
    std::vector<uint32_t> expected, replacement;
    std::vector<uint8_t> guest_expected, guest_replacement;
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
    if (!blob || bytes < sizeof(*header) || header->magic != kMapMagic || header->version != 1) return false;
    const size_t runs = header->run_count * sizeof(sr_mod_code_run);
    const size_t lengths = (header->length_count + 3) & ~size_t{3};
    const size_t longs = header->long_count * sizeof(sr_mod_code_long);
    const auto* base = static_cast<const uint8_t*>(blob) + sizeof(*header);
    const size_t thumb_bytes = bytes - sizeof(*header) - runs - lengths - longs;
    if (sizeof(*header) + runs + lengths + longs > bytes || thumb_bytes % sizeof(ThumbRange)) return false;
    map_header = header;
    map_runs = reinterpret_cast<const sr_mod_code_run*>(base);
    map_lengths = base + runs;
    map_longs = reinterpret_cast<const sr_mod_code_long*>(base + runs + lengths);
    map_thumb = reinterpret_cast<const ThumbRange*>(base + runs + lengths + longs);
    map_thumb_count = static_cast<uint32_t>(thumb_bytes / sizeof(ThumbRange));
    bound_host = host_base;
    bound_guest = guest_base;
    // The map must describe this product: an entry instruction's code
    // follows its translated entry's frame setup (20 or 68 bytes for most).
    size_t covered = 0, framed = 0;
    for (size_t index = 0; index < entry_count; ++index) {
        Location location;
        if (entry_guests[index] & 1 || !locate(entry_guests[index], &location)) continue;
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
            delete stored; return fail("island-protection", offset);
        }
        for (size_t index = 0; index < sites.size(); ++index)
            stored->edits.push_back({reinterpret_cast<void*>(sites[index]), &stored->expected[index],
                                     &stored->replacement[index], 4, PROT_READ | PROT_EXEC});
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
