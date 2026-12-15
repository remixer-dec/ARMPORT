/* Byte patches on translated game code; see sr_mod_patch.h.

   The patched guest span is translated again from its replacement bytes,
   with the SR register contract (r0-r3 = w0-w3, r4-r11 = w19-w26,
   r12 = w9, sp = w27, lr = w10, window = x28, flags = NZCV). SRCM v1
   enters independent PC bodies directly. SRCM v2 enters retained independent
   cold bodies and disables shared-state regions in the patch transaction.
   SRCM v3 and later redirect only affected region-entry guards to cold code.
   In v5, this is a single NOP replaced with B to the entry's cold body.
   Supported forms are the ones byte patches use:
   data processing, MOVW/MOVT, loads/stores, VLDR/VSTR, B/BL, hints and the
   literal `ldr pc` callout. Anything else rejects the patch. VFP homes follow
   the bound image's layout (sr_vfp_layout.h). */
#include "sr_mod_patch.h"
#include "sr_near_memory.h"
#include "sr_runtime.h"
#include "sr_vfp_layout.h"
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
extern "C" uint32_t sr_rt_guest_vfp_layout(uint32_t guest);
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
struct ReentryEntry { uint32_t guest, first, count; };
struct ReentryRecipe { uint32_t head, value, extra; };
enum ReentryKind : uint8_t { kAddress = 1, kAddress32, kWord, kConstant, kLane, kGpr };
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
const ReentryEntry* map_reentry;
const ReentryRecipe* map_recipes;
uint32_t map_reentry_count;
uintptr_t bound_host;
uint32_t bound_guest;
uint32_t bound_vfp_layout;

struct VfpHome { unsigned vector, lane; };
// Guest s(n): lane n%4 of v(n/4), except that the scalar-lanes layout keeps
// s9-s11 and s13-s15 in lane 0 of v8-v13.
VfpHome single_home(unsigned number) {
    static const uint8_t moved[8] = {0, 8, 9, 10, 0, 11, 12, 13};
    if (bound_vfp_layout == SR_VFP_LAYOUT_SCALAR_LANES && number >= 8 && number < 16 &&
        number % 4) return {moved[number - 8], 0};
    return {number / 4, number % 4};
}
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

bool legacy_guard_prefix(uintptr_t start) {
    uint32_t prefix[3];
    std::memcpy(prefix, reinterpret_cast<void*>(start), sizeof(prefix));
    return (prefix[0]&0x9f00001fu)==0x9000000bu &&
        (prefix[1]&0xffc003ffu)==0xf940016bu && prefix[2]==0xb940016bu;
}

bool decode_guard(const ScopedColdEntry& item, const Location& first, BoundGuard* out) {
    const bool single_word = map_header->version >= 5;
    const uint32_t prefix_bytes = single_word ? 0 : 12;
    if (item.guard_offset != first.host-bound_host+prefix_bytes ||
        first.bytes < prefix_bytes+4) return false;
    uint32_t current, direct, replacement;
    std::memcpy(&current, reinterpret_cast<void*>(bound_host+item.guard_offset), 4);
    if (!branch_word(item.guard_offset,item.guard_cold_offset,26,0x14000000u,&replacement)) return false;
    if (single_word) {
        if (current != 0xd503201fu) return false;  // A64 NOP
        *out = {item.guard_offset,current,replacement,false,0};
        return true;
    }
    if (!legacy_guard_prefix(first.host)) return false;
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

const sr_mod_code_run* run_at(uint32_t guest) {
    if (!map_header) return nullptr;
    size_t low = 0, high = map_header->run_count;
    while (low < high) {
        const size_t middle = low + (high - low) / 2;
        if (map_runs[middle].guest <= guest) low = middle + 1;
        else high = middle;
    }
    if (!low) return nullptr;
    const sr_mod_code_run& run = map_runs[low - 1];
    const uint32_t delta = guest - run.guest;
    return !(delta & 3) && delta / 4 < run.count ? &run : nullptr;
}

uint32_t cold_at(uint32_t guest) {
    uint32_t first = 0, last = map_cold_count;
    while (first < last) {
        const uint32_t middle = first + (last - first) / 2;
        if (cold_entry(middle).guest < guest) first = middle + 1;
        else last = middle;
    }
    return first < map_cold_count && cold_entry(first).guest == guest ? first : map_cold_count;
}

// Host code of the A32 instruction at guest image address `guest`.
bool locate(uint32_t guest, Location* out, bool cold = true) {
    const auto* found = run_at(guest);
    if (!found) return false;
    const auto& run = *found;
    const uint32_t delta = guest - run.guest;
    uintptr_t host = bound_host + run.host_offset;
    for (uint32_t index = 0; index < delta / 4; ++index) host += 4u * host_words(run.first_length + index);
    uint32_t bytes = 4u * host_words(run.first_length + delta/4);
    const uint32_t index = cold ? cold_at(guest) : map_cold_count;
    if (index < map_cold_count) {
        host = bound_host + cold_entry(index).host_offset;
        if (map_header->version >= 4) {
            OutlinedColdEntry entry;
            std::memcpy(&entry, map_cold + index * sizeof(entry), sizeof(entry));
            bytes=entry.host_end-entry.host_offset;
        }
    }
    *out = {host, run.function, bytes};
    return true;
}

// ---- Source facts (SRCF) ---------------------------------------------------
constexpr uint32_t kFactsMagic = 0x46435253;  // "SRCF"
constexpr uint32_t kHostStateDefiner = 0x8000;  // relied-out bit: host cache set here
struct FactPair { uint32_t guest, relied; };
const uint8_t* fact_flags;
bool facts_valid = true;
uint32_t fact_flag_count;
const FactPair* fact_pairs;
uint32_t fact_pair_count;
const uint32_t* folded_words;
uint32_t folded_count;

// NZCV facts: live-in << 4 | live-out, 0xff when unknown (all live).
uint8_t flag_facts(uint32_t guest) {
    if (!fact_flags || !map_header) return 0xff;
    size_t low = 0, high = map_header->run_count;
    while (low < high) {
        const size_t middle = low + (high - low) / 2;
        if (map_runs[middle].guest <= guest) low = middle + 1;
        else high = middle;
    }
    if (!low) return 0xff;
    const sr_mod_code_run& run = map_runs[low - 1];
    const uint32_t delta = guest - run.guest;
    if (delta & 3 || delta / 4 >= run.count) return 0xff;
    const uint32_t index = run.first_length + delta / 4;
    return index < fact_flag_count ? fact_flags[index] : 0xff;
}

uint32_t relied_facts(uint32_t guest) {
    size_t low = 0, high = fact_pair_count;
    while (low < high) {
        const size_t middle = low + (high - low) / 2;
        if (fact_pairs[middle].guest < guest) low = middle + 1;
        else high = middle;
    }
    return low < fact_pair_count && fact_pairs[low].guest == guest ? fact_pairs[low].relied : 0;
}

bool folds_overlap(uint32_t begin, uint64_t end) {
    size_t low = 0, high = folded_count;
    const uint32_t first = begin & ~3u;
    while (low < high) {
        const size_t middle = low + (high - low) / 2;
        if (folded_words[middle] < first) low = middle + 1;
        else high = middle;
    }
    return low < folded_count && folded_words[low] < end;
}

// Flags, registers and edges of one A32 word. `known` is false for forms
// this layer does not model; callers then assume every effect.
struct Effects {
    unsigned reads = 0, kills = 0, clobbers = 0;
    uint32_t writes = 0;
    bool known = true, falls = true;
    uint32_t target = 0;
    bool branches = false;
};

Effects effects(uint32_t word, uint32_t pc) {
    static const unsigned condition_reads[14] = {4, 4, 2, 2, 8, 8, 1, 1, 6, 6, 9, 9, 13, 13};
    Effects out;
    const uint32_t cond = word >> 28;
    if (cond == 15) { out.known = false; return out; }
    const bool always = cond == 14;
    if (!always) out.reads = condition_reads[cond];
    const unsigned rn = (word >> 16) & 15, rd = (word >> 12) & 15;
    const bool load = word & (1u << 20);
    if ((word & 0x0fffff00) == 0x0320f000) return out;                                   // hints
    if ((word & 0x0ff00000) == 0x03000000 || (word & 0x0ff00000) == 0x03400000) {        // movw/movt
        if (rd == 15) out.known = false;
        out.writes = 1u << rd;
        return out;
    }
    if ((word & 0x0e000000) == 0x0a000000) {                                              // b/bl
        const int32_t offset = static_cast<int32_t>(word << 8) >> 6;
        if (word & (1u << 24)) {
            out.writes = 0x500f;  // AAPCS: r0-r3, r12 and lr; flags belong to the callee
            out.clobbers = 15;
            return out;
        }
        out.branches = true;
        out.target = pc + 8 + static_cast<uint32_t>(offset);
        out.falls = !always;
        return out;
    }
    if ((word & 0x0e000000) == 0x08000000) {                                              // ldm/stm
        if (load && (word & 0x8000)) out.known = false;
        if (load) out.writes = word & 0x7fff;
        if (word & (1u << 21)) out.writes |= 1u << rn;
        return out;
    }
    const bool pre = word & (1u << 24), writeback = !pre || (word & (1u << 21));
    if ((word & 0x0e000090) == 0x00000090 && (word & 0x60)) {                            // halfword
        const unsigned kind = (word >> 5) & 3;
        if (!load && kind != 1) out.known = false;                                        // ldrd/strd
        if (load) out.writes = 1u << rd;
        if (writeback) out.writes |= 1u << rn;
        if (rd == 15) out.known = false;
        return out;
    }
    if ((word & 0x0c000000) == 0x04000000) {                                              // ldr/str
        if ((word & (1u << 25)) && (word & 0x10)) { out.known = false; return out; }
        if ((word & (1u << 25)) && ((word >> 5) & 3) == 3 && !((word >> 7) & 31)) out.reads |= 2;
        if (load) out.writes = 1u << rd;
        if (writeback) out.writes |= 1u << rn;
        if (load && rd == 15) out.known = false;
        return out;
    }
    if ((word & 0x0c000000) == 0 && !((word & 0x02000090) == 0x90)) {                    // data processing
        const unsigned opcode = (word >> 21) & 15;
        const bool flags = word & (1u << 20), immediate = word & (1u << 25);
        if (opcode >= 8 && opcode <= 11 && !flags) { out.known = false; return out; }
        if (!immediate && (word & 0x10) && (word & 0x80)) { out.known = false; return out; }
        if (rd == 15 && !(opcode >= 8 && opcode <= 11)) { out.known = false; return out; }
        const unsigned type = (word >> 5) & 3, amount = (word >> 7) & 31;
        if (opcode >= 5 && opcode <= 7) out.reads |= 2;
        if (!immediate && !(word & 0x10) && type == 3 && !amount) out.reads |= 2;       // rrx
        if (flags && always) {
            const bool logical = opcode <= 1 || opcode == 8 || opcode == 9 || opcode >= 12;
            bool carry = !logical;
            if (logical)
                carry = immediate ? ((word >> 8) & 15) != 0 : !(word & 0x10) && (amount || type);
            out.kills = logical ? (12u | (carry ? 2u : 0u)) : 15u;
        }
        if (!(opcode >= 8 && opcode <= 11)) out.writes = 1u << rd;
        return out;
    }
    if ((word & 0x0fbf0fd0) == 0x0eb00a40 ||
        (word & 0x0fb00ff0) == 0x0eb00a00) return out;                                  // vmov.f32
    if ((word & 0x0f200e00) == 0x0d000a00) return out;                                   // vldr/vstr: no core register
    out.known = false;
    return out;
}

// Original direct edges and callable entries are frozen before mods patch the
// source window. New planned edges are retained conservatively even if their
// transaction later fails. This index is built once, never by rescanning the
// library for each patch or by assuming the middle of a span is unreachable.
struct SourceEdge { uint32_t target, from; };
std::vector<SourceEdge> source_edges;
std::vector<uint32_t> source_entries, uncertain_functions;
struct SourceControl { uint32_t pc; std::vector<uint32_t> targets; };
std::vector<SourceControl> source_controls;
std::vector<uint32_t> control_words;

bool control_overlap(uint32_t begin, uint64_t end) {
    auto i=std::lower_bound(control_words.begin(),control_words.end(),begin&~3u);
    return i!=control_words.end() && *i<end;
}
struct EntryNeed { uint32_t guest; unsigned flags; };
std::vector<EntryNeed> patched_needs;

unsigned live_in(uint32_t pc) {
    const uint8_t facts = flag_facts(pc);
    return facts == 0xff ? 15u : facts >> 4;
}

bool source_word(uint32_t pc, uint32_t* word) {
    auto* window = static_cast<const uint8_t*>(sr_rt_window_base());
    if (!window || !sr_rt_window_readable(pc, 4)) return false;
    std::memcpy(word, window + pc, 4);
    return true;
}

void index_source_edges(const uint32_t* entries, size_t count) {
    source_edges.clear(); patched_needs.clear(); uncertain_functions.clear();
    source_entries.assign(entries, entries + count);
    std::sort(source_entries.begin(), source_entries.end());
    for (uint32_t r = 0; r < map_header->run_count; ++r) {
        const auto& run = map_runs[r];
        for (uint32_t i = 0; i < run.count; ++i) {
            const uint32_t pc = run.guest + 4 * i;
            uint32_t word;
            if (!source_word(pc, &word)) { uncertain_functions.push_back(run.function); break; }
            if ((word & 0x0e000000) == 0x0a000000) {
                const int32_t offset = static_cast<int32_t>(word << 8) >> 6;
                // BLX immediate uses H and changes ISA; it is still an entry.
                const uint32_t target = pc + 8 + static_cast<uint32_t>(offset) +
                    ((word & 0xfe000000) == 0xfa000000 ? ((word >> 23) & 2) : 0);
                source_edges.push_back({target, pc});
                continue;
            }
            auto control=std::lower_bound(source_controls.begin(),source_controls.end(),pc,
                [](const auto& item,uint32_t at) { return item.pc<at; });
            if (control!=source_controls.end() && control->pc==pc) {
                for (uint32_t target:control->targets) source_edges.push_back({target,pc});
                continue;
            }
            if ((word & 0x0ffffff0) == 0x012fff30) continue; // indirect call, callable-entry contract
            if ((word & 0x0ffffff0) == 0x012fff10) {
                if ((word & 15) != 14) uncertain_functions.push_back(run.function);
                continue;
            }
            // Ordinary returns cannot enter an interior PC. Other indirect
            // PC writes require a richer target proof; seed every PC there.
            const bool block_pc = (word & 0x0e108000) == 0x08108000;
            const bool load_pc = (word & 0x0c10f000) == 0x0410f000;
            const bool alu_pc = (word & 0x0c00f000) == 0x0000f000 &&
                !(((word >> 21) & 15) >= 8 && ((word >> 21) & 15) <= 11);
            const bool stack_return = (block_pc && ((word >> 16) & 15) == 13) ||
                (load_pc && ((word >> 16) & 15) == 13);
            const bool mov_return = (word & 0x0fffffff) == 0x01a0f00e;
            if ((block_pc || load_pc || alu_pc) && !stack_return && !mov_return)
                uncertain_functions.push_back(run.function);
        }
    }
    std::sort(source_edges.begin(), source_edges.end(), [](auto a, auto b) {
        return a.target < b.target || (a.target == b.target && a.from < b.from);
    });
    std::sort(uncertain_functions.begin(), uncertain_functions.end());
    uncertain_functions.erase(std::unique(uncertain_functions.begin(), uncertain_functions.end()),
                              uncertain_functions.end());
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

struct RecipeFields {
    unsigned kind, dest, source, width;
    explicit RecipeFields(uint32_t head)
        : kind(head & 255), dest((head >> 8) & 255), source((head >> 16) & 255),
          width(head >> 24) {}
};

int recipe_destination(const ReentryRecipe& recipe) {
    const auto [kind, dest, source, width] = RecipeFields(recipe.head);
    const bool integer = (dest >= 4 && dest <= 8) || dest == 11 || dest == 13 || dest == 14;
    const bool guest = source <= 3 || source == 9 || source == 10 || (source >= 19 && source <= 27);
    const bool fp = dest >= 16 && dest <= 31 && (width == 32 || width == 64);
    switch (kind) {
    case kAddress: case kAddress32: case kWord:
        if (integer && guest && !width && !recipe.extra &&
            (recipe.value <= 4095 || recipe.value >= UINT32_MAX - 4094)) return dest;
        break;
    case kConstant:
        if (integer && !source && (width == 64 || (width == 32 && !recipe.extra))) return dest;
        break;
    case kLane:
        if (fp && source < 16 && recipe.value < 128 / width && !recipe.extra) return dest + 32;
        break;
    case kGpr:
        if (fp && guest && !recipe.value && !recipe.extra) return dest + 32;
        break;
    }
    return -1;
}

bool validate_reentry(uint32_t recipe_count) {
    const bool shared = map_header->version >= 7;
    std::vector<uint32_t> slices(shared ? recipe_count : 0);
    uint32_t cursor = 0;
    for (uint32_t index = 0; index < map_reentry_count; ++index) {
        const auto& entry = map_reentry[index];
        if ((index && entry.guest <= map_reentry[index - 1].guest) ||
            !run_at(entry.guest) || cold_at(entry.guest) != map_cold_count ||
            entry.first > recipe_count || entry.count > recipe_count - entry.first ||
            (shared && !entry.count)) return false;
        if (shared && entry.first < cursor && slices[entry.first] == entry.count) continue;
        if (entry.first != cursor) return false;
        if (shared) slices[cursor] = entry.count;
        int previous = -1;
        for (uint32_t end = cursor + entry.count; cursor < end; ++cursor) {
            const int destination = recipe_destination(map_recipes[cursor]);
            if (destination <= previous) return false;
            previous = destination;
        }
    }
    return cursor == recipe_count;
}

void reenter(uint32_t guest, Code& code) {
    uint32_t first = 0, last = map_reentry_count;
    while (first < last) {
        const uint32_t mid = first + (last - first) / 2;
        if (map_reentry[mid].guest < guest) first = mid + 1;
        else last = mid;
    }
    if (first == map_reentry_count || map_reentry[first].guest != guest) return;
    const auto& entry = map_reentry[first];
    for (uint32_t i = entry.first; i < entry.first + entry.count; ++i) {
        const auto& recipe = map_recipes[i];
        const RecipeFields f(recipe.head);
        const bool subtract = recipe.value > INT32_MAX;
        const uint32_t amount = subtract ? 0u - recipe.value : recipe.value;
        const uint32_t add = subtract ? 0x51000000u : 0x11000000u;
        const uint32_t window = 0x8b204000u | 28u << 5 | f.dest;
        switch (f.kind) {
        case kAddress:
            code.put(window | f.source << 16);
            if (amount) code.put(add | 0x80000000u | amount << 10 | f.dest << 5 | f.dest);
            break;
        case kAddress32:
        case kWord:
            if (amount) code.put(add | amount << 10 | f.source << 5 | f.dest);
            else if (f.kind == kWord) code.mov(f.dest, f.source);
            if (f.kind == kAddress32) code.put(window | (amount ? f.dest : f.source) << 16);
            break;
        case kConstant: {
            const uint64_t value = uint64_t{recipe.extra} << 32 | recipe.value;
            bool emitted = false;
            for (unsigned part = 0; part < f.width / 16; ++part) {
                const auto bits = static_cast<uint32_t>(value >> (16 * part)) & 0xffff;
                if (!bits && (value || emitted)) continue;
                const uint32_t op = emitted ? 0x72800000u : 0x52800000u;
                code.put(op | (f.width == 64 ? 0x80000000u : 0u) | part << 21 | bits << 5 | f.dest);
                emitted = true;
            }
            break;
        }
        case kLane: {
            const unsigned size = f.width / 8;
            code.put(0x5e000400u | (2 * recipe.value + 1) * size << 16 | f.source << 5 | f.dest);
            break;
        }
        case kGpr:
            code.put((f.width == 32 ? 0x1e270000u : 0x9e670000u) | f.source << 5 | f.dest);
            break;
        }
    }
}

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
    std::vector<int64_t> call_return; // only populated by validated call lowering
    std::vector<bool> island_valid; // independently lowered entry at each word
    uint32_t retain_from = 0;      // byte-identical suffix keeps accepted host code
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

    // VLDR/VSTR, as the translator lowers them: ARM32 s(n) is lane n%4 of
    // v(n/4), d(n) lane n%2 of v(n/2), moved by the layout (single_home).
    // Both widths need word alignment.
    Step vfp_transfer(uint32_t word, uint32_t pc) {
        const bool up = word & (1u << 23), load = word & (1u << 20), wide = word & (1u << 8);
        const unsigned vd = (word >> 12) & 15, d = (word >> 22) & 1;
        const unsigned number = wide ? (d << 4 | vd) : (vd << 1 | d);
        const unsigned lanes = wide ? 2 : 4, lane = number % lanes;
        const bool scalar_lanes = bound_vfp_layout == SR_VFP_LAYOUT_SCALAR_LANES;
        if (scalar_lanes && wide && number >= 16) return reject("vfp-layout-unrepresented");
        // d4-d7 are two separate single homes; VLDR.64 is two word accesses.
        const bool split = scalar_lanes && wide && number >= 4 && number < 8;
        const unsigned base = read((word >> 16) & 15, pc, 16);
        code.mov32(17, (word & 0xff) * 4);
        code.shifted(up ? kAdd : kSub, 16, base, 17);
        code.put(0x8b204000u | 16u << 16 | 28u << 5 | 12u);  // add x12, x28, w16, uxtw
        code.put(0x92400591u);                               // and x17, x12, #3
        code.put(0xb4000071u);                               // cbz x17, +12
        code.put(0xd4200000u | 32800u << 5);                 // the runtime's alignment BRK
        code.put(pc);
        // LD1/ST1 (single lane) {v.s|d}[lane], [x12]; sibling lanes keep.
        const auto single = [&](VfpHome home, unsigned address) {
            code.put((load ? 0x0d408000u : 0x0d008000u) |
                     (home.lane >> 1) << 30 | (home.lane & 1) << 12 | address << 5 | home.vector);
        };
        if (split) {
            single(single_home(2 * number), 12);
            code.put(0x91001191u);                           // add x17, x12, #4
            single(single_home(2 * number + 1), 17);
        } else if (!wide) {
            single(single_home(number), 12);
        } else {
            code.put((load ? 0x0d408000u : 0x0d008000u) | 0x400u |
                     lane << 30 | 12u << 5 | number / lanes);
        }
        return Step::kNext;
    }

    Step vfp_move(uint32_t word) {
        const VfpHome dest = single_home(((word >> 12) & 15) * 2 + ((word >> 22) & 1));
        if ((word & 0x0fbf0fd0) == 0x0eb00a40) {
            const VfpHome source = single_home((word & 15) * 2 + ((word >> 5) & 1));
            code.put(0x0e003c00u | (source.lane * 8 + 4) << 16 | source.vector << 5 | 16u);
        } else {
            const unsigned imm = ((word >> 16) & 15) * 16 + (word & 15);
            const uint32_t value = (imm & 0x80) << 24 | ((~imm & 0x40) << 24) |
                ((imm & 0x40) ? 0x3e000000u : 0) | (imm & 0x3f) << 19;
            code.mov32(16, value);
        }
        code.put(0x4e001c00u | (dest.lane * 8 + 4) << 16 | 16u << 5 | dest.vector);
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
        if (lr <= pc || (lr & 3) || lr == literal) return reject("pc-load-return");
        const_cast<Span&>(span).literal[(literal - span.site) / 4] = true;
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
        const_cast<Span&>(span).call_return[index] = lr;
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
        reenter(target, code);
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
        else if ((word & 0x0fbf0fd0) == 0x0eb00a40 ||
                 (word & 0x0fb00ff0) == 0x0eb00a00) step = vfp_move(word);
        else if ((word & 0x0f200e00) == 0x0d000a00) step = vfp_transfer(word, pc);          // vldr/vstr
        else return reject("instruction-form");
        if (step == Step::kReject) return step;
        if (cond != 14) {
            if (effects(word, pc).writes & (1u << 14)) lr = -1;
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
        while (index < span.retain_from) {
            const uint32_t pc = span.site + 4 * index;
            const Step step = one(span.words[index], pc, index);
            if (step == Step::kReject) return false;
            if (step == Step::kEnd) return true;
            if (step == Step::kContinue) {
                if (resume > pc && resume < span.site + 4 * span.count) {
                    // Continuations inside the island use independent templates.
                    index = (resume - span.site) / 4;
                    if ((resume - span.site) & 3) { reason = "unaligned-return"; return false; }
                    continue;
                }
                break;
            }
            ++index;
        }
        const uint32_t next = index >= span.retain_from ? span.site + 4 * index : resume;
        Location location;
        if (!locate(next, &location) || location.function != span.function) {
            reason = "resume-target";
            return false;
        }
        reenter(next, code);
        code.jump(location.host);
        return true;
    }
};

// Validate the complete replacement graph after code/literal classification.
// Availability is intersected at joins and at every independently reachable
// interior entry. Arithmetic definitions add flags; ABI call clobbers do not.
// Literal data is excluded only after a supported call has proved its use.
const char* validate_span(const Span& span, const uint32_t* original) {
    const uint64_t end = uint64_t{span.site} + 4ull * span.count;
    auto inside = [&](uint32_t pc) { return pc >= span.site && pc < end && !((pc-span.site)&3); };
    std::vector<Effects> after(span.count), before(span.count);
    std::vector<bool> external(span.count, false), reached(span.count, false);
    std::vector<unsigned> available(span.count, 15u), need(span.count, 0u);
    std::vector<int64_t> lr(span.count, -1);
    external[0] = true;
    const bool uncertain = std::binary_search(uncertain_functions.begin(), uncertain_functions.end(), span.function);
    for (uint32_t i=0; i<span.count; ++i) {
        const uint32_t pc = span.site + 4*i;
        external[i] = external[i] || uncertain || std::binary_search(source_entries.begin(), source_entries.end(), pc);
        auto edge=std::lower_bound(source_edges.begin(), source_edges.end(), pc,
            [](auto e, uint32_t target) { return e.target < target; });
        for (; edge!=source_edges.end() && edge->target==pc; ++edge)
            if (!inside(edge->from)) external[i]=true;
        if (span.literal[i]) {
            if (external[i]) return "literal-entry";
            continue;
        }
        if (external[i] && !span.island_valid[i]) return "patch-entry-lowering";
        before[i]=effects(original[i], pc);
        after[i]=effects(span.words[i], pc);
        if (span.call_return[i]>=0) {
            // load_pc validated target/token, literal and forward continuation.
            after[i]=Effects{};
            after[i].writes=0x500f; after[i].clobbers=15;
            after[i].falls=false; after[i].branches=true;
            after[i].target=static_cast<uint32_t>(span.call_return[i]);
        }
        if (!after[i].known) return "patch-effects-unknown";
        if (!before[i].known) { before[i].writes=0x7fff; before[i].kills=15; }
        const uint32_t relied=relied_facts(pc);
        if (relied & kHostStateDefiner) return "rewrite-definer";
        if (i < span.retain_from && ((relied & 0x7fff) & (before[i].writes | after[i].writes)))
            return "folded-register";
        // No new host lowering is emitted for the identical suffix. Enter
        // it only at a boundary with no outstanding folded-register inputs;
        // its original native definitions then retain their source proofs.
        if (i == span.retain_from && (relied >> 16)) return "folded-register";
        if (external[i]) { available[i]=live_in(pc); reached[i]=true; }
    }
    auto target_need = [&](uint32_t pc) {
        unsigned value=live_in(pc);
        for (auto item:patched_needs) if (item.guest==pc) value |= item.flags;
        return value;
    };
    // A monotone worklist: each bit can be removed only once per PC. LR can
    // only change from a proved constant to unknown at a join.
    std::vector<uint32_t> work;
    for (uint32_t i=0; i<span.count; ++i) if (reached[i]) work.push_back(i);
    for (size_t cursor=0; cursor<work.size(); ++cursor) {
        const uint32_t i=work[cursor], pc=span.site+4*i;
        if (span.literal[i]) return "literal-entry";
        const auto& e=after[i];
        if (e.reads & ~available[i]) return "flag-liveness";
        if (span.call_return[i]>=0 && lr[i]!=span.call_return[i]) return "callout-return-flow";
        const unsigned provided=(available[i] & ~e.clobbers) | e.kills;
        int64_t next_lr=lr[i];
        if (e.writes & (1u<<14)) {
            next_lr=-1;
            const uint32_t word=span.words[i];
            if ((word>>28)==14 && (word & 0x0e000000)==0x02000000 && !(word & (1u<<20)) &&
                ((word>>12)&15)==14) {
                const uint32_t value=rotate(word&0xff,((word>>8)&15)*2);
                const unsigned opcode=(word>>21)&15;
                if (opcode==13) next_lr=value;
                if (((word>>16)&15)==15 && opcode==4) next_lr=uint32_t(pc+8+value);
                if (((word>>16)&15)==15 && opcode==2) next_lr=uint32_t(pc+8-value);
            }
        }
        uint32_t targets[2]; unsigned count=0;
        if (e.falls) targets[count++]=pc+4;
        if (e.branches) targets[count++]=e.target;
        for (unsigned n=0;n<count;++n) {
            const uint32_t target=targets[n];
            if (inside(target)) {
                const uint32_t j=(target-span.site)/4;
                if (span.literal[j]) return "literal-entry";
                if (i<span.retain_from && j>=span.retain_from && (relied_facts(target)>>16))
                    return "folded-register";
                if (e.branches && target==e.target && !span.island_valid[j])
                    return "patch-entry-lowering";
                const unsigned merged=reached[j] ? available[j]&provided : provided;
                const int64_t merged_lr=reached[j] && lr[j]!=next_lr ? -1 : next_lr;
                if (!reached[j] || merged!=available[j] || merged_lr!=lr[j]) {
                    available[j]=merged; lr[j]=merged_lr; reached[j]=true; work.push_back(j);
                }
            } else {
                if (target_need(target) & ~provided) return "flag-liveness";
                const bool old_edge=(before[i].falls && target==pc+4) ||
                    (before[i].branches && target==before[i].target);
                if (!old_edge && control_overlap(target,uint64_t{target}+1))
                    return "source-control-entry";
                if (!old_edge && (relied_facts(target)>>16)) return "folded-register";
            }
        }
    }
    // Remember replacement entry requirements for later patches adding an
    // incoming edge. Publication is conservative even if apply later fails.
    bool changed=true;
    while (changed) {
        changed=false;
        for (uint32_t i=span.count;i-- >0;) {
            if (span.literal[i]) continue;
            const auto& e=after[i]; const uint32_t pc=span.site+4*i;
            unsigned successor=0;
            if (e.falls) successor |= inside(pc+4) ? need[i+1] : target_need(pc+4);
            if (e.branches) successor |= inside(e.target) ? need[(e.target-span.site)/4] : target_need(e.target);
            const unsigned value=e.reads | (successor & ~e.kills);
            if (value!=need[i]) { need[i]=value; changed=true; }
        }
    }
    for (uint32_t i=0;i<span.count;++i) if (!span.literal[i]) {
        patched_needs.push_back({span.site+4*i, need[i]});
        if (after[i].branches) source_edges.push_back({after[i].target, span.site+4*i});
    }
    std::sort(source_edges.begin(), source_edges.end(), [](auto a, auto b) {
        return a.target < b.target || (a.target==b.target && a.from<b.from);
    });
    return nullptr;
}

// One fresh page per patch within B reach of every site: islands are never
// rewritten while another thread may execute them. Late in a large session
// no free page may be left in reach (Engine Parity's script-feature rewrites
// were rejected 3.5 minutes into a 3 GiB Perisno session), so bind reserves
// a range in reach of all translated code, taken from only then.
constexpr size_t kIslandReserveBytes = size_t{4} << 20;
sr_near_reserve island_reserve{};

uint8_t* map_near(uintptr_t low, uintptr_t high, size_t bytes) {
    if (uint8_t* page = sr_map_near(low, high, bytes)) return page;
    return sr_near_take(&island_reserve, low, high, bytes, sr_near_page());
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
    fact_flags = nullptr; fact_pairs = nullptr; folded_words = nullptr;
    fact_flag_count = fact_pair_count = folded_count = 0;
    facts_valid = true;
    source_controls.clear(); control_words.clear();
    map_cold = nullptr;
    map_cold_count = 0;
    map_reentry = nullptr; map_recipes = nullptr;
    map_reentry_count = 0;
    bound_guards.clear();
    if (!blob || bytes < sizeof(*header) || header->magic != kMapMagic ||
        header->version < 1 || header->version > 7) return false;
    // Patch islands lower VFP accesses themselves, in the image's layout.
    bound_vfp_layout = sr_rt_guest_vfp_layout(guest_base);
    if (bound_vfp_layout > SR_VFP_LAYOUT_SCALAR_LANES) return false;
    const size_t counts_bytes = header->version >= 6 ? 16 : header->version >= 2 ? 8 : 0;
    const size_t header_bytes = sizeof(*header) + counts_bytes;
    if (bytes < header_bytes) return false;
    const size_t runs = header->run_count * sizeof(sr_mod_code_run);
    const size_t lengths = (size_t{header->length_count} + 3) & ~size_t{3};
    const size_t longs = header->long_count * sizeof(sr_mod_code_long);
    const auto* base = static_cast<const uint8_t*>(blob) + header_bytes;
    if (header_bytes + runs + lengths + longs > bytes) return false;
    size_t thumb_bytes = bytes - header_bytes - runs - lengths - longs;
    uint32_t cold_count = 0, recipe_count = 0;
    size_t cold_bytes = 0;
    if (header->version >= 2) {
        uint32_t counts[4]{};
        std::memcpy(counts, static_cast<const uint8_t*>(blob) + sizeof(*header), counts_bytes);
        const size_t cold_width = header->version >= 4 ? sizeof(OutlinedColdEntry) :
            header->version == 3 ? sizeof(ScopedColdEntry) : sizeof(ColdEntry);
        cold_bytes = size_t{counts[1]} * cold_width;
        if ((header->version >= 6 && (!counts[2] || counts[3] % 3)) ||
            size_t{counts[0]} * sizeof(ThumbRange) + cold_bytes +
                size_t{counts[2]} * sizeof(ReentryEntry) + size_t{counts[3]} * 4 != thumb_bytes)
            return false;
        thumb_bytes = size_t{counts[0]} * sizeof(ThumbRange);
        cold_count = counts[1];
        map_reentry_count = counts[2];
        recipe_count = counts[3] / 3;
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
    map_reentry = reinterpret_cast<const ReentryEntry*>(map_cold + cold_bytes);
    map_recipes = reinterpret_cast<const ReentryRecipe*>(
        map_cold + cold_bytes + size_t{map_reentry_count} * sizeof(ReentryEntry));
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
    uint64_t previous_guest_end = 0, code_end = 0;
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
        code_end = std::max(code_end, host_end);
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
            code_end = std::max<uint64_t>(code_end, entry.host_end);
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
            if ((header->version < 5 && item.guard_offset < 12) ||
                item.guard_offset % 4 || item.guard_cold_offset % 4 ||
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
    if (!validate_reentry(recipe_count)) { map_header = nullptr; return false; }
    // The map must describe this product: an entry instruction's code
    // follows its translated entry's frame setup (16 or 64 bytes when the
    // stub falls through, 20 or 68 with its branch, for most entries).
    size_t covered = 0, framed = 0;
    for (size_t index = 0; index < entry_count; ++index) {
        Location location;
        if (entry_guests[index] & 1 || !locate(entry_guests[index], &location, false)) continue;
        const uintptr_t entry = host_base + entry_hosts[index];
        if (location.host < entry || location.host - entry > (1u << 20)) { map_header = nullptr; return false; }
        ++covered;
        const uintptr_t frame = location.host - entry;
        if (frame == 16 || frame == 20 || frame == 64 || frame == 68) ++framed;
    }
    if (!covered || framed * 10 < covered * 9) map_header = nullptr;
    if (map_header) index_source_edges(entry_guests, entry_count);
    // Never released: islands taken from it may still be executing.
    if (map_header && !island_reserve.base) {
        if (uint8_t* reserve = sr_map_near(bound_host, bound_host + code_end, kIslandReserveBytes))
            island_reserve = {reserve, kIslandReserveBytes, 0};
    }
    return map_header != nullptr;
}

mf_result_v1 sr_mod_patch_resolve(const char* library, uint64_t offset, const void* expected,
                                  const void* replacement, size_t size,
                                  modframework::GamePatchPlan* plan) {
    if (!map_header || !facts_valid || !library || !expected || !replacement || !plan || !size ||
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
    // Image words folded into translated code would no longer be read.
    if (folds_overlap(site, uint64_t{site} + size)) { delete stored; return fail("folded-image-constant", offset); }
    if (control_overlap(site, uint64_t{site} + size)) { delete stored; return fail("source-control-proof", offset); }
    if (code) {
        if (site & 3 || size & 3) { delete stored; return fail("partial-instruction", offset); }
        if (sr_rt_guest_entry(site)) { delete stored; return fail("function-entry (use a hook)", offset); }
        for (uint32_t index=0; index<size/4; ++index) {
            Location member;
            if (!locate(site+4*index, &member) || member.function!=first.function) {
                delete stored; return fail("patch-owner-boundary", offset);
            }
        }
        Span span{site, nullptr, static_cast<uint32_t>(size / 4), first.function, {}};
        std::vector<uint32_t> words(span.count);
        std::memcpy(words.data(), replacement, size);
        std::vector<uint32_t> originals(span.count);
        std::memcpy(originals.data(), expected, size);
        span.retain_from=span.count;
        while (span.retain_from>1 && words[span.retain_from-1]==originals[span.retain_from-1])
            --span.retain_from;
        span.words = words.data();
        span.literal.assign(span.count, false);
        span.call_return.assign(span.count, -1);
        span.island_valid.assign(span.count, false);
        Translator main{span};
        if (!main.run(0)) { const char* why = main.reason; delete stored; return fail(why, offset); }
        span.island_valid[0]=true;
        // Every patched instruction gets an island, so a branch into the
        // middle of the span runs the replacement from there.
        std::vector<std::vector<uint32_t>> islands{main.code.words};
        std::vector<uintptr_t> sites{first.host};
        for (uint32_t index = 1; index < span.count; ++index) {
            if (index>=span.retain_from) { span.island_valid[index]=true; continue; }
            Location location;
            if (!locate(site + 4 * index, &location)) continue;
            Translator suffix{span};
            span.island_valid[index]=!span.literal[index] && suffix.run(index);
            if (!span.island_valid[index]) suffix.code.words = {0xd4200000u | 0x5350u << 5};  // brk
            islands.push_back(suffix.code.words);
            sites.push_back(location.host);
        }
        if (const char* why=validate_span(span, originals.data())) {
            delete stored; return fail(why, offset);
        }
        if (map_header->version >= 3) {
            for (uint32_t i=0; i<map_cold_count; ++i) {
                const auto entry=scoped_entry(i);
                if (entry.guest < site || entry.guest >= uint64_t{site}+4*span.retain_from) continue;
                const uintptr_t guard=bound_host+entry.guard_offset;
                bool seen=false;
                for (auto value:stored->guard_sites) seen |= value==guard;
                if (seen) continue;
                const auto qualified=std::lower_bound(bound_guards.begin(),bound_guards.end(),entry.guard_offset,
                    [](const BoundGuard& value,uint32_t offset) { return value.offset<offset; });
                if (qualified==bound_guards.end() || qualified->offset!=entry.guard_offset) {
                    delete stored; return fail("region-guard-unbound",offset);
                }
                uint32_t tail=0;
                if (qualified->relaxed) std::memcpy(&tail,reinterpret_cast<void*>(guard+4),4);
                if ((map_header->version < 5 && !legacy_guard_prefix(guard-12)) ||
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

bool sr_mod_patch_bind_facts(const void* blob, size_t bytes) {
    facts_valid = false;
    fact_flags = nullptr; fact_pairs = nullptr; folded_words = nullptr;
    fact_flag_count = fact_pair_count = folded_count = 0;
    source_controls.clear(); control_words.clear();
    // Rebinding must first revoke any previously certified indirect targets.
    const auto entries=source_entries;
    if (map_header) index_source_edges(entries.data(),entries.size());
    if (!blob || !bytes) { facts_valid=true; return true; } // legacy unoptimized map
    uint32_t header[6];
    if (!map_header || bytes < sizeof(header) || reinterpret_cast<uintptr_t>(blob) % 4) return false;
    std::memcpy(header, blob, sizeof(header));
    if (header[0] != kFactsMagic || (header[1] != 1 && header[1] != 2) ||
        (header[1]==1 && header[5]) || header[2] != map_header->length_count ||
        header[2] % 4) return false;
    const uint64_t need = sizeof(header) + uint64_t{header[2]} + 8ull * header[3] + 4ull * header[4];
    if (need > bytes || (header[1]==1 && need!=bytes)) return false;
    const auto* base = static_cast<const uint8_t*>(blob) + sizeof(header);
    const auto* pairs = reinterpret_cast<const FactPair*>(base + header[2]);
    const auto* words = reinterpret_cast<const uint32_t*>(base + header[2] + 8ull * header[3]);
    for (uint32_t i = 1; i < header[3]; ++i) if (pairs[i-1].guest >= pairs[i].guest) return false;
    for (uint32_t i = 1; i < header[4]; ++i) if (words[i-1] >= words[i]) return false;
    std::vector<SourceControl> controls;
    std::vector<uint32_t> protected_words;
    size_t cursor=static_cast<size_t>(need);
    const auto* raw=static_cast<const uint8_t*>(blob);
    for (uint32_t i=0;i<header[5];++i) {
        if (bytes-cursor<16) return false;
        uint32_t c[4]; std::memcpy(c,raw+cursor,16); cursor+=16;
        const uint64_t extent=8ull*c[2]+4ull*c[3];
        Location owner;
        uint32_t actual;
        if (!c[2] || !c[3] || extent>bytes-cursor || (c[0]&3) ||
            (!controls.empty() && controls.back().pc>=c[0]) ||
            !locate(c[0],&owner,false) || !source_word(c[0],&actual) || actual!=c[1] ||
            (actual>>28)!=14 || (actual&0x0c00f000)!=0x0000f000 ||
            (((actual>>21)&15)!=4 && ((actual>>21)&15)!=2)) return false;
        bool has_site=false;
        uint32_t previous=0;
        for (uint32_t j=0;j<c[2];++j) {
            uint32_t pair[2]; std::memcpy(pair,raw+cursor,8); cursor+=8;
            if ((pair[0]&3) || (j && previous>=pair[0]) ||
                !source_word(pair[0],&actual) || actual!=pair[1]) return false;
            previous=pair[0]; has_site|=pair[0]==c[0]; protected_words.push_back(pair[0]);
        }
        if (!has_site) return false;
        SourceControl control{c[0],{}};
        for (uint32_t j=0;j<c[3];++j) {
            uint32_t target; std::memcpy(&target,raw+cursor,4); cursor+=4;
            Location destination;
            if ((target&3) || (!control.targets.empty() && control.targets.back()>=target) ||
                !locate(target,&destination,false) || destination.function!=owner.function) return false;
            control.targets.push_back(target);
        }
        controls.push_back(std::move(control));
    }
    if (cursor!=bytes) return false;
    std::sort(protected_words.begin(),protected_words.end());
    protected_words.erase(std::unique(protected_words.begin(),protected_words.end()),protected_words.end());
    source_controls=std::move(controls); control_words=std::move(protected_words);
    index_source_edges(entries.data(),entries.size());
    fact_flags = base; fact_flag_count = header[2];
    fact_pairs = pairs; fact_pair_count = header[3];
    folded_words = words; folded_count = header[4];
    facts_valid = true;
    return true;
}

bool sr_mod_patch_folded(uint32_t guest, size_t size) {
    std::lock_guard<std::mutex> lock(patch_mutex);
    return size && (folds_overlap(guest, uint64_t{guest} + size) ||
                    control_overlap(guest, uint64_t{guest} + size));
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
