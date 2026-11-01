// Host-only preparation. No execution or admission policy lives here.
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>
#include <sys/mman.h>
#include <stdexcept>

namespace {
constexpr size_t limit = 128u * 1024u * 1024u;
struct Row { uint32_t address, isa, kind, target; };
static_assert(sizeof(Row) == 16);
uint64_t key(const Row &r) { return (uint64_t(r.address & ~1u) << 2) | r.isa; }
bool valid(const Row &r) {
    return (r.isa == 1 || r.isa == 2) && r.kind >= 1 && r.kind <= 6 &&
        ((r.address & ~1u) % (r.isa == 1 ? 4 : 2) == 0);
}
struct SharedRows {
    Row *pointer = nullptr;
    size_t count = 0, bytes = 0;
    SharedRows() = default;
    SharedRows(const SharedRows &) = delete;
    SharedRows &operator=(const SharedRows &) = delete;
    ~SharedRows() { if (pointer) munmap(pointer, bytes); }
    void resize(size_t n) {
        bytes = std::max(size_t(1), n * sizeof(Row));
        count = n;
        void *p = mmap(nullptr, bytes, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) throw std::bad_alloc();
        pointer = static_cast<Row *>(p);
    }
    void freeze() { if (mprotect(pointer, bytes, PROT_READ)) throw std::runtime_error("mprotect"); }
    size_t size() const { return count; }
    Row *data() { return pointer; }
    const Row *data() const { return pointer; }
    const Row *begin() const { return pointer; }
    const Row *end() const { return pointer+count; }
    const Row &operator[](size_t n) const { return pointer[n]; }
};
struct Index { SharedRows rows; };
struct Scratch {
    size_t row_count = 0;
    std::vector<uint64_t> excluded;
    std::vector<uint32_t> touched, ids;
    std::vector<Row> extra;
    void reset() {
        for (auto word : touched) excluded[word] = 0;
        touched.clear();
        ids.clear();
        extra.clear();
    }
};

// A compact, bounded open-addressed index into the caller's immutable bytes.
// Duplicate anchors retain their original offset with a flag; they never match.
struct PatchOperation { uint32_t source, size, literal; };
struct PatchScratch {
    std::vector<uint32_t> slots;
    std::vector<PatchOperation> operations;
    std::vector<unsigned char> literals;
};
thread_local PatchScratch patch_scratch;
constexpr uint32_t empty_anchor = UINT32_MAX, duplicate_anchor = 0x80000000u;
uint64_t block_hash(const unsigned char *p) {
    uint64_t a, b;
    std::memcpy(&a, p, 8);
    std::memcpy(&b, p + 8, 8);
    a ^= b + 0x9e3779b97f4a7c15ULL + (a << 6) + (a >> 2);
    a ^= a >> 30; a *= 0xbf58476d1ce4e5b9ULL;
    a ^= a >> 27; a *= 0x94d049bb133111ebULL;
    return a ^ (a >> 31);
}
}
extern "C" {
unsigned sr_prepare_version() { return 1; }
// 4 means no useful transport delta, never permission to reuse an execution.
int sr_prepare_copy_prefix(const unsigned char *batch, size_t size, size_t offset,
                           const unsigned char *base, size_t base_size, size_t base_offset,
                           size_t *prefix, size_t *previous_prefix) noexcept {
    if (!batch || !base || !prefix || !previous_prefix || size > limit || base_size > limit ||
        offset < 128 || offset > size || base_offset < 128 || base_offset > base_size) return 1;
    *prefix = *previous_prefix = 0;
    const size_t suffix = size - offset;
    if (suffix < 4096 || suffix != base_size - base_offset ||
        std::memcmp(batch + offset, base + base_offset, suffix)) return 4;
    size_t low = 0, high = std::min(offset, base_offset) - 128;
    while (low < high) {
        const size_t middle = low + (high - low + 1) / 2;
        if (!std::memcmp(batch + offset - middle, base + base_offset - middle, middle)) low = middle;
        else high = middle - 1;
    }
    *prefix = offset - low;
    *previous_prefix = base_offset - low;
    return 0;
}
int sr_prepare_artifact_patch(const unsigned char *batch, size_t size,
                              const unsigned char *base, size_t base_size,
                              size_t prefix, size_t base_offset,
                              const void *identity, const void *base_identity,
                              void *output, size_t capacity, size_t *written) noexcept {
    if (!written) return 1;
    *written = 0;
    if (!batch || !base || !identity || !base_identity || !output || size > limit ||
        base_size > limit || prefix > size || base_offset > base_size ||
        size - prefix != base_size - base_offset || size == prefix) return 1;
    // Independently prove every copied suffix, even for direct ABI callers.
    if (std::memcmp(batch + prefix, base + base_offset, size - prefix)) return 4;
    try {
        auto &s = patch_scratch;
        const size_t anchors = base_offset / 16;
        size_t slots = 1;
        while (slots < anchors * 2) slots *= 2;
        s.slots.resize(slots);
        std::fill(s.slots.begin(), s.slots.end(), empty_anchor);
        s.operations.clear(); s.literals.clear();
        const size_t mask = slots - 1;
        for (size_t offset = 0; offset + 16 <= base_offset; offset += 16) {
            size_t slot = block_hash(base + offset) & mask;
            unsigned probes = 0;
            while (s.slots[slot] != empty_anchor &&
                   std::memcmp(base + (s.slots[slot] & ~duplicate_anchor), base + offset, 16)) {
                if (++probes == 64) return 4; // Bound adversarial collision work.
                slot = (slot + 1) & mask;
            }
            if (s.slots[slot] == empty_anchor) s.slots[slot] = uint32_t(offset);
            else s.slots[slot] |= duplicate_anchor;
        }
        size_t literal_start = 0;
        auto copy = [&](uint32_t offset, uint32_t length) {
            if (s.literals.size() > literal_start) {
                s.operations.push_back({UINT32_MAX, uint32_t(s.literals.size() - literal_start),
                                        uint32_t(literal_start)});
                literal_start = s.literals.size();
            }
            if (!s.operations.empty() && s.operations.back().source != UINT32_MAX &&
                s.operations.back().source + s.operations.back().size == offset)
                s.operations.back().size += length;
            else s.operations.push_back({offset, length, 0});
        };
        for (size_t offset = 0; offset < prefix; offset += 16) {
            const size_t length = std::min(size_t(16), prefix - offset);
            uint32_t found = empty_anchor;
            if (length == 16) {
                size_t slot = block_hash(batch + offset) & mask;
                unsigned probes = 0;
                while (s.slots[slot] != empty_anchor) {
                    const auto anchor = s.slots[slot];
                    if (!std::memcmp(base + (anchor & ~duplicate_anchor), batch + offset, 16)) {
                        if (!(anchor & duplicate_anchor)) found = anchor;
                        break;
                    }
                    if (++probes == 64) return 4;
                    slot = (slot + 1) & mask;
                }
            }
            if (found == empty_anchor)
                s.literals.insert(s.literals.end(), batch + offset, batch + offset + length);
            else copy(found, 16);
            if (s.operations.size() >= 4094) return 4;
        }
        copy(uint32_t(base_offset), uint32_t(base_size - base_offset));
        const size_t bytes = 80 + 8 * s.operations.size() + s.literals.size();
        if (bytes >= 84 + prefix) return 4;
        if (bytes > capacity) return 1;
        auto dst = static_cast<unsigned char *>(output);
        auto put = [&](const void *src, size_t n) { std::memcpy(dst, src, n); dst += n; };
        put("SRPATC1\0", 8); put(identity, 32); put(base_identity, 32);
        const uint32_t total = uint32_t(size), count = uint32_t(s.operations.size());
        put(&total, 4); put(&count, 4);
        for (const auto &op : s.operations) {
            put(&op.source, 4); put(&op.size, 4);
            if (op.source == UINT32_MAX) put(s.literals.data() + op.literal, op.size);
        }
        *written = bytes;
        return 0;
    } catch (...) { return 3; }
}
// All pointer/count pairs are supplied by the checked Python binding.
int sr_prepare_index(const void *bytes, size_t count, void **out) noexcept {
    if (!out || count > limit / sizeof(Row) || (count && !bytes)) return 1;
    *out = nullptr;
    try {
        auto index = std::make_unique<Index>();
        index->rows.resize(count);
        if (count) std::memcpy(index->rows.data(), bytes, count * sizeof(Row));
        for (size_t i = 0; i < count; ++i)
            if (!valid(index->rows[i]) || (i && key(index->rows[i-1]) >= key(index->rows[i]))) return 2;
        index->rows.freeze();
        *out = index.release();
        return 0;
    } catch (...) { return 3; }
}
void sr_prepare_index_free(void *p) { delete static_cast<Index *>(p); }
int sr_prepare_scratch(size_t count, void **out) noexcept {
    if (!out || count > limit / sizeof(Row)) return 1;
    *out = nullptr;
    try {
        auto s = std::make_unique<Scratch>();
        s->row_count = count;
        s->excluded.resize((count + 63) / 64);
        *out = s.release();
        return 0;
    } catch (...) { return 3; }
}
void sr_prepare_scratch_free(void *p) { delete static_cast<Scratch *>(p); }
int sr_prepare_select(const void *index_ptr, void *scratch_ptr,
                      const uint32_t *ids, size_t id_count,
                      const void *extras, size_t extra_count,
                      void *output, size_t capacity, size_t *written) noexcept {
    if (!index_ptr || !scratch_ptr || !written || (id_count && !ids) ||
        (extra_count && !extras) || !output || id_count > limit/4 || extra_count > limit/16) return 1;
    *written = 0;
    try {
        const auto &base = static_cast<const Index *>(index_ptr)->rows;
        auto &s = *static_cast<Scratch *>(scratch_ptr);
        if (s.row_count != base.size()) return 1;
        s.reset();
        for (size_t i=0; i<id_count; ++i) {
            const auto id = ids[i];
            if (id >= base.size()) return 2;
            const auto word = id / 64;
            const auto mask = uint64_t(1) << (id % 64);
            if (s.excluded[word] & mask) continue;
            if (!s.excluded[word]) s.touched.push_back(word);
            s.excluded[word] |= mask;
            s.ids.push_back(id);
        }
        std::sort(s.ids.begin(), s.ids.end());
        s.extra.resize(extra_count);
        if (extra_count) std::memcpy(s.extra.data(), extras, extra_count*sizeof(Row));
        for (size_t i=0; i<extra_count; ++i) {
            const auto &r = s.extra[i];
            if (!valid(r) || (i && key(s.extra[i-1]) >= key(r))) return 2;
            auto found = std::lower_bound(base.begin(),base.end(),key(r),
                [](const Row &a,uint64_t k){ return key(a)<k; });
            if (found != base.end() && key(*found)==key(r)) {
                size_t id = found-base.begin();
                if (!(s.excluded[id/64] & (uint64_t(1) << (id%64)))) return 2;
            }
        }
        size_t count = base.size()-s.ids.size()+extra_count;
        if (count > limit/16 || capacity < count*16) return 1;
        auto dst = static_cast<unsigned char *>(output);
        size_t pos=0, removed=0, added=0, offset=0;
        // Copy contiguous retained spans; no full-table predicate scan.
        while (pos < base.size() || added < extra_count) {
            size_t end = removed<s.ids.size() ? s.ids[removed] : base.size();
            if (added<extra_count) {
                auto it = std::lower_bound(base.begin()+pos,base.end(),key(s.extra[added]),
                    [](const Row &a,uint64_t k){return key(a)<k;});
                end = std::min(end,size_t(it-base.begin()));
            }
            if (end > pos) {
                const size_t bytes = (end - pos) * sizeof(Row);
                std::memcpy(dst + offset, base.data() + pos, bytes);
                offset += bytes;
                pos = end;
            }
            if (added<extra_count && (pos==base.size() || key(s.extra[added])<=key(base[pos]))) {
                std::memcpy(dst + offset, &s.extra[added++], sizeof(Row));
                offset += sizeof(Row);
            } else if (removed < s.ids.size() && pos == s.ids[removed]) {
                ++pos;
                ++removed;
            }
        }
        if (offset != count*16) return 2;
        *written = offset;
        return 0;
    } catch (...) { return 3; }
}
}
