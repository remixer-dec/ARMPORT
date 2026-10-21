// The launcher's inline window checks (sr_mod_data.hpp) against the runtime's
// own algorithm (sr_window.c sr_window_granules), with a per-access timing.
#include "sr_mod_data.hpp"
#include "sr_mod_guest_pointer.hpp"

#include <cstdio>
#include <cstdlib>
#include <ctime>

namespace {
uint8_t* fake_window;
uint64_t readable_bits[1024];
uint64_t writable_bits[1024];

bool reference(const uint64_t* bits, uint32_t address, uint32_t size) {
    if (!fake_window || !size) return false;
    const uint64_t end = uint64_t(address) + size;
    if (end > UINT64_C(0x100000000)) return false;
    for (uint64_t granule = address / 0x10000; granule <= (end - 1) / 0x10000; ++granule)
        if (!((bits[granule / 64] >> (granule % 64)) & 1)) return false;
    return true;
}

uint64_t state = 0x9E3779B97F4A7C15u;
uint64_t next() {
    state ^= state << 13; state ^= state >> 7; state ^= state << 17;
    return state;
}

void fail(const char* what, uint32_t address, uint32_t size) {
    std::fprintf(stderr, "window view mismatch: %s address=0x%08x size=0x%x\n", what, address, size);
    std::exit(1);
}
}

extern "C" const struct sr_mod_window_view sr_mod_window_view = {&fake_window, readable_bits, writable_bits};
// The view must replace every runtime call.
extern "C" void* sr_rt_window_base() { std::abort(); }
extern "C" int sr_rt_window_readable(uint32_t, uint32_t) { std::abort(); }
extern "C" int sr_rt_window_writable(uint32_t, uint32_t) { std::abort(); }

int main() {
    const uint32_t addresses[] = {0, 1, 0xFFFF, 0x10000, 0x10001, 0x1FFFF, 0x7FFFFFFF, 0x80000000,
                                  0xFFFEFFFF, 0xFFFF0000, 0xFFFFFFFE, 0xFFFFFFFF};
    const uint32_t sizes[] = {0, 1, 2, 4, 8, 0xFFFF, 0x10000, 0x10001, 0x20000, 0x7FFFFFFF, 0xFFFFFFFF};
    unsigned cases = 0;
    for (int pattern = 0; pattern < 64; ++pattern) {
        for (auto& word : readable_bits) word = pattern % 4 == 0 ? ~0ull : next() | next();
        for (size_t i = 0; i < 1024; ++i) writable_bits[i] = readable_bits[i] & (pattern % 3 ? next() : ~0ull);
        fake_window = pattern == 1 ? nullptr : reinterpret_cast<uint8_t*>(uintptr_t{1} << 40);
        auto check = [&](uint32_t address, uint32_t size) {
            if (sr_mod::window_readable(address, size) != reference(readable_bits, address, size))
                fail("readable", address, size);
            if (sr_mod::window_writable(address, size) != reference(writable_bits, address, size))
                fail("writable", address, size);
            void* decoded = sr_mod::decode_pointer(address, size, true);
            const bool expected = address && size && reference(readable_bits, address, size) &&
                                  reference(writable_bits, address, size);
            if ((decoded != nullptr) != expected || (decoded && decoded != fake_window + address))
                fail("decode", address, size);
            ++cases;
        };
        for (uint32_t address : addresses)
            for (uint32_t size : sizes) check(address, size);
        for (int i = 0; i < 2000; ++i) check(static_cast<uint32_t>(next()), static_cast<uint32_t>(next() % 0x30000));
    }

    // One checked field read through the generated guest view (sr_mod::guest_field).
    static uint8_t storage[0x30000];
    fake_window = storage;
    for (auto& word : readable_bits) word = ~0ull;
    for (auto& word : writable_bits) word = ~0ull;
    // The final field may cross granules even when its base starts in the
    // same granule as the object. Check both permissions and the base itself.
    uint32_t sentinel = 0x12345678, observed = sentinel;
    std::memcpy(storage+0x20000, &sentinel, 4);
    readable_bits[0] &= ~(UINT64_C(1)<<1);
    if (sr_mod::decode_field(0x1fffc,4,4) ||
        sr_mod::read_field(storage+0x1fffc,4,&observed)) fail("unreadable base",0x1fffc,4);
    readable_bits[0] |= UINT64_C(1)<<1;
    writable_bits[0] &= ~(UINT64_C(1)<<2);
    if (!sr_mod::read_field(storage+0x1fffc,4,&observed) || observed!=sentinel ||
        sr_mod::write_field(storage+0x1fffc,4,uint32_t{7})) fail("readonly field",0x20000,4);
    if (sr_mod::decode_field(0x1fff8,6,4,true)) fail("cross-granule write",0x1fffe,4);
    readable_bits[0] &= ~(UINT64_C(1)<<2);
    observed = sentinel;
    if (sr_mod::read_field(storage+0x1fff8,6,&observed) || observed!=sentinel)
        fail("cross-granule read",0x1fffe,4);
    if (sr_mod::decode_field(0xfffffff0,32,4) || sr_mod::decode_field(1,SIZE_MAX,4) ||
        sr_mod::decode_field(1,0,SIZE_MAX)) fail("field wrapping",0xfffffff0,32);
    for (auto& word : readable_bits) word = ~0ull;
    for (auto& word : writable_bits) word = ~0ull;
    void* object = storage + 0x10000;
    constexpr unsigned reads = 10000000;
    timespec start{}, end{};
    clock_gettime(CLOCK_MONOTONIC, &start);
    uint32_t sum = 0;
    for (unsigned i = 0; i < reads; ++i) sum += sr_mod::guest_field<uint32_t>(object, (i & 63) * 4);
    clock_gettime(CLOCK_MONOTONIC, &end);
    const double ns = (double(end.tv_sec - start.tv_sec) * 1e9 + double(end.tv_nsec - start.tv_nsec)) / reads;
    std::printf("window_view=PASS cases=%u guest_field_ns=%.2f sum=%u\n", cases, ns, sum);
    return 0;
}
