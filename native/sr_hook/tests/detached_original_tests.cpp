/* Originals called outside their own hooked call, on the real trampoline.
   The shape of builtin.rtl-text on the translated game: eight-argument
   rglFont::add_character_to_mesh calls are held, then replayed from the
   rglMesh::compute_corner_normals hook. Stack arguments must reach each
   replay, however far guest code has moved the published ARM32 sp. */
#include "sr_mod_abi.hpp"
#include "sr_runtime.h"
#include <cstdio>
#include <vector>

namespace {
constexpr uint32_t kSum5 = 0x10001000, kSum8 = 0x10008000, kDraw = 0x10009000, kFlush = 0x1000a000;

uint32_t weighted(const uint32_t (&w)[8]) {
    return w[0] + 2*w[1] + 3*w[2] + 4*w[3] + 5*w[4] + 6*w[5] + 7*w[6] + 8*w[7];
}
uint32_t drawn(uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
    return weighted({a, b, c, d, a+1, b+1, c+1, d+1}) + weighted({d, c, b, a, 9, 8, 7, 6});
}

struct Held { uint32_t words[8]; };
std::vector<Held> held;
bool holding, nesting, raw_replay, chained, failed;
uint32_t nested_result, sum5_calls;
sr_hook_function sum8_original;

uint32_t sum8(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t);
uint32_t first_link(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t);
uint32_t flush(uint32_t);
uint32_t sum5(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t);
using Sum8 = sr_mod::NativeHook<sum8>;
using FirstLink = sr_mod::NativeHook<first_link>;
using Flush = sr_mod::NativeHook<flush>;
using Sum5 = sr_mod::NativeHook<sum5>;

uint32_t sum8(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e, uint32_t f, uint32_t g, uint32_t h) {
    if (holding && !chained) { held.push_back({{a, b, c, d, e, f, g, h}}); return 0; }
    return Sum8::previous(a, b, c, d, e, f, g, h);
}

// A framework chain (modframework link_function): the installed replacement
// is the first link; its original is the next link's typed entry, called as
// a C function, and only the last link reaches the trampoline.
uint32_t first_link(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e, uint32_t f, uint32_t g, uint32_t h) {
    h += 100;
    if (holding) { held.push_back({{a, b, c, d, e, f, g, h}}); return 0; }
    return FirstLink::previous(a, b, c, d, e, f, g, h);
}

// The next link in the external SDK's shape (public/mod_compat.hpp): stack
// words through the stack services, its previous by writing them and making
// a four-word call.
uint64_t sdk_link(uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
    uint32_t words[4], saved[4];
    if (!sr_hook_stack_read_words(0, words, 4)) std::abort();
    words[0] += 1000;
    if (!sr_hook_stack_exchange_words(0, words, saved, 4)) std::abort();
    const uint64_t result = sum8_original(a, b, c, d);
    if (!sr_hook_stack_write_words(0, saved, 4)) std::abort();
    return result;
}

// The external SDK's protocol (public/mod_compat.hpp): stack words written
// into the innermost hooked call, then a four-word call of the original.
uint32_t replay_raw(const Held& call) {
    uint32_t saved[4];
    if (!sr_hook_stack_exchange_words(0, call.words + 4, saved, 4)) std::abort();
    const uint64_t result = sum8_original(call.words[0], call.words[1], call.words[2], call.words[3]);
    if (!sr_hook_stack_write_words(0, saved, 4)) std::abort();
    return static_cast<uint32_t>(result);
}

uint32_t flush(uint32_t x) {
    auto* context = sr_rt_thread_context_current();
    const uint32_t published = context->guest_sp;
    uint32_t total = 0;
    for (const Held& call : held) {
        const auto& w = call.words;
        const uint32_t result = raw_replay ? replay_raw(call)
            : chained ? FirstLink::previous(w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7])
                      : Sum8::previous(w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]);
        uint32_t expected = weighted(call.words);
        if (chained && FirstLink::previous_raw == reinterpret_cast<void*>(sdk_link)) expected += 5000;
        if (result != expected) failed = true;
        // A returning original leaves the published sp as it found it.
        if (context->guest_sp != published) failed = true;
        total += result;
    }
    held.clear();
    return Flush::previous(x) + total;
}

// Each call's hook entry publishes the ARM32 sp of a deeper sum8 frame.
// Nested: while sum8's own original is running, call it again from here.
uint32_t sum5(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e) {
    ++sum5_calls;
    if (nesting) {
        nesting = false;
        nested_result = Sum8::previous(1, 2, 3, 4, 5, 6, 7, 8);
    }
    return Sum5::previous(a, b, c, d, e);
}

int draw(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t* result) {
    sr_guest_call call{};
    call.target = kDraw;
    call.arguments[0] = a; call.arguments[1] = b; call.arguments[2] = c; call.arguments[3] = d;
    if (sr_rt_call_guest(&call) != SR_CALL_OK) return 1;
    *result = call.result[0];
    return 0;
}

#define CHECK(condition) do { if (!(condition)) { \
    std::fprintf(stderr, "CHECK failed: %s:%d: %s\n", __FILE__, __LINE__, #condition); return 1; } } while (0)
}

extern "C" int hook_detached_original_test(void) {
    auto* context = sr_rt_thread_context_current();
    CHECK(context != nullptr);
    const uint32_t top = context->guest_sp;
    uint32_t value = 0;
    CHECK(draw(1, 2, 3, 4, &value) == 0 && value == drawn(1, 2, 3, 4));

    sr_hook *sum5_hook = nullptr, *sum8_hook = nullptr, *flush_hook = nullptr;
    sr_hook_function original = nullptr;
    CHECK(sr_hook_install_guest(kSum5, &Sum5::entry, &original, &sum5_hook) == 0);
    Sum5::previous_raw = reinterpret_cast<void*>(original);
    CHECK(sr_hook_install_guest(kSum8, &Sum8::entry, &sum8_original, &sum8_hook) == 0);
    Sum8::previous_raw = reinterpret_cast<void*>(sum8_original);
    CHECK(sr_hook_install_guest(kFlush, &Flush::entry, &original, &flush_hook) == 0);
    Flush::previous_raw = reinterpret_cast<void*>(original);

    // Pass-through: every original continues its own innermost call.
    CHECK(draw(1, 2, 3, 4, &value) == 0 && value == drawn(1, 2, 3, 4) && !failed);
    CHECK(sum5_calls == 2);

    // Held and replayed from flush's hook body (typed adapter).
    holding = true;
    for (uint32_t round = 0; round < 3; ++round) {
        const uint32_t a = 10 + round * 7;
        CHECK(draw(a, a + 1, a + 2, a + 3, &value) == 0);
        CHECK(value == drawn(a, a + 1, a + 2, a + 3) && !failed && held.empty());
    }

    // The same replay through the external SDK's raw protocol.
    raw_replay = true;
    CHECK(draw(5, 6, 7, 8, &value) == 0 && value == drawn(5, 6, 7, 8) && !failed);
    raw_replay = false;
    holding = false;

    // Called again while its own original runs below another hook's body:
    // a fresh frame, never one built over the live sum8 activation.
    nesting = true;
    CHECK(draw(3, 1, 4, 1, &value) == 0 && value == drawn(3, 1, 4, 1) && !failed);
    CHECK(!nesting && nested_result == weighted({1, 2, 3, 4, 5, 6, 7, 8}));

    // No hooked call active: a typed call carries its words; a raw call of
    // an eight-argument original sees zero stack words, not stale ones.
    CHECK(Sum8::previous(8, 7, 6, 5, 4, 3, 2, 1) == weighted({8, 7, 6, 5, 4, 3, 2, 1}));
    CHECK(static_cast<uint32_t>(sum8_original(1, 1, 1, 1)) == weighted({1, 1, 1, 1, 0, 0, 0, 0}));
    CHECK(context->guest_sp == top && context->hook_stage == 0 && context->shadow_stack_pointer == 0);

    // Framework chains: the typed links read the words they were called with,
    // through and outside their own call.
    CHECK(sr_hook_uninstall(sum8_hook) == 0);
    CHECK(sr_hook_install_guest(kSum8, &FirstLink::entry, &sum8_original, &sum8_hook) == 0);
    chained = true;
    Sum8::previous_raw = reinterpret_cast<void*>(sum8_original);
    FirstLink::previous_raw = reinterpret_cast<void*>(&Sum8::entry);
    CHECK(draw(1, 2, 3, 4, &value) == 0 && value == drawn(1, 2, 3, 4) + 1600 && !failed);
    holding = true;
    CHECK(draw(2, 3, 4, 5, &value) == 0 && value == drawn(2, 3, 4, 5) + 1600 && !failed && held.empty());
    holding = false;
    FirstLink::previous_raw = reinterpret_cast<void*>(sdk_link);
    CHECK(draw(1, 2, 3, 4, &value) == 0 && value == drawn(1, 2, 3, 4) + 1600 + 10000 && !failed);
    holding = true;
    CHECK(draw(2, 3, 4, 5, &value) == 0 && value == drawn(2, 3, 4, 5) + 1600 + 10000 && !failed);
    holding = false;
    CHECK(context->guest_sp == top && context->hook_stage == 0 && context->shadow_stack_pointer == 0);

    CHECK(sr_hook_uninstall(flush_hook) == 0 && sr_hook_uninstall(sum8_hook) == 0 &&
          sr_hook_uninstall(sum5_hook) == 0);
    std::puts("detached_original=PASS replays=1 nested=1 raw=1 chains=1");
    return 0;
}
