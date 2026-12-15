#include "sr_mod_patch.h"
#include "sr_runtime.h"
#include "modframework/runtime.h"
#include <cassert>
#include <cstring>
#include <fstream>
#include <iterator>
#include <sys/mman.h>
#include <vector>

static unsigned char window[0x4000];
extern "C" {
uint32_t sr_rt_region_cache_enabled = 1;
void sr_hook_entry_common() {}
void* sr_rt_window_base() { return window; }
int sr_rt_window_readable(uint32_t at, uint32_t size) {
    return at <= sizeof(window) && size <= sizeof(window) - at;
}
void* sr_rt_guest_entry(uint32_t at) { return at == 0x1000 ? window : nullptr; }
uint32_t sr_rt_guest_vfp_layout(uint32_t) { return 0; }
sr_thread_context* sr_rt_thread_context_current() { return nullptr; }
int __android_log_print(int, const char*, const char*, ...) { return 0; }
}
uintptr_t sr_mod_compat_import_host(uint32_t) { return 0; }

static std::vector<char> read_bytes(const char* file) {
    std::ifstream input(file, std::ios::binary);
    assert(input);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

int main(int argc, const char** argv) {
    assert(argc == 3);
    auto map = read_bytes(argv[1]);
    auto recipes = read_bytes(argv[2]);
    auto* host = static_cast<uint32_t*>(mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    assert(host != MAP_FAILED);
    for (unsigned i = 0; i < 1024; ++i) host[i] = 0xd503201f;
    const uintptr_t host_base = reinterpret_cast<uintptr_t>(host);
    const uint32_t guest_entry = 0x1000;
    const uintptr_t entry_offset = 0;
    const auto bind = [&] {
        return sr_mod_patch_bind(map.data(), map.size(), host_base, guest_entry,
                                 &guest_entry, &entry_offset, 1);
    };
    const uint32_t original = 0xe320f000;
    for (uint32_t guest = guest_entry; guest < guest_entry + 20; guest += 4)
        std::memcpy(window + guest, &original, 4);
    const auto check_island = [&](const modframework::GamePatchPlan& plan) {
        assert(plan.count == 2);  // One hot branch, one guest edit, no guard.
        const auto& edit = plan.edits[0];
        uint32_t branch;
        std::memcpy(&branch, edit.replacement_bytes, 4);
        assert((branch & 0xfc000000) == 0x14000000);
        const int32_t delta = static_cast<int32_t>(branch << 6) >> 4;
        const auto* island = reinterpret_cast<const char*>(
            reinterpret_cast<uintptr_t>(edit.address) + delta);
        assert(std::memcmp(island, recipes.data(), recipes.size()) == 0);
    };
    assert(bind());
    modframework::GamePatchPlan plan{};
    assert(sr_mod_patch_resolve("game", 4, &original, &original, 4, &plan) == MF_OK);
    check_island(plan);  // Fallthrough to the member at 0x1008.
    const uint32_t branch = 0xeaffffff;  // 0x1004 -> 0x1008.
    assert(sr_mod_patch_resolve("game", 4, &original, &branch, 4, &plan) == MF_OK);
    check_island(plan);

    // Eight padded lengths precede two directory entries and a shared recipe slice.
    const size_t directory = 40 + 20 + 8;
    const size_t recipe = directory + 2 * 12;
    const auto reject_word = [&](size_t offset, uint32_t invalid) {
        uint32_t saved;
        std::memcpy(&saved, map.data() + offset, 4);
        std::memcpy(map.data() + offset, &invalid, 4);
        assert(!bind());
        assert(sr_mod_patch_resolve("game", 4, &original, &original, 4, &plan) != MF_OK);
        std::memcpy(map.data() + offset, &saved, 4);
    };
    reject_word(36, 5);  // Bad recipe word count.
    reject_word(directory + 12, guest_entry);  // Unsorted entries.
    reject_word(directory + 12, 0x2000);  // Unmapped guest.
    reject_word(directory + 16, 1);  // Noncanonical recipe offset.
    reject_word(directory + 20, 1);  // Cannot borrow a prefix of another slice.
    reject_word(recipe, 0xff);  // Unknown kind.
    for (uint32_t reserved : {0, 12, 16, 17, 28})
        reject_word(recipe, 1 | reserved << 8);
    assert(bind());
#ifdef __aarch64__
    // The patch defines a cached base. The next hot body must see it.
    host[6] = 0xcb1c0080;  // sub x0, x4, x28
    host[7] = 0xd65f03c0;  // ret
    const uint32_t base_write = 0xe3a00025;  // mov r0, #37
    assert(sr_mod_patch_resolve("game", 4, &original, &base_write, 4, &plan) == MF_OK);
    assert(plan.count == 2);
    const auto commit = [&] {
        for (size_t i = 0; i < plan.count; ++i) {
            const auto& edit = plan.edits[i];
            assert(std::memcmp(edit.address, edit.expected_bytes, edit.byte_count) == 0);
            std::memcpy(edit.address, edit.replacement_bytes, edit.byte_count);
        }
        __builtin___clear_cache(reinterpret_cast<char*>(host), reinterpret_cast<char*>(host + 9));
    };
    commit();
    const auto entry = reinterpret_cast<uint64_t (*)(uint32_t)>(host + 5);
    assert(entry(0) == 37 + 12);
    // An already installed island must enter a later patch with exact homes.
    const uint32_t later_patch = 0xe2800024;  // add r0, r0, #36
    assert(sr_mod_patch_resolve("game", 8, &original, &later_patch, 4, &plan) == MF_OK);
    assert(plan.count == 2);
    commit();
    assert(entry(0) == 73);

    // A patch can change the high guest lane from which hot code rebuilds
    // its low-lane scratch. A second island reads the same canonical lane.
    const auto reset_fp = [&] {
        host[5] = host[6] = 0xd503201f;
        host[7] = 0x0e143ce0;  // mov w0, v7.s[2]
        host[8] = 0xd65f03c0;
        for (uint32_t guest : {guest_entry + 4, guest_entry + 8})
            std::memcpy(window + guest, &original, 4);
        assert(bind());
    };
    const uint32_t lane_write = 0xeef7fa08;  // vmov.f32 s31, #1.5
    const uint32_t lane_read = 0xeeb0fa6f;   // vmov.f32 s30, s31
    const uint32_t lane_value = 0x3fc00000;
    const auto apply = [&](uint32_t offset, const uint32_t& instruction) {
        assert(sr_mod_patch_resolve("game", offset, &original, &instruction, 4, &plan) == MF_OK);
        assert(plan.count == 2);
        commit();
    };
    reset_fp();
    host[6] = 0x1e260200;  // fmov w0, s16
    host[7] = 0xd65f03c0;
    apply(4, lane_write);
    assert(entry(0) == lane_value);
    for (bool write_first : {false, true}) {
        reset_fp();
        if (write_first) {
            apply(4, lane_write);
            apply(8, lane_read);
        } else {
            apply(8, lane_read);
            apply(4, lane_write);
        }
        assert(entry(0) == lane_value);
    }
#endif
    assert(!munmap(host, 4096));
}
