"""Check the production collision repair against original ARM source behavior."""
import ctypes
from pathlib import Path
import random
import re
import shutil
import struct
import subprocess
import tempfile
import unittest

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn import arm_const as arm

from tests.configured_paths import MOD_CPP_DIR, available
from tools.sr_body_merge_probe import BODIES, replay

ROOT = Path(__file__).resolve().parents[1]
CPP = MOD_CPP_DIR
SOURCE = ROOT/'armport-workspace/runs/sr-c4-eh-20261001-v1/inputs/libMBExpMobile.so'
UNIT = CPP/'mods/builtin/flaw_audit_body_merge.cpp' if CPP else None

RUNTIME = r'''
#pragma once
#include <cstdint>
#include <cstddef>
namespace modframework {
struct Runtime {
    static Runtime& instance();
    std::uintptr_t game_memory_base() const;
    void* resolve_built_in_game_data(const char*, const char*, std::uintptr_t, std::size_t, bool);
    void* resolve_built_in_game_function(const char*, const char*, std::uintptr_t);
    bool hook_built_in_function(const char*, const char*, std::uintptr_t, void*, void**);
    bool patch_built_in_bytes(const char*, const char*, std::uintptr_t, const void*, const void*, std::size_t, bool*);
};
void log_built_in(const char*, int, const char*, ...);
}
'''

HARNESS = r'''
#include <algorithm>
#include <cassert>
#include <climits>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <utility>
#include <thread>
#include <map>
#include <sys/mman.h>
static std::uint8_t* window;
static std::size_t heap_cursor;
static std::map<void*, std::size_t> live;
// Model the pipeline's allocator routing: exported C allocations live inside
// the guest window, while the Query record itself remains a native object.
namespace std {
void* test_realloc(void* old, size_t size) {
    const size_t offset = heap_cursor;
    heap_cursor += (size + 15) & ~size_t(15);
    assert(heap_cursor < 0x2000000);
    void* result = window + offset;
    if (old) {
        assert(live.count(old));
        memcpy(result, old, min(size, live.at(old)));
        live.erase(old);
    }
    live[result] = size;
    return result;
}
void test_free(void* value) { if (value) assert(live.erase(value) == 1); }
}
#define realloc test_realloc
#define free test_free
#include "mods/builtin/flaw_audit_body_merge.cpp"
#undef realloc
#undef free
using namespace builtin::flaw_audit_fixes;
// The active query lives in the unit's per-thread record.
#define current_query (modframework::thread_state<ThreadState>().current_query)
static unsigned hook_count, patch_count, fail_hook, fail_patch;
static bool bad_word;
static std::map<std::uintptr_t, std::uint32_t> words;
namespace modframework {
void log_built_in(const char*, int, const char*, ...) {}
namespace detail {
// One record per type and thread, as the runtime's thread-state table does.
void* get_thread_state(ThreadStateType& type) {
    thread_local std::map<ThreadStateType*, void*> records;
    void*& record = records[&type];
    if (!record) { record = std::aligned_alloc(type.alignment, (type.size + type.alignment - 1) / type.alignment * type.alignment); type.construct(record); }
    return record;
}
}
Runtime& Runtime::instance() { static Runtime runtime; return runtime; }
std::uintptr_t Runtime::game_memory_base() const { return reinterpret_cast<std::uintptr_t>(window); }
void* Runtime::resolve_built_in_game_function(const char*, const char*, std::uintptr_t offset) {
    return reinterpret_cast<void*>(0x10000000 + offset);
}
void* Runtime::resolve_built_in_game_data(const char*, const char*, std::uintptr_t offset, std::size_t size, bool write) {
    assert(size == 4 && !write);
    return &words.at(offset);
}
bool Runtime::hook_built_in_function(const char*, const char*, std::uintptr_t, void*, void** next) {
    if (++hook_count == fail_hook) return false;
    *next = reinterpret_cast<void*>(1);
    return true;
}
bool Runtime::patch_built_in_bytes(const char*, const char*, std::uintptr_t offset,
                                  const void* expected, const void* replacement, std::size_t size, bool* applied) {
    assert(size == 4 && words.at(offset) == *static_cast<const std::uint32_t*>(expected));
    *applied = false;
    if (++patch_count == fail_patch) return false;
    words.at(offset) = *static_cast<const std::uint32_t*>(replacement);
    *applied = true;
    return true;
}
}
// The recompiled scene-visibility path is a separate unit; the harness takes
// the original route, which never reaches the game in this model.
namespace builtin::engine_recompile {
bool scene_visibility_if_enabled(void*, const void*, const void*, float, void*, bool&) { return false; }
}
static Query* query;
static int total;
extern "C" {
void open_query() {
    assert(!query && live.empty());
    if (!window) {
        window = static_cast<std::uint8_t*>(mmap(nullptr, 0x2000000, PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
        assert(window != MAP_FAILED);
    }
    heap_cursor = 0x1200000;
    total = 0;
    query = new Query(0);
}
void close_query() { delete query; query = nullptr; assert(live.empty() && !current_query); }
std::uint32_t* merge(unsigned count, const std::uint32_t* ids, unsigned excluded_count, const std::uint32_t* excluded) {
    assert(query && count < 50000);
    std::memset(window + 0x100000, 0, 0x1000000);
    for (unsigned i = 0; i < count; ++i) {
        assert(ids[i] < 50000);
        const std::uint32_t address = 0x100000 + ids[i] * 0x140;
        std::memcpy(window + 0x10000 + 4 * i, &address, 4);
    }
    for (unsigned i = 0; i < excluded_count; ++i) {
        const std::uint32_t flags = 1;
        std::memcpy(window + 0x100000 + excluded[i] * 0x140 + 8, &flags, 4);
    }
    const std::uint32_t node[2] = {0x10000, 0x10000 + 4 * count};
    return merge_values(query, const_cast<std::uint32_t*>(node), 1, &total);
}
int result_size() { return total; }
void scopes() {
    assert(current_query == query);
    { Query nested(1); assert(current_query == &nested && nested.parent == query); }
    assert(current_query == query);
    std::thread thread([] { assert(!current_query); Query other(2); assert(current_query == &other); });
    thread.join(); assert(current_query == query);
}
void activation(unsigned hook_failure, unsigned patch_failure, bool mismatch) {
    ready = false; hook_count = patch_count = 0;
    fail_hook = hook_failure; fail_patch = patch_failure; bad_word = mismatch;
    words.clear();
    for (const auto& patch : kListPatches) words[patch.offset] = patch.stock;
    if (bad_word) words.begin()->second ^= 1;
    const bool success = activate_body_merge("test");
    assert(success == !(fail_hook || fail_patch || bad_word));
    assert(ready == success);
    if (bad_word) { assert(!hook_count && !patch_count); return; }
    for (const auto& patch : kListPatches)
        assert(words.at(patch.offset) == (success ? patch.replacement : patch.stock));
    if (fail_hook) assert(!patch_count);
}
}
'''


@unittest.skipUnless(shutil.which('g++') and available(UNIT), 'native compiler and ARMPORT_MOD_CPP_DIR required')
class BodyMerge(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='sr-body-merge-review-')
        path = Path(cls.temp.name)
        (path/'modframework').mkdir()
        (path/'modframework/runtime.h').write_text(RUNTIME)
        (path/'android').mkdir()
        (path/'android/log.h').write_text('#pragma once\n#define ANDROID_LOG_WARN 5\n')
        (path/'modframework/policy.h').write_text('#pragma once\nnamespace modframework { inline constexpr char kGameLibrary[] = "game"; }\n')
        (path/'check.cpp').write_text(HARNESS)
        build = subprocess.run(['g++', '-std=c++17', '-shared', '-fPIC', '-O2', '-pthread',
                                '-Wall', '-Wextra', '-Werror', '-I'+str(path), '-I'+str(CPP),
                                str(path/'check.cpp'), '-o', str(path/'check.so')],
                               capture_output=True, text=True, timeout=60)
        if build.returncode:
            cls.temp.cleanup()
            raise AssertionError(build.stderr[-4000:])
        cls.library = ctypes.CDLL(str(path/'check.so'))
        word = ctypes.POINTER(ctypes.c_uint32)
        cls.library.merge.argtypes = [ctypes.c_uint, word, ctypes.c_uint, word]
        cls.library.merge.restype = word
        cls.library.activation.argtypes = [ctypes.c_uint, ctypes.c_uint, ctypes.c_bool]

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        self.library.open_query()

    def tearDown(self):
        self.library.close_query()

    def merge(self, incoming, excluded=()):
        incoming, excluded = tuple(incoming), tuple(excluded)
        result = self.library.merge(len(incoming), (ctypes.c_uint32*len(incoming))(*incoming),
                                    len(excluded), (ctypes.c_uint32*len(excluded))(*excluded))
        return tuple((result[i]-0x100000)//0x140 for i in range(self.library.result_size()))

    @unittest.skipUnless(SOURCE.exists(), 'frozen ARM32 game source required')
    def test_matches_source_across_overlap_duplicates_exclusions_and_empty_nodes(self):
        rng = random.Random(1387)
        existing = ()
        for _ in range(35):
            incoming = sorted(rng.choices(range(48), k=rng.randrange(30)))
            excluded = rng.sample(range(48), k=rng.randrange(15))
            expected = replay(SOURCE, incoming, existing, excluded=excluded)
            actual = self.merge(incoming, excluded)
            self.assertEqual(tuple(BODIES + i*0x140 for i in actual), expected['result'])
            self.assertTrue(expected['saved_return_intact'])
            existing = actual

    def test_dense_queries_keep_every_body_and_preserve_scope_lifetimes(self):
        self.assertEqual(self.merge(range(8190)), tuple(range(8190)))
        self.library.scopes()
        self.assertEqual(self.merge(range(8190, 8290)), tuple(range(8290)))
        self.assertEqual(self.merge(range(30000)), tuple(range(30000)))
        self.assertEqual(self.merge((), range(30000)), tuple(range(30000)))
        self.assertEqual(self.merge(range(30000, 40000)), tuple(range(40000)))

    def test_activation_preflight_and_every_partial_failure_roll_back(self):
        self.library.activation(0, 0, True)
        for failure in range(1, 7): self.library.activation(failure, 0, False)
        for failure in range(1, 13): self.library.activation(0, failure, False)
        self.library.activation(0, 0, False)


@unittest.skipUnless(SOURCE.exists() and available(UNIT), 'frozen source and ARMPORT_MOD_CPP_DIR required')
class BodyMergeSourcePatches(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.patches = [tuple(int(item, 16) for item in row) for row in
                       re.findall(r'\{(0x[0-9A-F]+), (0x[0-9A-F]+), (0x[0-9A-F]+)\}', UNIT.read_text())]
        with SOURCE.open('rb') as stream:
            elf = ELFFile(stream)
            text = elf.get_section_by_name('.text')
            cls.text, cls.base = text.data(), text['sh_addr']

    def test_stock_words_and_all_source_callers_have_manifest_declarations(self):
        self.assertEqual(len(self.patches), 12)
        manifest = (CPP.parent/'kotlin/com/taleworlds/mbwarband/mods/BuiltInMods.kt').read_text()
        decoder = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        decoder.skipdata = True
        calls = [i.address for i in decoder.disasm(self.text, self.base)
                 if i.mnemonic == 'bl' and i.op_str == '#0xae7f8']
        self.assertEqual(set(calls), {0x5aff0, 0x74e48, 0x2d9cf8, 0x2ddbd0, 0x326908})
        for offset, stock, _ in self.patches:
            self.assertEqual(struct.unpack_from('<I', self.text, offset-self.base)[0], stock)
            self.assertRegex(manifest, r'patchHook\("[^"\n]+", 0x0*'+format(offset, 'x')+r', 4\)')
        for call in calls: self.assertIn(call+4, {p[0] for p in self.patches})

    def test_moved_loop_steps_and_returned_pointer_preserve_source_registers_and_flags(self):
        # Run the real caller fragments. Substitute only the helper's BL so a
        # heap list address can be returned, then check all unaffected registers.
        for start, call, step, held in [(0x5afe4, 0x5aff0, 10, 5), (0x74e38, 0x74e48, 10, 7),
                                        (0x2d9cec, 0x2d9cf8, 5, 11), (0x2ddbbc, 0x2ddbd0, 5, 11),
                                        (0x3268fc, 0x326908, 6, 10)]:
            states = []
            for patched in (False, True):
                uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                page = start & ~4095
                uc.mem_map(page, 8192)
                uc.mem_map(0x40000, 4096)
                uc.mem_write(0x40000, struct.pack('<I', 0x50000))
                uc.reg_write(arm.UC_ARM_REG_CPSR, 0xa0000010)
                for index in range(13): uc.reg_write(getattr(arm, 'UC_ARM_REG_R'+str(index)), 0x1000+index*0x100)
                uc.reg_write(arm.UC_ARM_REG_R0, 0 if start == 0x2ddbbc else 0x20000)
                uc.reg_write(arm.UC_ARM_REG_R1, 3)
                if start == 0x2ddbbc: uc.reg_write(arm.UC_ARM_REG_R3, 0x40000)
                uc.mem_write(start, self.text[start-self.base:call+8-self.base])
                if patched:
                    for offset, _, replacement in self.patches:
                        if start <= offset <= call+4: uc.mem_write(offset, struct.pack('<I', replacement))
                uc.mem_write(call, struct.pack('<I', 0xe1a00000)) # Skip BL; inject its return below.
                uc.emu_start(start, call)
                uc.reg_write(arm.UC_ARM_REG_R0, 0x60000)
                uc.emu_start(call, call+8)
                states.append(([uc.reg_read(getattr(arm, 'UC_ARM_REG_R'+str(i))) for i in range(13)],
                               uc.reg_read(arm.UC_ARM_REG_CPSR)))
            before, after = states
            self.assertEqual(after[0][held], 0x60000)
            for index in set(range(13)) - {held, 2}:
                self.assertEqual(before[0][index], after[0][index], f'{start:x}: r{index}')
            self.assertEqual(before[0][step], after[0][step])
            self.assertEqual(before[1], after[1])

    def test_camera_retains_heap_list_before_rebuilding_capsule(self):
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        start, end = 0x2d9d28, 0x2d9d3c
        uc.mem_map(start & ~4095, 4096)
        uc.mem_write(start, self.text[start-self.base:end-self.base])
        for offset, _, replacement in self.patches:
            if start <= offset < end: uc.mem_write(offset, struct.pack('<I', replacement))
        # VFP constant load is unrelated and requires enabling the coprocessor.
        uc.mem_write(0x2d9d34, struct.pack('<I', 0xe1a00000))
        uc.reg_write(arm.UC_ARM_REG_SP, 0x400000)
        uc.reg_write(arm.UC_ARM_REG_R11, 0x600000)
        uc.emu_start(start, end)
        self.assertEqual(uc.reg_read(arm.UC_ARM_REG_R8), 0x600000)
        self.assertEqual(uc.reg_read(arm.UC_ARM_REG_R11), 0x408098)
