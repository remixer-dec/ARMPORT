"""Exercise near-allocation gap scanning and the early reserve without reserving a process range."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which('g++'), 'native compiler required')
class NearMemory(unittest.TestCase):
    def test_narrow_holes_ignored_hints_and_mapping_races(self):
        source = r'''
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <sys/mman.h>
#include <unistd.h>
static uintptr_t answer;
static unsigned calls, releases;
static void* fake_map(void* hint, size_t, int protection, int flags, int, off_t) {
    assert(protection == (PROT_READ | PROT_WRITE));
    assert(flags == (MAP_PRIVATE | MAP_ANONYMOUS)); // Never clobber mappings.
    ++calls;
    return reinterpret_cast<void*>(answer ? answer : reinterpret_cast<uintptr_t>(hint));
}
static int fake_unmap(void*, size_t) { ++releases; return 0; }
#define mmap fake_map
#define munmap fake_unmap
#include "sr_near_memory.h"
#undef mmap
#undef munmap
int main() {
    for (size_t page : {4096U, 16384U}) {
        const uintptr_t begin = 0x40000000, hole = begin + page;
        FILE* maps = tmpfile(); assert(maps);
        fprintf(maps, "%lx-%lx rw-p 0 0 0\n%lx-%lx r-xp 0 0 0\n",
                begin, hole, hole + page, begin + 0x200000);
        rewind(maps);
        calls = releases = 0; answer = 0;
        assert(sr_near_gaps(maps, page, begin, begin + 0x200000) == reinterpret_cast<void*>(hole));
        assert(calls == 1 && releases == 0); // A hole missed by the old MiB grid.
        rewind(maps); answer = begin + 0x200000;
        assert(!sr_near_gaps(maps, page, begin, begin + 0x200000));
        assert(calls == 2 && releases == 1); // Kernel ignored hint / hole raced.
        fclose(maps);
        answer = hole;
        assert(!sr_near_try(hole, page + 1, begin, hole + page));
        assert(releases == 2); // Entire reservation must fit, not just its base.
    }
    assert(!sr_map_near(0x40000000, 0x60000000, 4096)); // No common branch range.
    assert(!sr_map_near(2, 1, 4096));
    assert(!sr_map_near(0x40000000, 0x40000000, 0));
    assert(!sr_map_near(0x40000000, 0x40000000, SIZE_MAX));
    for (size_t page : {4096U, 16384U}) {
        const uintptr_t at = 0x40000000, reach = uintptr_t{128} << 20;
        uint8_t* const base = reinterpret_cast<uint8_t*>(at);
        sr_near_reserve reserve{base, 3 * page, 0};
        assert(sr_near_take(&reserve, at + 0x100000, at + 0x100040, 100, page) == base);
        assert(sr_near_take(&reserve, at + 0x100000, at + 0x100040, page + 1, page) == base + page);
        assert(reserve.used == 3 * page); // Whole pages, in order, each once.
        assert(!sr_near_take(&reserve, at + 0x100000, at + 0x100040, 1, page) && reserve.used == 3 * page);
        sr_near_reserve edge{base, 4 * page, 0};
        assert(!sr_near_take(&edge, at + reach + page, at + reach + page, 1, page));
        assert(sr_near_take(&edge, at + reach, at + reach, 1, page) == base); // Last backward B.
        assert(!sr_near_take(&edge, at - reach, at - reach, 1, page) && edge.used == page);
        assert(sr_near_take(&edge, at - reach + 2 * page + 4, at - reach + 2 * page + 4, 1, page) ==
               base + page); // The page's last byte within forward reach.
        sr_near_reserve none{nullptr, 0, 0};
        assert(!sr_near_take(&none, at, at, 1, page));
        sr_near_reserve wide{base, 4 * page, 0};
        assert(!sr_near_take(&wide, at, at + 2 * reach, 1, page) && wide.used == 0); // No common range.
    }
}
'''
        with tempfile.TemporaryDirectory(prefix='sr-near-memory-') as folder:
            path = Path(folder)
            (path/'check.cpp').write_text('#include <initializer_list>\n' + source)
            build = subprocess.run(['g++', '-std=c++17', '-Wall', '-Wextra', '-Werror',
                                    '-I'+str(ROOT/'native/sr_hook'), str(path/'check.cpp'),
                                    '-o', str(path/'check')], capture_output=True, text=True, timeout=30)
            self.assertEqual(build.returncode, 0, build.stderr)
            result = subprocess.run([str(path/'check')], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
