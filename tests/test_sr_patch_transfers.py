"""Execute the real patch lowerer against independent ARM instructions."""
import ctypes
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

from unicorn import Uc, UC_ARCH_ARM, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_INTR
from unicorn import arm_const as arm, arm64_const as a64

from armport.sr_vfp_layout import PACKED, SCALAR_LANES, comparable_view, guest_view, host_image
from tests.configured_paths import MOD_CPP_DIR, available

ROOT = Path(__file__).resolve().parents[1]
CPP = MOD_CPP_DIR
HOST_REGS = (0, 1, 2, 3, 19, 20, 21, 22, 23, 24, 25, 26, 9, 27, 10)
LAYOUTS = {0: PACKED, 1: SCALAR_LANES}


@unittest.skipUnless(shutil.which('g++') and available(CPP), 'native compiler and ARMPORT_MOD_CPP_DIR required')
class PatchTransfers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix='sr-patch-transfers-')
        root = Path(cls.tmp.name)
        (root/'android').mkdir()
        (root/'android/log.h').write_text('#define ANDROID_LOG_ERROR 6\nextern "C" int __android_log_print(int,const char*,const char*,...);\n')
        (root/'check.cpp').write_text(r'''
#include "sr_mod_patch.cpp"
extern "C" {
uint32_t sr_rt_region_cache_enabled = 1;
void sr_hook_entry_common() {}
void* sr_rt_window_base() { return nullptr; }
int sr_rt_window_readable(uint32_t,uint32_t) { return 0; }
void* sr_rt_guest_entry(uint32_t) { return nullptr; }
uint32_t sr_rt_guest_vfp_layout(uint32_t) { return 0; }
sr_thread_context* sr_rt_thread_context_current() { return nullptr; }
int __android_log_print(int,const char*,const char*,...) { return 0; }
int lower(uint32_t instruction, uint32_t layout, uint32_t* output) {
    bound_vfp_layout = layout;
    Span span{0x1000,&instruction,1,0,{false}};
    Translator translator{span};
    if (translator.one(instruction,0x1000,0)==Step::kReject) return 0;
    std::memcpy(output,translator.code.words.data(),translator.code.words.size()*4);
    return static_cast<int>(translator.code.words.size()*4);
}
}
uintptr_t sr_mod_compat_import_host(uint32_t) { return 0; }
''')
        library = root/'check.so'
        result = subprocess.run(['g++', '-std=c++17', '-shared', '-fPIC', '-O2', '-Wall', '-Wextra', '-Werror',
            '-Wno-missing-field-initializers', '-I'+str(root), '-I'+str(CPP),
            '-I'+str(ROOT/'native/sr_hook'), '-I'+str(ROOT/'native/sr_runtime'), str(root/'check.cpp'),
            '-pthread', '-o', str(library)], capture_output=True, text=True, timeout=60)
        if result.returncode:
            cls.tmp.cleanup()
            raise AssertionError(result.stderr[-4000:])
        cls.library = ctypes.CDLL(str(library))
        cls.library.lower.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def lower(self, word, layout=0):
        output = (ctypes.c_uint32*1024)()
        size = self.library.lower(word, layout, output)
        return bytes(output)[:size]

    def execute(self, word, lowered, base, *, flags=0xA0000000, address=0x28080, layout=0):
        initial = bytes((i*37+5)&255 for i in range(0x10000))
        values = [0x10203040+i*0x101 for i in range(15)]
        if base < 15: values[base] = address
        source = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        target = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        # The guest code page, literals after the word, is also in the target's window.
        page = struct.pack('<I', word) + bytes((i*11+3)&255 for i in range(4092))
        for machine, code, memory in ((source, page, 0x20000), (target, lowered, 0x100020000)):
            machine.mem_map(0x1000, 4096)
            machine.mem_write(0x1000, code)
            machine.mem_map(memory, len(initial))
            machine.mem_write(memory, initial)
        target.mem_map(0x100001000, 4096)
        target.mem_write(0x100001000, page)
        # ARM32 d(2k), d(2k+1) are the two halves of v(k).
        source.reg_write(arm.UC_ARM_REG_C1_C0_2, 0xf00000)
        source.reg_write(arm.UC_ARM_REG_FPEXC, 0x40000000)
        target.reg_write(a64.UC_ARM64_REG_CPACR_EL1, 0x300000)
        doubles = [0x0123456789abcdef ^ i*0x1010101010101 for i in range(32)]
        for index, value in enumerate(doubles):
            source.reg_write(getattr(arm, f'UC_ARM_REG_D{index}'), value)
        view = b''.join(value.to_bytes(8, 'little') for value in doubles)
        image = bytearray(host_image(view, LAYOUTS[layout]))
        if layout:
            # Vacated packed lanes hold unrelated values on hardware.
            for vector, lane in ((2, 1), (2, 2), (2, 3), (3, 1), (3, 2), (3, 3)):
                image[16*vector+4*lane:16*vector+4*lane+4] = (0xdead0000 | 16*vector+lane).to_bytes(4, 'little')
        for index in range(16):
            target.reg_write(getattr(a64, f'UC_ARM64_REG_Q{index}'),
                             int.from_bytes(image[16*index:16*index+16], 'little'))
        # Select the ARM user register bank before initializing SP/LR.
        source.reg_write(arm.UC_ARM_REG_CPSR, flags|0x10)
        for index, value in enumerate(values):
            source.reg_write(getattr(arm,'UC_ARM_REG_R'+str(index)) if index < 13 else
                             (arm.UC_ARM_REG_SP if index==13 else arm.UC_ARM_REG_LR), value)
            target.reg_write(getattr(a64,'UC_ARM64_REG_W'+str(HOST_REGS[index])), value)
        target.reg_write(a64.UC_ARM64_REG_NZCV,flags)
        target.reg_write(a64.UC_ARM64_REG_X28,0x100000000)
        source.emu_start(0x1000,0x1004)
        target.emu_start(0x1000,0x1000+len(lowered))
        for index in range(15):
            reg = getattr(arm,'UC_ARM_REG_R'+str(index)) if index < 13 else (
                arm.UC_ARM_REG_SP if index==13 else arm.UC_ARM_REG_LR)
            self.assertEqual(source.reg_read(reg), target.reg_read(getattr(a64,'UC_ARM64_REG_W'+str(HOST_REGS[index]))),
                             f'guest r{index} for {word:08x}')
        self.assertEqual(source.reg_read(arm.UC_ARM_REG_CPSR)&0xf0000000, target.reg_read(a64.UC_ARM64_REG_NZCV))
        self.assertEqual(bytes(source.mem_read(0x20000,len(initial))), bytes(target.mem_read(0x100020000,len(initial))))
        final = guest_view(b''.join(target.reg_read(getattr(a64, f'UC_ARM64_REG_Q{index}'))
                                    .to_bytes(16, 'little') for index in range(16)), LAYOUTS[layout])
        expected = b''.join(source.reg_read(getattr(arm, f'UC_ARM_REG_D{index}')).to_bytes(8, 'little')
                            for index in range(32))
        expected = comparable_view(expected, LAYOUTS[layout])
        for index in range(32):
            self.assertEqual(final[8*index:8*index+8], expected[8*index:8*index+8],
                             f'guest d{index} for {word:08x}')

    def test_all_address_modes_load_store_writeback_and_base_alias(self):
        for up in (0,1):
            for pre in (0,1):
                for load in (0,1):
                    for wb in (0,1):
                        for base in (3,12,13):
                            for alias in (False,True):
                                if alias and wb: continue
                                registers = 0x4091 | ((1<<base) if alias else 0)
                                word = 0xe8000000 | pre<<24 | up<<23 | wb<<21 | load<<20 | base<<16 | registers
                                with self.subTest(word=hex(word)):
                                    lowered = self.lower(word)
                                    self.assertTrue(lowered)
                                    self.execute(word,lowered,base)

    def test_real_party_ldm_and_predicated_execution_preserve_flags(self):
        for cond in (0,1,10,11,14):
            word = 0x0893000c | cond<<28
            lowered = self.lower(word)
            self.assertTrue(lowered)
            for flags in (0,0x60000000,0x90000000): self.execute(word,lowered,3,flags=flags)

    def test_unsupported_near_misses_are_rejected(self):
        for word in (0xe893800c,0xe8930000,0xe8d3000c,0xe8b3000c,0xe89f000c):
            with self.subTest(word=hex(word)): self.assertFalse(self.lower(word))

    def test_misalignment_traps_before_any_guest_state_change(self):
        for word in (0xe8b34091, 0xe9234091, 0xed930a00, 0xed830b00):
            machine = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            machine.mem_map(0x1000, 4096)
            machine.mem_write(0x1000, self.lower(word))
            machine.mem_map(0x100020000, 4096)
            initial = bytes([0xa5])*4096
            machine.mem_write(0x100020000, initial)
            values = [0x20001 if index == 3 else 0x123400+index for index in range(15)]
            for host, value in zip(HOST_REGS, values):
                machine.reg_write(getattr(a64, 'UC_ARM64_REG_W'+str(host)), value)
            machine.reg_write(a64.UC_ARM64_REG_X28, 0x100000000)
            machine.reg_write(a64.UC_ARM64_REG_NZCV, 0xa0000000)
            traps = []
            def trap(uc, number, data):
                pc = uc.reg_read(a64.UC_ARM64_REG_PC)
                traps.append(struct.unpack('<I', uc.mem_read(pc, 4))[0])
                uc.emu_stop()
            machine.hook_add(UC_HOOK_INTR, trap)
            machine.emu_start(0x1000, 0x1000+len(self.lower(word)))
            self.assertEqual(traps, [0xd4200000 | 32800 << 5])
            self.assertEqual(machine.reg_read(a64.UC_ARM64_REG_X12), 0x100020001)
            for host, value in zip(HOST_REGS, values):
                self.assertEqual(machine.reg_read(getattr(a64, 'UC_ARM64_REG_W'+str(host))), value)
            self.assertEqual(machine.reg_read(a64.UC_ARM64_REG_NZCV), 0xa0000000)
            self.assertEqual(bytes(machine.mem_read(0x100020000, 4096)), initial)
        # Failed predicates suppress even the alignment fault.
        for word in (0x08934091, 0x0d930a00):
            self.execute(word, self.lower(word), 3, flags=0, address=0x28081)

    def test_vfp_loads_and_stores_every_lane_base_and_direction(self):
        for load in (0, 1):
            for wide, numbers in ((0, (0, 1, 2, 3, 5, 30, 31)), (1, (0, 1, 15, 16, 31))):
                for number in numbers:
                    vd, d = (number & 15, number >> 4) if wide else (number >> 1, number & 1)
                    for base, up, imm in ((3, 1, 0), (3, 0, 0x20), (13, 1, 0xff), (15, 1, 0xf5), (15, 0, 2)):
                        if base == 15 and not load: continue
                        word = 0xed000a00 | up<<23 | d<<22 | load<<20 | base<<16 | vd<<12 | wide<<8 | imm
                        with self.subTest(word=hex(word)):
                            lowered = self.lower(word)
                            self.assertTrue(lowered)
                            self.execute(word, lowered, base)

    def test_scalar_lanes_transfers_reach_every_moved_home(self):
        for load in (0, 1):
            for wide, numbers in ((0, range(32)), (1, range(16))):
                for number in numbers:
                    vd, d = (number & 15, number >> 4) if wide else (number >> 1, number & 1)
                    for base, up, imm in ((3, 1, 0), (13, 0, 0x20), (15, 1, 0xf5)):
                        if base == 15 and not load: continue
                        word = 0xed000a00 | up<<23 | d<<22 | load<<20 | base<<16 | vd<<12 | wide<<8 | imm
                        with self.subTest(word=hex(word)):
                            lowered = self.lower(word, 1)
                            self.assertTrue(lowered)
                            self.execute(word, lowered, base, layout=1)
        # Guest d16-d31 have no storage in the scalar-lanes layout.
        for word in (0xedd30b00, 0xedc30b00, 0xeddf0b02):
            with self.subTest(word=hex(word)):
                self.assertTrue(self.lower(word))
                self.assertFalse(self.lower(word, 1))

    def test_scalar_lanes_moves_follow_both_homes(self):
        pairs = ((9, 2), (2, 9), (13, 15), (8, 12), (11, 0), (31, 10), (14, 14))
        for layout in (0, 1):
            for dest, source in pairs:
                word = (0xeeb00a40 | (dest & 1) << 22 | (dest >> 1) << 12 |
                        (source & 1) << 5 | source >> 1)
                with self.subTest(layout=layout, word=hex(word)):
                    self.execute(word, self.lower(word, layout), 3, layout=layout)
            for dest in (8, 9, 10, 11, 12, 13, 14, 15):
                word = 0xeeb70a00 | (dest & 1) << 22 | (dest >> 1) << 12  # vmov.f32 sD, #1.0
                with self.subTest(layout=layout, word=hex(word)):
                    self.execute(word, self.lower(word, layout), 3, layout=layout)

    def test_scalar_lanes_split_double_traps_before_either_half(self):
        for word in (0xed935b00, 0xed836b00):  # vldr d5, [r3]; vstr d6, [r3]
            machine = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            lowered = self.lower(word, 1)
            machine.mem_map(0x1000, 4096)
            machine.mem_write(0x1000, lowered)
            machine.mem_map(0x100020000, 4096)
            initial = bytes([0xa5])*4096
            machine.mem_write(0x100020000, initial)
            machine.reg_write(a64.UC_ARM64_REG_W3, 0x20002)
            machine.reg_write(a64.UC_ARM64_REG_X28, 0x100000000)
            vectors = [0x1111_0000_2222_0000_3333_0000_4444_0000 + index for index in range(16)]
            for index, value in enumerate(vectors):
                machine.reg_write(getattr(a64, f'UC_ARM64_REG_Q{index}'), value)
            traps = []
            def trap(uc, number, data):
                traps.append(uc.reg_read(a64.UC_ARM64_REG_PC))
                uc.emu_stop()
            machine.hook_add(UC_HOOK_INTR, trap)
            machine.emu_start(0x1000, 0x1000+len(lowered))
            self.assertEqual(len(traps), 1)
            self.assertEqual(bytes(machine.mem_read(0x100020000, 4096)), initial)
            for index, value in enumerate(vectors):
                self.assertEqual(machine.reg_read(getattr(a64, f'UC_ARM64_REG_Q{index}')), value)

    def test_pistol_aim_patch_pair_runs_under_both_predicates(self):
        # engine_parity: cmpne r0, #16; vldreq s2, [pc, #0x3d4].
        for word in (0x13500010, 0x0d9f1af5):
            lowered = self.lower(word)
            self.assertTrue(lowered)
            for flags in (0, 0x40000000, 0x60000000):
                with self.subTest(word=hex(word), flags=hex(flags)):
                    self.execute(word, lowered, 3, flags=flags)

    def test_vfp_near_misses_are_rejected(self):
        # vpush, vldmia, vldmia!, vmov s0,r0, ldc p14, unconditional vldr.
        for word in (0xed2d8b04, 0xec930a02, 0xecb30b02, 0xee000a10, 0xed9e5e00, 0xfd9f1af5):
            with self.subTest(word=hex(word)): self.assertFalse(self.lower(word))


if __name__ == '__main__':
    unittest.main()
