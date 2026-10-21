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

ROOT = Path(__file__).resolve().parents[1]
CPP = Path('/workspace/android-mod-starter/src/app/src/main/cpp')
HOST_REGS = (0, 1, 2, 3, 19, 20, 21, 22, 23, 24, 25, 26, 9, 27, 10)


@unittest.skipUnless(shutil.which('g++') and CPP.exists(), 'native compiler and starter required')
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
sr_thread_context* sr_rt_thread_context_current() { return nullptr; }
int __android_log_print(int,const char*,const char*,...) { return 0; }
int lower(uint32_t instruction, uint32_t* output) {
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
        cls.library.lower.argtypes = [ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def lower(self, word):
        output = (ctypes.c_uint32*1024)()
        size = self.library.lower(word, output)
        return bytes(output)[:size]

    def execute(self, word, lowered, base, *, flags=0xA0000000, address=0x28080):
        initial = bytes((i*37+5)&255 for i in range(0x10000))
        values = [0x10203040+i*0x101 for i in range(15)]
        values[base] = address
        source = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        target = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        for machine, code, memory in ((source, struct.pack('<I',word), 0x20000),
                                      (target, lowered, 0x100020000)):
            machine.mem_map(0x1000, 4096)
            machine.mem_write(0x1000, code)
            machine.mem_map(memory, len(initial))
            machine.mem_write(memory, initial)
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
        for word in (0xe8b34091, 0xe9234091):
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
        word = 0x08934091
        self.execute(word, self.lower(word), 3, flags=0, address=0x28081)


if __name__ == '__main__':
    unittest.main()
