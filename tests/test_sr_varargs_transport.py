"""ARM compiler va_arg controls and native AAPCS64 scalar transport."""
import os
import platform
import random
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[1]


class SrVarargsTransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='sr-varargs-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.output = Path(os.environ.get('ARMPORT_VARARGS_TEST_OUTPUT', cls.temp.name))
        cls.output.mkdir(parents=True, exist_ok=True)

    def build(self, name, command):
        built = subprocess.run(command, capture_output=True, text=True, timeout=60)
        (self.output / (name + '.log')).write_text(built.stdout + built.stderr)
        self.assertEqual(built.returncode, 0, built.stderr[-3000:])

    @unittest.skipUnless(platform.machine() == 'aarch64', 'native AAPCS64 required')
    def test_arm_source_controls_native_transport_and_boundaries(self):
        try:
            from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
            from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1,
                                          UC_ARM_REG_R2, UC_ARM_REG_R3,
                                          UC_ARM_REG_LR, UC_ARM_REG_SP, UC_ARM_REG_PC,
                                          UC_ARM_REG_C1_C0_2, UC_ARM_REG_FPEXC,
                                          UC_CPU_ARM_CORTEX_A15)
        except ImportError:
            self.skipTest('Unicorn required for independent ARM va_arg execution')
        for name in ('clang-19', 'arm-linux-gnueabihf-ld', 'gcc'):
            if not shutil.which(name):
                self.skipTest(name + ' required')
        obj = self.output / 'arm-source.o'
        elf = self.output / 'arm-source.elf'
        self.build('arm-compile', ['clang-19', '--target=armv7a-linux-androideabi24',
            '-marm', '-O2', '-ffreestanding', '-fno-stack-protector', '-fno-unwind-tables',
            '-fno-asynchronous-unwind-tables', '-Wall', '-Wextra', '-Werror',
            '-c', str(ROOT/'native/sr_marshal/tests/varargs_arm_source.c'), '-o', str(obj)])
        self.build('arm-link', ['arm-linux-gnueabihf-ld', '-Ttext=0x10000',
            '--entry=sr_test_arm_va_capture', str(obj), '-o', str(elf)])
        machine = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        machine.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
        machine.reg_write(UC_ARM_REG_C1_C0_2,
                          machine.reg_read(UC_ARM_REG_C1_C0_2) | (15 << 20))
        machine.reg_write(UC_ARM_REG_FPEXC, 1 << 30)
        with elf.open('rb') as stream:
            image = ELFFile(stream)
            segments = [segment for segment in image.iter_segments()
                        if segment['p_type'] == 'PT_LOAD' and segment['p_memsz']]
            pages = set()
            for segment in segments:
                low = segment['p_vaddr'] & ~4095
                high = (segment['p_vaddr'] + segment['p_memsz'] + 4095) & ~4095
                pages.update(range(low, high, 4096))
            self.assertTrue(pages)
            self.assertLess(max(pages), 0x30000, 'ARM fixture overlaps data region')
            for page in sorted(pages):
                machine.mem_map(page, 4096)
            for segment in segments:
                machine.mem_write(segment['p_vaddr'], segment.data())
            entry = image.header['e_entry']
            starts = image.get_section_by_name('.symtab').get_symbol_by_name('sr_test_arm_va_start')
            self.assertEqual(len(starts), 1)
            start_entry = starts[0]['st_value']
        machine.mem_map(0x30000, 0x50000)
        # The source bytes are deliberately not laid out using the adapter's
        # rules. The ARM compiler decides every value/offset through va_arg.
        rng = random.Random(0x325641)
        sequences = [[kind] for kind in range(7)]
        sequences += [[kind] * 128 for kind in range(7)]
        sequences += [[rng.randrange(7) for _ in range(n)] for n in range(0, 161, 4)]
        sequences += [[0, 5, 1, 4, 2, 6, 3] * 20, [6, 5, 6, 5, 0, 4] * 24]
        special = (0, 1 << 63, 0x7ff0000000000000, 0xfff0000000000000,
                   1, 0x7fefffffffffffff, 0x7ff8000000001234)
        specifications = [(types, None) for types in sequences]
        specifications += [([4, 5] * 80, bits) for bits in special]
        records = []
        for offset in (4, 8, 12, 32):
            for types, selected_bits in specifications:
                data = bytearray(rng.randbytes(4096))
                # Also exercise signed zero, infinity, subnormal, finite maxima
                # and NaN encodings without a Python float conversion.
                for i, bits in enumerate(special):
                    struct.pack_into('<Q', data, offset + i*16, bits)
                if selected_bits is not None:
                    data[:] = struct.pack('<Q', selected_bits) * (len(data)//8)
                machine.mem_write(0x40000, bytes(data))
                machine.mem_write(0x30000, struct.pack('<' + 'I'*len(types), *types))
                machine.mem_write(0x50000, b'\xa5' * (len(types)*8))
                machine.reg_write(UC_ARM_REG_R0, 0x50000)
                machine.reg_write(UC_ARM_REG_R1, 0x40000 + offset)
                machine.reg_write(UC_ARM_REG_R2, 0x30000)
                machine.reg_write(UC_ARM_REG_R3, len(types))
                machine.reg_write(UC_ARM_REG_LR, 0x70000)
                machine.reg_write(UC_ARM_REG_SP, 0x68000)
                machine.emu_start(entry, 0x70000, count=200000)
                self.assertEqual(machine.reg_read(UC_ARM_REG_PC), 0x70000,
                                 'ARM source did not return before the instruction budget')
                expected = bytes(machine.mem_read(0x50000, len(types)*8))
                records.append((types, offset, data, expected))
        start_types = [0, 1, 2, 4, 6, 5, 3, 0, 4]
        for first in (0, 1, 0x80000000, 0xffffffff):
            for second in (0, 1, 0x80000000, 0xffffffff):
                machine.mem_write(0x68000, rng.randbytes(256))
                machine.mem_write(0x50000, b'\xa5' * (len(start_types)*8))
                machine.reg_write(UC_ARM_REG_R0, 0x50000)
                machine.reg_write(UC_ARM_REG_R1, 0x31000)
                machine.reg_write(UC_ARM_REG_R2, first)
                machine.reg_write(UC_ARM_REG_R3, second)
                machine.reg_write(UC_ARM_REG_LR, 0x70000)
                machine.reg_write(UC_ARM_REG_SP, 0x68000)
                machine.emu_start(start_entry, 0x70000, count=200000)
                self.assertEqual(machine.reg_read(UC_ARM_REG_PC), 0x70000)
                start = struct.unpack('<I', machine.mem_read(0x31000, 4))[0]
                offset = start - 0x67800
                self.assertGreaterEqual(offset, 4)
                self.assertLess(offset + len(start_types)*8, 4096)
                data = bytes(machine.mem_read(0x67800, 4096))
                expected = bytes(machine.mem_read(0x50000, len(start_types)*8))
                records.append((start_types, offset, data, expected))
        fixture = self.output / 'arm-controls.bin'
        with fixture.open('wb') as stream:
            stream.write(struct.pack('<II', 0x53525641, len(records)))
            for types, offset, data, expected in records:
                stream.write(struct.pack('<II', len(types), offset))
                stream.write(data)
                for i, kind in enumerate(types):
                    stream.write(struct.pack('<I', kind))
                    stream.write(expected[i*8:i*8+8])
        executable = self.output / 'varargs-native'
        self.build('native-compile', ['gcc', '-std=c11', '-D_GNU_SOURCE', '-O2',
            '-Wall', '-Wextra', '-Werror', '-fno-builtin',
            '-I', str(ROOT/'native/sr_marshal'),
            str(ROOT/'native/sr_marshal/tests/varargs_transport_tests.c'), '-o', str(executable)])
        completed = subprocess.run([str(executable), str(fixture)], capture_output=True,
                                   text=True, timeout=60)
        (self.output/'native.log').write_text(completed.stdout + completed.stderr)
        self.assertEqual(completed.returncode, 0, completed.stderr[-3000:])
        self.assertIn('VARARGS_TRANSPORT decision=PASS', completed.stdout)
        print(completed.stdout.strip())


if __name__ == '__main__':
    unittest.main()
