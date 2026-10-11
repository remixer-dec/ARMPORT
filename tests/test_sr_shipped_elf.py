from __future__ import annotations

import ctypes
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.io import write_jsonl
from armport.sr_shipped_elf import BRK, ShippedElfImage, ShippedElfPlan
from armport.sr_target_fn import NativeFunctionTargetRunner, SrProductFunctionImage, build_native_function_target


ASSEMBLY = '''.file "sr_f_artifact.o"
.text
.global sr_f_entry, sr_f_callee, sr_native_boundary, sr_z_boundary
.hidden sr_native_boundary, sr_z_boundary
.type sr_f_entry, %function
sr_f_entry:
 nop
 adrp x1, sr_pointer
 ldr x1, [x1, :lo12:sr_pointer]
 ldr x2, [x1]
 add x0, x0, x2
 b sr_f_callee
.size sr_f_entry, .-sr_f_entry
.type sr_f_callee, %function
sr_f_callee:
 nop
 add x0, x0, #3
 ret
.size sr_f_callee, .-sr_f_callee
.type sr_z_boundary, %function
sr_z_boundary:
 nop
 ret
.size sr_z_boundary, .-sr_z_boundary
.type sr_native_boundary, %function
sr_native_boundary:
 nop
 ret
.size sr_native_boundary, .-sr_native_boundary
.data
.global sr_pointer, sr_value
.type sr_pointer, %object
sr_pointer: .quad sr_value
.size sr_pointer, 8
.type sr_value, %object
sr_value: .quad 7
.size sr_value, 8
.type sr_external_function, %function
.quad sr_external_function
.type sr_external_data, %object
.quad sr_external_data
.section .note.GNU-stack,"",%progbits
'''


@unittest.skipUnless(shutil.which('gcc'), 'native compiler required')
class ShippedElfTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temporary.name)
        cls.source = cls.root/'fixture.S'; cls.source.write_text(ASSEMBLY)
        cls.library = cls.root/'fixture.so'
        subprocess.run(['gcc', '-shared', '-nostdlib', '-Wl,-Bsymbolic,--build-id=none',
                        str(cls.source), '-o', str(cls.library)], check=True, capture_output=True)
        cls.runner = NativeFunctionTargetRunner(build_native_function_target(cls.root/'runner.so'))

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_final_relative_layout_and_data_relocations_execute_without_relinking_text(self):
        image = ShippedElfImage(self.library, required_symbols=['sr_native_boundary','sr_z_boundary'])
        entry = image.symbol_address('sr_f_entry')
        self.assertEqual(ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_uint64)(entry)(3), 13)
        image.assert_translated_bytes()
        self.assertEqual(ctypes.string_at(image.symbol_address('sr_external_function'), 4), BRK)
        image.install_intercepts(['sr_native_boundary','sr_z_boundary'], self.runner)
        self.assertEqual(ctypes.string_at(image.symbol_address('sr_native_boundary'), 4), BRK)
        self.assertEqual(ctypes.string_at(image.symbol_address('sr_z_boundary'), 4), BRK)
        image.assert_translated_bytes()
        with self.assertRaises(InputError):
            image.install_intercepts(['sr_f_entry'], self.runner)

    def test_owner_switch_preserves_each_active_owner_and_restores_original_text(self):
        entries = self.root/'entries.jsonl'
        write_jsonl(entries, [dict(symbol=symbol, function=owner, guest=guest,
                                  kind='primary_function_entry', mode='arm')
                            for symbol,owner,guest in [('sr_f_entry','first',0x1000),
                                                     ('sr_f_callee','second',0x2000)]])
        image = SrProductFunctionImage(self.library, entries, self.runner,
                                       shipped_intercepts=['sr_native_boundary'])
        image.configure('first')
        self.assertEqual(ctypes.string_at(image.symbol_address('sr_f_callee'), 4), BRK)
        image.configure('second')
        self.assertEqual(ctypes.string_at(image.symbol_address('sr_f_entry'), 4), BRK)
        image.restore()
        image._shipped.assert_translated_bytes()
        self.assertEqual(ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_uint64)(image.symbol_address('sr_f_entry'))(4), 14)

    def test_unsupported_relocations_and_executable_relocation_targets_fail_closed(self):
        with self.library.open('rb') as stream:
            elf = ELFFile(stream); offset = elf.get_section_by_name('.rela.dyn')['sh_offset']
            text_address = elf.get_section_by_name('.text')['sh_addr']
        original = self.library.read_bytes()
        for kind, target in ((259, None), (None, text_address)):
            raw = bytearray(original)
            if kind is not None:
                info = struct.unpack_from('<Q', raw, offset+8)[0]
                struct.pack_into('<Q', raw, offset+8, (info & ~0xffffffff)|kind)
            else:
                struct.pack_into('<Q', raw, offset, target)
            path = self.root/f'unsupported-{kind}.so'; path.write_bytes(raw)
            with self.assertRaises(InputError):
                ShippedElfPlan.read(path)


if __name__ == '__main__':
    unittest.main()
