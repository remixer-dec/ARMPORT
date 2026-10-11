from __future__ import annotations

import ctypes
import io
import os
import platform
import shutil
import subprocess
import tempfile
import tarfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.sr_product_layout import branch_targets, write_layout_assets
from tools.sr_product_pair_audit import translated_text


@unittest.skipUnless(platform.machine() == 'aarch64' and shutil.which('gcc'), 'AArch64 compiler required')
class SrProductLayoutTests(unittest.TestCase):
    def compile(self, directory, name, text):
        source = directory / (name + '.S')
        output = directory / (name + '.o')
        source.write_text(text + '\n.section .note.GNU-stack,"",%progbits\n')
        subprocess.run(['gcc', '-fPIC', '-c', str(source), '-o', str(output)],
                       check=True, capture_output=True)
        return output

    def link(self, kit, objects, image):
        if os.environ.get('SR_LAYOUT_TEST_REMOTE') == '1':
            # Exercise the actual NDK r23 linker; no Android APK or device use.
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode='w') as archive:
                archive.add(kit, arcname='.')
            names = ' '.join(str(p.relative_to(kit)) for p in objects)
            script = ('mkdir -p /workspace/armport-o1-fixtures; '
                'task_dir=$(mktemp -d /workspace/armport-o1-fixtures/check.XXXXXX); '
                'trap \'rm -rf -- "$task_dir"\' EXIT; cd "$task_dir"; '
                'tar -xf - && /workspace/android-ndk-r23/toolchains/llvm/prebuilt/linux-aarch64/bin/ld.lld '
                '-shared --no-undefined -z relro -z now -z max-page-size=16384 '
                '--wrap=native_alpha --wrap=native_omega -T sr_translation_layout.ld '
                '--defsym=sr_opaque_text_end_size=sr_opaque_text_end-sr_opaque_text_begin '
                + names + ' -o fixture.so && cat fixture.so')
            result = subprocess.run(['ssh', '-i', '/root/.ssh/id_dropbear', '-p', '2222',
                '-o', 'BatchMode=yes', 'root@172.17.0.4', script], input=buffer.getvalue(),
                capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr.decode('utf-8', 'replace')[-2000:])
            image.write_bytes(result.stdout)
        else:
            subprocess.run(['gcc', '-shared', '-nostdlib', '-Wl,-z,relro,-z,now',
                '-Wl,-z,max-page-size=16384', '-Wl,--wrap=native_alpha,--wrap=native_omega',
                '-Wl,-T,' + str(kit/'sr_translation_layout.ld'),
                '-Wl,--defsym=sr_opaque_text_end_size=sr_opaque_text_end-sr_opaque_text_begin',
                *map(str, objects), '-o', str(image)], check=True, capture_output=True)

    def test_native_size_and_relro_changes_preserve_code_and_live_tail_calls(self):
        with tempfile.TemporaryDirectory(prefix='sr-stable-layout-') as temporary:
            root = Path(temporary)
            images = []
            for mode, padding in [('product', 0), ('diagnostic', 4096)]:
                kit = root / mode
                directory = kit / 'libraries' / 'opaque_so'
                directory.mkdir(parents=True)
                translated = self.compile(directory, 'translated', '''.text
.p2align 2
.global sr_f_00000100
.protected sr_f_00000100
.type sr_f_00000100,%function
sr_f_00000100:
 stp x29,x30,[sp,#-16]!
 mov x29,sp
 bl native_alpha
 bl native_omega
 adrp x1,.Lcatch
 add x1,x1,:lo12:.Lcatch
 ldr w2,[x1]
 add w0,w0,w2
 ldp x29,x30,[sp],#16
 ret
.size sr_f_00000100,.-sr_f_00000100
.global sr_f_00000200
.protected sr_f_00000200
.type sr_f_00000200,%function
sr_f_00000200:
 b native_omega
.size sr_f_00000200,.-sr_f_00000200
.section .data.rel.ro.sr_eh,"aw",%progbits
.p2align 3
.Lcatch:
 .word 7,0
 .xword sr_f_00000100
''')
                begin = self.compile(directory, 'text-begin',
                                     '.text\n.global sr_opaque_text_begin\nsr_opaque_text_begin:')
                end = self.compile(directory, 'text-end',
                                   '.text\n.global sr_opaque_text_end\nsr_opaque_text_end:')
                native = self.compile(directory, 'native', f'''.text
.global native_alpha,native_omega
.hidden native_alpha,native_omega
.type native_alpha,%function
native_alpha:
.global sr_entry_text_begin
sr_entry_text_begin:
 .rept {padding}
 nop
 .endr
 mov w0,#11
 ret
.global sr_entry_text_end
sr_entry_text_end:
.type native_omega,%function
native_omega:
 mov w0,#22
 ret
.section .data.rel.ro,"aw",%progbits
 .space {padding * 32 + 8}
.section .fini_array,"aw",%fini_array
 .xword native_alpha
''')
                self.assertEqual(branch_targets(translated), ['native_alpha', 'native_omega'])
                write_layout_assets(kit, ['opaque.so'])
                veneer = self.compile(directory, 'sr_translation_veneers',
                                      (directory/'sr_translation_veneers.S').read_text())
                image = kit / 'opaque.so'
                self.link(kit, [begin, translated, end, native, veneer], image)
                actual, owners = translated_text(image, 'opaque')
                self.assertEqual(len(owners), 2)
                with self.assertRaisesRegex(ValueError, 'EXTENT_AMBIGUOUS'):
                    translated_text(image, 'unowned')
                with image.open('rb') as stream:
                    elf = ELFFile(stream)
                    symbols = {s.name:s for s in elf.get_section_by_name('.symtab').iter_symbols()}
                    low = symbols['sr_opaque_text_begin']['st_value']
                    high = symbols['sr_opaque_text_end']['st_value']
                    section = elf.get_section(symbols['sr_opaque_text_begin']['st_shndx'])
                    self.assertEqual(section.name, '.text')
                    self.assertEqual(low % 16384, 0)
                    images.append(section.data()[low-section['sh_addr']:high-section['sh_addr']])
                    self.assertEqual(actual, images[-1])
                    for name in ('native_alpha', 'native_omega'):
                        wrapper = symbols['__wrap_'+name]
                        self.assertGreaterEqual(wrapper['st_value'], high)
                        self.assertEqual(wrapper['st_size'], 4)
                    eh = elf.get_section_by_name('.data.rel.ro')
                    if os.environ.get('SR_LAYOUT_TEST_REMOTE') == '1':
                        self.assertTrue(any(p['p_type']=='PT_GNU_RELRO'
                            and p['p_vaddr'] <= eh['sh_addr']
                            and eh['sh_addr']+eh['sh_size'] <= p['p_vaddr']+p['p_memsz']
                            for p in elf.iter_segments()))
                function = getattr(ctypes.CDLL(str(image)), 'sr_f_00000100')
                function.restype = ctypes.c_uint32
                self.assertEqual(function(), 29)
                tail = getattr(ctypes.CDLL(str(image)), 'sr_f_00000200')
                tail.restype = ctypes.c_uint32
                self.assertEqual(tail(), 22)
            self.assertEqual(*images)

    def test_undefined_address_or_nonzero_branch_addend_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix='sr-stable-reject-') as temporary:
            root=Path(temporary)
            for index, code in enumerate(['adrp x0,external_data', 'bl external_function+4']):
                with self.subTest(code=code):
                    obj=self.compile(root, 'bad'+str(index), '.text\n'+code+'\nret')
                    with self.assertRaisesRegex(InputError, 'unsupported undefined relocation'):
                        branch_targets(obj)
            absolute = self.compile(root, 'absolute', '.text\nowned:\n.xword owned\nret')
            with self.assertRaisesRegex(InputError, 'unsupported code relocation'):
                branch_targets(absolute)
            data_branch = self.compile(root, 'data-branch',
                '.text\nb destination\n.section .data.rel.ro,"aw",%progbits\ndestination:\n.xword 0')
            with self.assertRaisesRegex(InputError, 'unsupported defined branch target'):
                branch_targets(data_branch)
