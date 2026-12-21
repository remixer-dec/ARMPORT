from __future__ import annotations

import ctypes
import io
import os
import platform
import shlex
import shutil
import subprocess
import tempfile
import tarfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.remote_builder import RemoteBuilder
from armport.sr_product_layout import branch_targets, write_layout_assets
from tests.configured_paths import configured_path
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
            link_flags = ' '.join(line.removeprefix('-Wl,') for line in
                (objects[0].parent/'sr_translation_wrap.rsp').read_text().splitlines())
            lld = shlex.quote(str(configured_path('ARMPORT_WORKER_NDK_ROOT')
                                  / 'toolchains/llvm/prebuilt/linux-aarch64/bin/ld.lld'))
            script = ('task_dir=$(mktemp -d); '
                'trap \'rm -rf -- "$task_dir"\' EXIT; cd "$task_dir"; '
                'tar -xf - && ' + lld + ' '
                '-shared --no-undefined -z relro -z now -z max-page-size=16384 '
                + link_flags + ' -T sr_translation_layout.ld '
                '--defsym=sr_opaque_text_end_size=sr_opaque_text_end-sr_opaque_text_begin '
                + names + ' -o fixture.so && cat fixture.so')
            result = RemoteBuilder.from_env().execute(script, input=buffer.getvalue(),
                capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr.decode('utf-8', 'replace')[-2000:])
            image.write_bytes(result.stdout)
        else:
            relaxation = (['-Wl,--no-relax'] if '--no-relax' in
                (objects[0].parent/'sr_translation_wrap.rsp').read_text() else [])
            subprocess.run(['gcc', '-shared', '-nostdlib', '-Wl,-z,relro,-z,now', *relaxation,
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
                # Execute the linked image independently of this Linux loader's
                # RELRO support for the Android 16 KiB layout.
                self.assertEqual(self.execute(image, 'sr_f_00000100'), 29)
                self.assertEqual(self.execute(image, 'sr_f_00000200'), 22)
            self.assertEqual(*images)

    def execute(self, image, symbol):
        from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, arm64_const as arm
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        base, stack, stop = 0x10000000, 0x20000000, 0x30000000
        mapped = set()
        with image.open('rb') as stream:
            elf = ELFFile(stream)
            for segment in elf.iter_segments():
                if segment['p_type'] != 'PT_LOAD':
                    continue
                start = base+segment['p_vaddr']
                for page in range(start & ~4095, (start+segment['p_memsz']+4095) & ~4095, 4096):
                    if page not in mapped:
                        uc.mem_map(page, 4096)
                        mapped.add(page)
                uc.mem_write(start, segment.data())
            entry = next(s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols()
                         if s.name == symbol)
        uc.mem_map(stack, 4096)
        uc.mem_map(stop, 4096)
        uc.reg_write(arm.UC_ARM64_REG_SP, stack+4096)
        uc.reg_write(arm.UC_ARM64_REG_LR, stop)
        uc.emu_start(base+entry, stop, count=20000)
        self.assertEqual(uc.reg_read(arm.UC_ARM64_REG_PC), stop)
        self.assertEqual(uc.reg_read(arm.UC_ARM64_REG_SP), stack+4096)
        return uc.reg_read(arm.UC_ARM64_REG_W0)

    @unittest.skipUnless(os.environ.get('SR_LAYOUT_TEST_REMOTE') == '1'
                         and configured_path('ARMPORT_WORKER_NDK_ROOT'),
                         'GOT layout requires the production Android NDK LLD linker')
    def test_got_prefix_and_eh_stay_fixed_when_native_got_and_relro_grow(self):
        with tempfile.TemporaryDirectory(prefix='sr-stable-got-') as temporary:
            images = []
            for count in (1, 73):
                kit = Path(temporary)/str(count)
                directory = kit/'libraries'/'opaque_so'
                directory.mkdir(parents=True)
                translated = self.compile(directory, 'translated', '''.text
.global sr_f_00000100
.protected sr_f_00000100
.type sr_f_00000100,%function
sr_f_00000100:
 adrp x9,:got:runtime_flag
 ldr x10,[x9,:got_lo12:runtime_flag]
 ldr w0,[x10]
 adrp x9,.Lcatch
 add x9,x9,:lo12:.Lcatch
 ldr w9,[x9]
 add w0,w0,w9
 ret
.size sr_f_00000100,.-sr_f_00000100
.section .data.rel.ro.sr_eh,"aw",%progbits
.Lcatch:
 .word 7,0
 .xword sr_f_00000100
''')
                begin = self.compile(directory, 'text-begin',
                    '.text\n.global sr_opaque_text_begin\nsr_opaque_text_begin:')
                end = self.compile(directory, 'text-end',
                    '.text\n.global sr_opaque_text_end\nsr_opaque_text_end:')
                native_code = ('.text\n.global native_alpha,native_omega\n'
                    '.type native_alpha,%function\nnative_alpha:\nnative_omega:\n')
                native_code += '\n'.join(
                    f'adrp x0,:got:native_data_{i}\nldr x0,[x0,:got_lo12:native_data_{i}]'
                    for i in range(count))
                native_code += '\nret\n.data\n.global runtime_flag\nruntime_flag:\n.word 1\n'
                native_code += '\n'.join(
                    f'.global native_data_{i}\nnative_data_{i}:\n.xword {i}'
                    for i in range(count))
                native_code += f'\n.section .data.rel.ro,"aw",%progbits\n.space {count*4096}\n'
                native_code += '.section .fini_array,"aw",%fini_array\n.xword native_alpha\n'
                native = self.compile(directory, 'native', native_code)
                self.assertEqual(branch_targets(translated), [])
                write_layout_assets(kit, ['opaque.so'])
                veneer = self.compile(directory, 'sr_translation_veneers',
                    (directory/'sr_translation_veneers.S').read_text())
                image = kit/'opaque.so'
                self.link(kit, [begin, translated, end, native, veneer], image)
                images.append(translated_text(image, 'opaque')[0])
                library = ctypes.CDLL(str(image))
                flag = ctypes.c_uint32.in_dll(library, 'runtime_flag')
                function = library.sr_f_00000100
                function.restype = ctypes.c_uint32
                self.assertEqual(function(), 8)
                flag.value = 0
                self.assertEqual(function(), 7)
                with image.open('rb') as stream:
                    elf = ELFFile(stream)
                    got = elf.get_section_by_name('.got')
                    self.assertTrue(any(p['p_type'] == 'PT_GNU_RELRO'
                        and p['p_vaddr'] <= got['sh_addr']
                        and got['sh_addr']+got['sh_size'] <= p['p_vaddr']+p['p_memsz']
                        for p in elf.iter_segments()))
            self.assertEqual(*images)

    def test_got_pairs_reject_orphans_addends_and_different_register_bases(self):
        with tempfile.TemporaryDirectory(prefix='sr-stable-got-reject-') as temporary:
            root = Path(temporary)
            cases = (
                'adrp x9,:got:runtime_flag',
                'ldr x10,[x9,:got_lo12:runtime_flag]',
                'adrp x9,:got:runtime_flag\nldr x10,[x8,:got_lo12:runtime_flag]',
                'adrp x9,:got:runtime_flag\nldr x10,[x9,:got_lo12:other_flag]',
                'adrp x9,:got:runtime_flag+8\nldr x10,[x9,:got_lo12:runtime_flag+8]',
            )
            for ordinal, code in enumerate(cases):
                with self.subTest(code=code):
                    obj = self.compile(root, 'bad_got_'+str(ordinal), '.text\n'+code+'\nret')
                    with self.assertRaisesRegex(InputError, 'unsupported GOT'):
                        branch_targets(obj)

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

    def test_local_adrp_literal_load_pairs_require_marked_data_and_matching_register(self):
        with tempfile.TemporaryDirectory(prefix='sr-stable-literal-') as temporary:
            root = Path(temporary)
            valid = self.compile(root, 'literal', '''.text
adrp x16, .Lpool
ldr x17, [x16, :lo12:.Lpool]
adrp x16, .Lvector
ldr q18, [x16, :lo12:.Lvector]
ret
.p2align 4
.Lpool:
 .xword 0x123456789abcdef0
.p2align 4
.Lvector:
 .xword 0x1111111111111111, 0x2222222222222222
''')
            self.assertEqual(branch_targets(valid), [])

            for ordinal, (middle, load, data) in enumerate((
                ('mov x16, x0', 'ldr x17', '.xword 1, 2'),
                ('bl external_call', 'ldr x17', '.xword 1, 2'),
                ('b .Lload', 'ldr x17', '.xword 1, 2'),
                ('ldr x16, [x16, :lo12:.Lpool]', 'ldr x17', '.xword 1, 2'),
                ('nop', 'str x17', '.xword 1, 2'),
                ('nop', 'ldr q18', '.xword 1'),
            )):
                with self.subTest(middle=middle, load=load, data=data):
                    obj = self.compile(root, 'unsafe_literal_'+str(ordinal),
                        '.text\nadrp x16, .Lpool\n'+middle+'\n.Lload:\n'
                        +load+', [x16, :lo12:.Lpool]\nret\n.p2align 4\n.Lpool:\n'+data)
                    with self.assertRaisesRegex(InputError, 'local literal'):
                        branch_targets(obj)

            unaligned = self.compile(root, 'unaligned_vector', '''.text
adrp x16, .Lvector
ldr q18, [x16, :lo12:.Lvector]
ret
.p2align 4
.xword 0
.Lvector: .xword 1, 2
''')
            with self.assertRaisesRegex(InputError, 'local literal'):
                branch_targets(unaligned)

            rejected = (
                ('orphan', '''.text
ldr x17, [x16, :lo12:.Lpool]
ret
.p2align 3
.Lpool: .xword 1
''', 'unsupported local literal load pair'),
                ('wrong_base', '''.text
adrp x9, .Lpool
ldr x17, [x16, :lo12:.Lpool]
ret
.p2align 3
.Lpool: .xword 1
''', 'unsupported local literal load pair'),
                ('code_target', '''.text
adrp x16, .Lcode
ldr x17, [x16, :lo12:.Lcode]
.Lcode: ret
''', 'unsupported local literal target'),
            )
            for name, source, error in rejected:
                with self.subTest(name=name):
                    obj = self.compile(root, name, source)
                    with self.assertRaisesRegex(InputError, error):
                        branch_targets(obj)
