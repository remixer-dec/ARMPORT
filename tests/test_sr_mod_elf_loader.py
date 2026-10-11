"""ARM64 ET_REL objects execute like ordinary linked native objects."""
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import tempfile
import unittest

from elftools.elf.elffile import ELFFile

REPO = Path(__file__).resolve().parents[1]
STARTER = Path('/workspace/android-mod-starter')
FIXTURE = '''#include <stdint.h>
extern "C" uint64_t external_add(uint64_t);
asm(".section .comment\\n.local $d.compat\\n$d.compat:\\n.byte 0\\n.previous");
extern "C" {
uint64_t loader_counter = 3;
extern const uint64_t loader_ro = 0x123456789abcdef0ull;
uint64_t (*loader_function_pointer)(uint64_t) = external_add;
uint64_t loader_entry(uint64_t value) {
    ++loader_counter;
    return loader_function_pointer(value) + external_add(loader_counter) + loader_ro;
}
}
'''


@unittest.skipUnless(platform.machine() == 'aarch64' and shutil.which('g++') and STARTER.exists(),
                     'requires native ARM64 and existing starter')
class SrModElfLoaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix='sr-mod-loader-')
        cls.root = Path(cls.temporary.name)
        cls.source = cls.root/'fixture.cpp'
        cls.source.write_text(FIXTURE)
        cls.object = cls.root/'mod.arm64.o'
        cls.binary = cls.root/'loader-tests'
        flags = ['g++', '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror']
        subprocess.run([*flags, '-fno-pic', '-fno-pie', '-fno-exceptions', '-fno-rtti',
                        '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-c', str(cls.source),
                        '-o', str(cls.object)], check=True, capture_output=True)
        cpp = STARTER/'src/app/src/main/cpp'
        subprocess.run([*flags, '-I'+str(cpp), str(cpp/'modframework/elf_loader.cpp'),
                        str(REPO/'native/sr_hook/tests/mod_elf_loader_tests.cpp'), str(cls.object),
                        '-o', str(cls.binary)], check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def run_object(self, path):
        return subprocess.run([str(self.binary), str(path)], capture_output=True, text=True, timeout=30)

    def mutate(self, label, action):
        data = bytearray(self.object.read_bytes())
        with self.object.open('rb') as stream:
            elf = ELFFile(stream)
            action(data, elf)
        path = self.root/(label+'.o')
        path.write_bytes(data)
        return self.run_object(path)

    def test_native_object_matches_normally_linked_code_and_permissions(self):
        result = self.run_object(self.object)
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
        self.assertIn('source_linked_and_loaded=5', result.stdout)

    def test_custom_window_mapping_preserves_native_execution_and_global_addresses(self):
        result=subprocess.run([str(self.binary),str(self.object),'window'],capture_output=True,text=True,timeout=30)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertIn('window=1',result.stdout)

    def test_custom_mapping_failure_never_falls_back_and_partial_mapping_is_released(self):
        for mode in ('allocation-failure','permission-failure'):
            with self.subTest(mode=mode):
                result=subprocess.run([str(self.binary),str(self.object),mode],capture_output=True,text=True,timeout=30)
                self.assertEqual(result.returncode,2,result.stdout+result.stderr)
                self.assertIn('REJECT',result.stdout)

    def test_arm32_object_class_is_rejected_in_arm64_process(self):
        result = self.mutate('arm32-class', lambda data, elf: data.__setitem__(4, 1))
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('ELF for this process', result.stdout)

    def test_abs64_relocation_requires_all_eight_bytes_inside_section(self):
        def action(data, elf):
            for section in elf.iter_sections():
                if section['sh_type'] != 'SHT_RELA': continue
                for index, relocation in enumerate(section.iter_relocations()):
                    if relocation['r_info_type'] == 257:
                        target = elf.get_section(section['sh_info'])
                        struct.pack_into('<Q', data, section['sh_offset']+24*index, target['sh_size']-4)
                        return
            raise AssertionError('fixture must have ABS64')
        result = self.mutate('abs64-overrun', action)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('outside its target section', result.stdout)

    def test_wrong_branch_opcode_is_rejected(self):
        def action(data, elf):
            for section in elf.iter_sections():
                if section['sh_type'] != 'SHT_RELA': continue
                for relocation in section.iter_relocations():
                    if relocation['r_info_type'] == 283:
                        target = elf.get_section(section['sh_info'])
                        struct.pack_into('<I', data, target['sh_offset']+relocation['r_offset'], 0x14000000)
                        return
            raise AssertionError('fixture must have CALL26')
        result = self.mutate('wrong-branch', action)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('invalid AArch64 branch', result.stdout)

    def test_unsupported_relocation_is_rejected(self):
        def action(data, elf):
            for section in elf.iter_sections():
                if section['sh_type'] == 'SHT_RELA' and section.num_relocations():
                    relocation = section.get_relocation(0)
                    struct.pack_into('<Q', data, section['sh_offset']+8,
                                     (relocation['r_info_sym'] << 32) | 1028) # TLS_DTPMOD64
                    return
            raise AssertionError('fixture must have relocations')
        result = self.mutate('tls-relocation', action)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('unsupported AArch64 relocation', result.stdout)

    def test_rela_explicit_addend_does_not_use_existing_word_bits(self):
        def action(data, elf):
            for section in elf.iter_sections():
                if section['sh_type'] != 'SHT_RELA': continue
                for relocation in section.iter_relocations():
                    if relocation['r_info_type'] == 257:
                        target = elf.get_section(section['sh_info'])
                        struct.pack_into('<Q', data, target['sh_offset']+relocation['r_offset'], 0x1234567887654321)
                        return
            raise AssertionError('fixture must have ABS64')
        result = self.mutate('rela-placeholder', action)
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)

    def test_allocated_relocation_cannot_reference_unmapped_metadata(self):
        def action(data, elf):
            symbols = elf.get_section_by_name('.symtab')
            metadata = [i for i, symbol in enumerate(symbols.iter_symbols())
                        if symbol['st_info']['type'] == 'STT_SECTION' and
                        isinstance(symbol['st_shndx'], int) and
                        not (elf.get_section(symbol['st_shndx'])['sh_flags'] & 2)]
            self.assertTrue(metadata)
            for section in elf.iter_sections():
                if section['sh_type'] == 'SHT_RELA' and section.num_relocations():
                    relocation = section.get_relocation(0)
                    struct.pack_into('<Q', data, section['sh_offset']+8,
                                     (metadata[0] << 32) | relocation['r_info_type'])
                    return
            raise AssertionError('fixture must have relocations')
        result = self.mutate('metadata-target', action)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('allocated relocation refers to an unmapped symbol', result.stdout)

    def test_nonallocated_instruction_marker_is_rejected(self):
        def action(data, elf):
            symbols = elf.get_section_by_name('.symtab')
            for symbol in symbols.iter_symbols():
                if symbol.name == '$d.compat':
                    strings = elf.get_section(symbols['sh_link'])
                    data[strings['sh_offset']+symbol['st_name']+1] = ord('x')
                    return
            raise AssertionError('fixture must have nonallocated data marker')
        result = self.mutate('instruction-metadata', action)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('unmapped section', result.stdout)


if __name__ == '__main__': unittest.main()
