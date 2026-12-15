import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.sr_guest_symbols import (name_guest_symbols, source_functions, write_named_library,
                                      write_unnamed_library)

BASE = 0x10000000


def run(*command):
    subprocess.run(command, check=True, capture_output=True)


@unittest.skipUnless(shutil.which('arm-linux-gnueabihf-as') and shutil.which('arm-linux-gnueabihf-ld')
                     and shutil.which('gcc'), 'ARM32 binutils and an AArch64 gcc required')
class GuestSymbolTests(unittest.TestCase):
    def build(self, root, *, strip_source):
        (root/'source.s').write_text('''.syntax unified
.arm
.text
.globl alpha
.type alpha, %function
alpha: mov r0, #1
bx lr
.size alpha, 8
.globl beta
.type beta, %function
beta: mov r0, #2
bl gamma
bx lr
.size beta, 12
.type gamma, %function
gamma: bx lr
.size gamma, 4
''')
        run('arm-linux-gnueabihf-as', '-o', str(root/'source.o'), str(root/'source.s'))
        run('arm-linux-gnueabihf-ld', '-shared', '-o', str(root/'source.so'), str(root/'source.o'))
        if strip_source:
            run('arm-linux-gnueabihf-objcopy', '--strip-unneeded', str(root/'source.so'))
        with (root/'source.so').open('rb') as stream:
            table = ELFFile(stream).get_section_by_name('.symtab') or ELFFile(stream).get_section_by_name('.dynsym')
            address = {s.name: s['st_value'] for s in table.iter_symbols() if s.name}
        gamma = address.get('gamma', address['beta'] + 12)
        entries = {'alpha': address['alpha'], 'alpha_inner': address['alpha'] + 4,
                   'beta': address['beta'], 'gamma': gamma}
        lines = ['.text']
        for name in entries.values():
            symbol = f'sr_f_{BASE + name:08x}'
            lines += [f'.globl {symbol}', f'.type {symbol}, %function', f'{symbol}: ret', f'.size {symbol}, 4']
        # A host function that already owns a guest name.
        lines += ['.globl beta', '.type beta, %function', 'beta: ret', '.size beta, 4']
        (root/'translated.S').write_text('\n'.join(lines) + '\n')
        run('gcc', '-shared', '-nostdlib', '-o', str(root/'translated.so'), str(root/'translated.S'))
        return entries

    def names(self, path):
        with path.open('rb') as stream:
            return [(s.name, s['st_value'], s['st_size'], s['st_info']['bind'], s['st_info']['type'],
                     s['st_shndx']) for s in ELFFile(stream).get_section_by_name('.symtab').iter_symbols()]

    def test_entries_take_source_names_and_nothing_else_changes(self):
        for strip_source in (False, True):
            with self.subTest(strip_source=strip_source), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                entries = self.build(root, strip_source=strip_source)
                counts = write_named_library(root/'translated.so', root/'source.so', root/'named.so', BASE)
                before, after = self.names(root/'translated.so'), self.names(root/'named.so')
                self.assertEqual([row[1:] for row in before], [row[1:] for row in after])
                renamed = {old[0]: new[0] for old, new in zip(before, after) if old[0] != new[0]}
                hexed = {key: f'sr_f_{BASE + value:08x}' for key, value in entries.items()}
                expected = {hexed['alpha']: 'alpha',
                            hexed['alpha_inner']: 'alpha.' + hexed['alpha_inner'],
                            hexed['beta']: 'beta.' + hexed['beta']}
                # Hidden in the stripped source: named after its only caller.
                expected[hexed['gamma']] = 'beta.helper.' + hexed['gamma'] if strip_source else 'gamma'
                self.assertEqual(renamed, expected)
                self.assertEqual((counts['hinted'], counts['unnamed']), (1 if strip_source else 0, 0))
                old, new = (root/'translated.so').read_bytes(), (root/'named.so').read_bytes()
                self.assertEqual(old[:0x28] + old[0x30:0x40], new[:0x28] + new[0x30:0x40])
                with (root/'translated.so').open('rb') as a, (root/'named.so').open('rb') as b:
                    first, second = ELFFile(a), ELFFile(b)
                    for section in first.iter_sections():
                        if section.name not in ('.symtab', '.strtab'):
                            self.assertEqual(section.data(), second.get_section_by_name(section.name).data()
                                             if section.name else section.data())
                    self.assertEqual([s.header for s in first.iter_segments()],
                                     [s.header for s in second.iter_segments()])

    def test_without_mod_support_only_source_named_starts_remain(self):
        for strip_source in (False, True):
            with self.subTest(strip_source=strip_source), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                entries = self.build(root, strip_source=strip_source)
                counts = write_named_library(root/'translated.so', root/'source.so', root/'named.so', BASE,
                                             original_names_only=True)
                kept = {row[0]: row[1:] for row in self.names(root/'named.so') if row[0]}
                before = {row[0]: row[1:] for row in self.names(root/'translated.so') if row[0]}
                names = {'alpha', 'beta'} | (set() if strip_source else {'gamma'})
                self.assertEqual(set(kept), names)
                for name in names:
                    self.assertEqual(kept[name], before[f'sr_f_{BASE + entries[name]:08x}'])
                self.assertEqual(counts['renamed'], len(names))
                old, new = (root/'translated.so').read_bytes(), (root/'named.so').read_bytes()
                self.assertLess(len(new), len(old))
                with (root/'translated.so').open('rb') as a, (root/'named.so').open('rb') as b:
                    first, second = ELFFile(a), ELFFile(b)
                    for section in first.iter_sections():
                        if section.name not in ('.symtab', '.strtab'):
                            self.assertEqual(section.data(), second.get_section_by_name(section.name).data()
                                             if section.name else section.data())
                    self.assertEqual([s.header for s in first.iter_segments()],
                                     [s.header for s in second.iter_segments()])
                    self.assertEqual(second.get_section_by_name('.symtab')['sh_info'], 1)
                write_unnamed_library(root/'translated.so', root/'unnamed.so')
                self.assertEqual([row[0] for row in self.names(root/'unnamed.so')], [''])

    def test_wrong_image_base_and_unnamed_source_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.build(root, strip_source=False)
            library = (root/'translated.so').read_bytes()
            with self.assertRaisesRegex(InputError, 'wrong image base'):
                name_guest_symbols(library, source_functions(root/'source.so'), BASE + 0x1000)
            with self.assertRaisesRegex(InputError, 'ARM32 source'):
                source_functions(root/'translated.so')
            with self.assertRaisesRegex(InputError, 'fresh output'):
                write_named_library(root/'translated.so', root/'source.so', root/'source.so', BASE)


if __name__ == '__main__':
    unittest.main()
