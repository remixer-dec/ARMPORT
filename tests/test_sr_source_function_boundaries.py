from pathlib import Path
import subprocess
import tempfile
import unittest

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.io import sha256_file, write_json
from armport.sr_source_function_boundaries import load_declared_function_boundaries
from armport.sr_b3 import build_source_intercept_index
from armport.sr_function_abi import SrFunctionIntercept


class SourceFunctionBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        source = self.directory/'source.s'
        source.write_text('''.syntax unified
.arch armv7-a
.arm
.text
.global represented
.type represented,%function
represented: bx lr
.size represented,.-represented
.global skipped
.type skipped,%function
skipped: udf #0
.size skipped,.-skipped
.global skipped_alias
.type skipped_alias,%function
.set skipped_alias,skipped
.size skipped_alias,.-skipped
.global executable_data
.type executable_data,%object
executable_data: .word 0xe12fff1e
.size executable_data,.-executable_data
.global zero_size
.type zero_size,%function
zero_size: bx lr
.thumb
.thumb_func
.global thumb_skipped
.type thumb_skipped,%function
thumb_skipped: bx lr
.size thumb_skipped,.-thumb_skipped
''')
        self.elf = source.with_suffix('.so')
        subprocess.run(['arm-linux-gnueabihf-as','-o',str(source.with_suffix('.o')),str(source)],
                       check=True,capture_output=True)
        subprocess.run(['arm-linux-gnueabihf-ld','-shared','-o',str(self.elf),str(source.with_suffix('.o'))],
                       check=True,capture_output=True)
        with self.elf.open('rb') as handle:
            elf = ELFFile(handle)
            self.symbols = {symbol.name:int(symbol['st_value'])
                for symbol in elf.get_section_by_name('.dynsym').iter_symbols()}
        self.inventory = self.directory/'module_inventory.json'
        self.metadata = dict(input=str(self.elf),input_sha256=sha256_file(self.elf),module_id='fixture')
        write_json(self.inventory,self.metadata)
        self.base = 0x10000000

    def load(self, **options):
        defaults = dict(module_id='fixture',guest_base=self.base,known_entries=frozenset(),
                        mapped_pc_values={})
        defaults.update(options)
        return load_declared_function_boundaries(self.inventory,**defaults)[0]

    def test_source_function_declarations_are_independent_of_decode_success(self):
        entries = self.load(known_entries={(self.base+self.symbols['represented'],1)})
        self.assertEqual({(entry.guest_address,entry.isa,entry.intercept_kind) for entry in entries},
            {(self.base+self.symbols['skipped'],1,1),
             (self.base+(self.symbols['thumb_skipped'] & ~1),2,1)})
        thumb = next(entry for entry in entries if entry.isa==2)
        self.assertEqual(thumb.target,self.base+self.symbols['thumb_skipped'])

    def test_any_emitted_owner_or_possible_instruction_interior_blocks_new_boundary(self):
        skipped = self.base+self.symbols['skipped']
        for pc in (skipped,skipped-2):
            with self.subTest(pc=pc):
                entries=self.load(mapped_pc_values={'other-owner':(pc,)})
                self.assertNotIn(skipped,{entry.guest_address for entry in entries})

    def test_source_module_and_original_bytes_must_match_inventory(self):
        with self.assertRaisesRegex(InputError,'module differs'):
            self.load(module_id='other-module')
        self.elf.write_bytes(self.elf.read_bytes()+b'changed')
        with self.assertRaisesRegex(InputError,'source identity differs'):
            self.load()

    def test_noreturn_requires_every_declared_alias_to_be_terminal(self):
        skipped=self.base+self.symbols['skipped']
        entries=self.load(noreturn_symbols=frozenset({'skipped'}))
        self.assertEqual(next(e for e in entries if e.guest_address==skipped).intercept_kind,1)
        entries=self.load(noreturn_symbols=frozenset({'skipped','skipped_alias'}))
        self.assertEqual(next(e for e in entries if e.guest_address==skipped).intercept_kind,5)

    def test_invalid_rebase_is_rejected(self):
        for base in (-1,True,2,0xffffffff):
            with self.subTest(base=base), self.assertRaises(InputError):
                self.load(guest_base=base)

    def test_declared_opaque_entries_survive_owner_selection_without_becoming_owners(self):
        entries=self.load()
        index=build_source_intercept_index((),self.directory,declared_functions=entries)
        self.assertEqual(index.owner_keys,{})
        selected=index.for_function(active_function_id='active',active_entry=self.base+0x8000,
            packet=dict(source_isa='arm',instructions=()))
        self.assertTrue(set(entries)<=set(selected))
        with self.assertRaisesRegex(InputError,'non-function role'):
            build_source_intercept_index((),self.directory,
                declared_functions=(SrFunctionIntercept(self.base,1,2,self.base),))
