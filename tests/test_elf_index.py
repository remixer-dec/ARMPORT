"""Indexes must preserve parser output and first-observation range semantics."""
import random
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from armport.elf_index import IndexedELFFile
from armport.extract import _containing_sized_range, _index_containing_sized_ranges, scan_elf
from armport.inventory import inventory_elf
from armport.ownership import build_executable_ownership
from armport import extract, inventory
from .helpers import write_arm_elf


class ElfIndexTests(unittest.TestCase):
    def test_section_data_types_and_symbols_match_plain_parser(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / 'source.o'
            write_arm_elf(source)
            with source.open('rb') as a, source.open('rb') as b:
                indexed, plain = IndexedELFFile(a), ELFFile(b)
                for n, expected in enumerate(plain.iter_sections()):
                    actual = indexed.get_section(n)
                    self.assertIs(actual, indexed.get_section(n))
                    self.assertEqual(type(actual), type(expected))
                    self.assertEqual(actual.header, expected.header)
                    self.assertEqual(actual.data(), expected.data())
                    self.assertIs(actual.data(), actual.data())
                    if hasattr(actual, 'get_symbol'):
                        for i, symbol in enumerate(expected.iter_symbols()):
                            self.assertEqual(actual.get_symbol(i).entry, symbol.entry)
                            self.assertEqual(actual.get_symbol(i).name, symbol.name)
                            self.assertIs(actual.get_symbol(i), actual.get_symbol(i))
                with self.assertRaises(ELFError):
                    indexed.get_section(1, type='SHT_DYNSYM')

    def test_inventory_and_packets_are_unchanged_for_arm_thumb_and_rejection(self):
        for thumb, valid in ((False, True), (True, True), (False, False)):
            with self.subTest(thumb=thumb, valid=valid), tempfile.TemporaryDirectory() as temporary:
                source = Path(temporary) / 'source.o'
                write_arm_elf(source, thumb=thumb, valid=valid,
                              text=bytes.fromhex('01307047') if thumb else None)
                indexed_inventory = inventory_elf(source)
                indexed_packets = scan_elf(source)
                inventory_types = inventory._load_dependencies()
                extract_types = extract._load_dependencies()
                with patch.object(inventory, '_load_dependencies', return_value=(ELFFile, *inventory_types[1:])), \
                     patch.object(extract, '_load_dependencies', return_value=(
                         *extract_types[:2], (ELFFile, *extract_types[2][1:]))):
                    self.assertTrue(inventory_elf(source) == indexed_inventory)
                    self.assertTrue(scan_elf(source) == indexed_packets)

    def test_new_file_open_has_no_cached_bytes_from_another_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / 'source.o'
            write_arm_elf(source)
            with source.open('rb') as handle:
                old = IndexedELFFile(handle).get_section(1).data()
            write_arm_elf(source, text=bytes.fromhex('1eff2fe1'))
            with source.open('rb') as handle:
                new = IndexedELFFile(handle).get_section(1).data()
            self.assertNotEqual(old, new)

    def test_streamed_ownership_preserves_the_existing_ledger_and_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / 'source.o'
            write_arm_elf(source)
            metadata = inventory_elf(source)
            functions, rejected = scan_elf(source)
            expected = build_executable_ownership(metadata, functions, rejected, image=source.read_bytes())
            actual = build_executable_ownership(metadata, iter(functions), iter(rejected), image=source.read_bytes())
            self.assertTrue(actual == expected)

    def test_range_worklist_matches_linear_policy_including_unsorted_overlaps(self):
        randomizer = random.Random(701)
        ranges = [(randomizer.randrange(3), start, start + randomizer.randrange(1, 30), str(i))
                  for i in range(200) for start in [randomizer.randrange(60)]]
        randomizer.shuffle(ranges)
        queries = [(section, address) for section in range(4) for address in range(-1, 100)]
        indexed = _index_containing_sized_ranges(ranges, queries)
        for section, address in queries:
            self.assertEqual(indexed.get((section, address)),
                             _containing_sized_range(ranges, section, address))


if __name__ == '__main__':
    unittest.main()
