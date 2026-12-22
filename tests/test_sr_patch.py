from __future__ import annotations

import tempfile
import unittest
import gzip
import json
from collections import defaultdict
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from armport.errors import InputError
from armport.io import read_jsonl, write_gzip_jsonl
from armport.sr_emitter import template_identity_hash
from armport.sr_function import product_registry
from armport.sr_patch import (
    NOP, QualificationIndex, _Elf, _UniqueSymbolIndex, _linked_map, branch_bytes, local_branch_matches, place_replacement,
    require_same_instruction_boundary, write_patch_plan,
)
from armport.sr_template_core import TemplateContext, TemplateInstance


def decoded_branch_target(address, data):
    """Independent immediate sign extension of an AArch64 B encoding."""
    word = int.from_bytes(data, "little")
    if word >> 26 != 0b000101:
        raise AssertionError("not a direct B")
    immediate = word & ((1 << 26) - 1)
    if immediate & (1 << 25):
        immediate -= 1 << 26
    return address + 4 * immediate


class SrPatchPlacementTests(unittest.TestCase):
    def test_direct_branch_signed_endpoints_and_near_misses(self):
        start = 0x10000000
        for delta in (-(1 << 27), -4, 0, 4, (1 << 27) - 4):
            with self.subTest(delta=delta):
                self.assertEqual(decoded_branch_target(start, branch_bytes(start, start + delta)), start + delta)
        for target in (start - (1 << 27) - 4, start + (1 << 27), start + 2):
            with self.subTest(target=target), self.assertRaisesRegex(InputError, "BRANCH_RANGE"):
                branch_bytes(start, target)

    def test_inline_replacement_and_nop_padding_generalize_over_range_sizes(self):
        add = bytes.fromhex("00040011")  # ADD W0,W0,#1.
        for start in (0x1000, 0x8000):
            for length in (4, 8, 28):
                with self.subTest(start=start, length=length):
                    writes = place_replacement(start=start, end=start + length, code=add)
                    self.assertEqual(writes, [(start, add + NOP * ((length - 4) // 4))])

    def test_island_round_trip_uses_no_scratch_register(self):
        code = bytes.fromhex("00040011") * 4
        for start, island in ((0x1000, 0x4000), (0x5000, 0x2000)):
            with self.subTest(start=start, island=island):
                writes = place_replacement(start=start, end=start + 4, code=code, island=(island, island + 20))
                self.assertEqual(decoded_branch_target(start, writes[0][1]), island)
                self.assertEqual(writes[1][1][:-4], code)
                self.assertEqual(decoded_branch_target(island + len(code), writes[1][1][-4:]), start + 4)

    def test_missing_small_overlapping_and_unreachable_islands_reject(self):
        code = NOP * 4
        for island in (None, (0x2000, 0x2010), (0x1000, 0x1100), (0x10000000, 0x10000040)):
            with self.subTest(island=island), self.assertRaises(InputError):
                place_replacement(start=0x1000, end=0x1004, code=code, island=island)

    def test_bad_ranges_and_empty_replacements_reject(self):
        for start, end, code in ((0x1002, 0x1008, NOP), (0x1000, 0x1000, NOP),
                                 (0x1000, 0x1008, b""), (0x1000, 0x1008, b"abc")):
            with self.subTest(start=start, end=end), self.assertRaises(InputError):
                place_replacement(start=start, end=end, code=code)

    def test_local_conditional_branch_short_and_long_forms(self):
        # BNE source, tested at several unrelated host destinations.
        source = bytes.fromhex("0200001a")
        for start, target in ((0x1000, 0x1020), (0x4000, 0x2000), (0x1000, 0x300000)):
            with self.subTest(start=start, target=target):
                long_code = bytes.fromhex("40000054") + branch_bytes(start + 4, target)  # BEQ +8; B target.
                self.assertTrue(local_branch_matches(encoding=source, guest_pc=0x100, start=start, target=target, code=long_code))
                self.assertFalse(local_branch_matches(encoding=source, guest_pc=0x100, start=start, target=target + 4, code=long_code))
                if abs(target - start) < 1 << 20:
                    short = (0x54000001 | ((((target - start) // 4) & 0x7FFFF) << 5)).to_bytes(4, "little")
                    self.assertTrue(local_branch_matches(encoding=source, guest_pc=0x100, start=start, target=target, code=short))

    def test_link_branch_and_predicate_mutant_do_not_match_local_b(self):
        bne = bytes.fromhex("0200001a")
        wrong = bytes.fromhex("40000054")  # BEQ, not BNE.
        self.assertFalse(local_branch_matches(encoding=bne, guest_pc=0x100, start=0x1000, target=0x1008, code=wrong))
        self.assertFalse(local_branch_matches(encoding=bytes.fromhex("020000eb"), guest_pc=0x100,
                                              start=0x1000, target=0x1008, code=branch_bytes(0x1000, 0x1008)))

    def test_output_never_overwrites_an_existing_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "plan.json"
            path.write_text("retained")
            with self.assertRaisesRegex(InputError, "OUTPUT"):
                write_patch_plan({"decision": "CONVERTED"}, path)
            self.assertEqual(path.read_text(), "retained")

    def test_local_elf_pointer_rela_resolution_and_unsupported_near_misses(self):
        for raw in (0, 0x3000):
            elf = _Elf.__new__(_Elf)
            elf.read = lambda address, size, raw=raw: raw.to_bytes(size, "little")
            relocation = {"r_info_type": 1027, "r_info_sym": 0, "r_addend": 0x3000}
            class Rela(dict):
                def is_RELA(self):
                    return True
            elf.relocations = {0x1000: [(None, Rela(relocation))]}
            elf.relocation_targets = [0x1000]
            self.assertEqual(elf.local_pointer(0x1000), 0x3000)
            for field, value in (("r_info_type", 257), ("r_info_sym", 1), ("r_addend", -1)):
                with self.subTest(field=field), self.assertRaisesRegex(InputError, "LITERAL_BUILD"):
                    elf.relocations = {0x1000: [(None, Rela({**relocation, field: value}))]}
                    elf.local_pointer(0x1000)
            elf.relocations = {}
            elf.relocation_targets = [0x1004]
            with self.assertRaisesRegex(InputError, "ambiguous"):
                elf.local_pointer(0x1000)


class SrPatchQualificationTests(unittest.TestCase):
    def fixture(self, encoding=bytes.fromhex("00f020e3"), isa="A32", it_cond=None):
        # Qualification is an input here, not fabricated execution evidence.
        # Native/device qualification of the real converter remains a later gate.
        key = isa, encoding.hex(), it_cond
        form = {"base_mnemonic": "nop", "isa": isa}
        index = QualificationIndex.__new__(QualificationIndex)
        index.compiled = {}
        index.forms = {key: form}
        instance = TemplateInstance(isa, encoding, it_cond, form)
        result = product_registry().emit(instance, TemplateContext.create(0x1000, guest_pc=0x1000))
        index.templates = defaultdict(set, {key: {template_identity_hash(result, 0x1000)}})
        return index

    def test_current_qualified_template_is_assembled_without_harness_landing_code(self):
        index = self.fixture()
        with patch("armport.sr_patch.assemble_template", return_value=SimpleNamespace(
                code=NOP + bytes.fromhex("c0035fd6"), template_size=4)) as assembler:
            first = index.compile(encoding=bytes.fromhex("00f020e3"), guest_pc=0x1000, range_optimizer=None)
            second = index.compile(encoding=bytes.fromhex("00f020e3"), guest_pc=0x1000, range_optimizer=None)
            self.assertEqual(first, NOP)
            self.assertEqual(second, first)
            self.assertEqual(assembler.call_count, 1)

    def test_missing_and_changed_instance_reject_before_assembly(self):
        index = self.fixture()
        with patch("armport.sr_patch.assemble_template") as assembler:
            with self.assertRaisesRegex(InputError, "QUALIFICATION_REQUIRED"):
                index.compile(encoding=bytes.fromhex("010080e2"), guest_pc=0x1000, range_optimizer=None)
            index.templates[("A32", "00f020e3", None)] = {"stale"}
            with self.assertRaisesRegex(InputError, "QUALIFICATION_REQUIRED"):
                index.compile(encoding=bytes.fromhex("00f020e3"), guest_pc=0x1000, range_optimizer=None)
            assembler.assert_not_called()

    def test_control_replacement_cannot_borrow_a_fallthrough_qualification(self):
        index = self.fixture()
        key = "A32", "0200001a", None
        index.forms[key] = {"base_mnemonic": "b", "isa": "A32"}
        index.templates[key] = {"irrelevant"}
        with patch("armport.sr_patch.assemble_template") as assembler:
            with self.assertRaisesRegex(InputError, "REEMIT_FUNCTION_REQUIRED"):
                index.compile(encoding=bytes.fromhex(key[1]), guest_pc=0x1000, range_optimizer=None)
            assembler.assert_not_called()

    def test_thumb_qualification_requires_the_exact_it_context(self):
        for condition in (None, "eq", "ne"):
            with self.subTest(condition=condition):
                index = self.fixture(bytes.fromhex("00bf"), "T16", condition)
                with patch("armport.sr_patch.assemble_template", return_value=SimpleNamespace(code=NOP, template_size=4)) as assembler:
                    self.assertEqual(index.compile(encoding=bytes.fromhex("00bf"), isa="T16", it_cond=condition,
                                                   guest_pc=0x1000, range_optimizer=None), NOP)
                    with self.assertRaisesRegex(InputError, "QUALIFICATION_REQUIRED"):
                        index.compile(encoding=bytes.fromhex("00bf"), isa="T16", it_cond="ne" if condition != "ne" else "eq",
                                      guest_pc=0x1000, range_optimizer=None)
                    self.assertEqual(assembler.call_count, 1)

    def test_thumb_it_and_width_near_misses_require_new_extraction(self):
        require_same_instruction_boundary("T16", bytes.fromhex("00bf"), bytes.fromhex("0120"))
        require_same_instruction_boundary("T32", bytes.fromhex("4ff00100"), bytes.fromhex("4ff00200"))
        for isa, before, after in (("T16", "00bf", "08bf"), ("T16", "08bf", "00bf"),
                                   ("T16", "00bf", "4ff0"), ("T32", "4ff00100", "00bf00bf"),
                                   ("T32", "4ff00100", "00bf")):
            with self.subTest(isa=isa, before=before, after=after), self.assertRaisesRegex(InputError, "REEMIT"):
                require_same_instruction_boundary(isa, bytes.fromhex(before), bytes.fromhex(after))


class SrPatchMapTests(unittest.TestCase):
    def test_duplicate_unrelated_locals_do_not_reject_unique_named_patch_symbols(self):
        index = _UniqueSymbolIndex()
        self.assertTrue(index.add('local', (16,4)))
        self.assertFalse(index.add('local', (32,4)))
        self.assertFalse(index.add('local', (16,4)))
        self.assertTrue(index.add('owner', (64,8)))
        self.assertTrue(index.add('owner', (64,8)))
        self.assertEqual(index.get('owner'),(64,8))
        self.assertEqual(list(index.items()),[('owner',(64,8))])
        for lookup in (lambda:index.get('local'),lambda:index['local'],lambda:'local' in index):
            with self.assertRaisesRegex(InputError,'requested.*ambiguous'):lookup()

    def fixture(self, root):
        emitted = root / "emitted"
        emitted.mkdir()
        # One source PC has two independently placed owners. Every copy must
        # appear in the linked map; selecting the first is never sufficient.
        rows = [{"function": owner, "symbol": symbol, "rva": 0x100,
                 "guest_pc": 0x10000100, "host_start": 20, "host_end": 24,
                 "isa": "A32", "size": 4, "encoding": "00f020e3"}
                for owner, symbol in (("first", "sr_f_first"), ("second", "sr_f_second"))]
        symbols = {"sr_f_first": (0x2000, 32), "sr_f_second": (0x3000, 32)}
        linked_rows = [{**row, "host_start": row["host_start"] + symbols[row["symbol"]][0],
                       "host_end": row["host_end"] + symbols[row["symbol"]][0]} for row in rows]
        write_gzip_jsonl(emitted / "sr-map.jsonl.gz", rows)
        body = {"schema": "armport_sr_symbolizer_v1", "schema_version": 1,
                "build_id": "fixture-build", "libraries": [{"library": "libfixture.so",
                "address_basis": "linked_elf_virtual_address", "instructions": linked_rows}]}
        path = root / "map.json.gz"
        self.write_map(path, body)
        return emitted, path, SimpleNamespace(symbols=symbols), body

    def write_map(self, path, body):
        with gzip.open(path, "wt") as handle:
            json.dump(body, handle)

    def load(self, emitted, path, elf):
        return _linked_map(emitted, path, elf, library="libfixture.so", build_id="fixture-build", guest_base=0x10000000)

    def test_shared_source_keeps_every_distinct_linked_owner(self):
        with tempfile.TemporaryDirectory() as tmp:
            emitted, path, elf, _ = self.fixture(Path(tmp))
            owners, by_function = self.load(emitted, path, elf)
            self.assertEqual([row["host_start"] for row in owners[0x100]], [0x2014, 0x3014])
            self.assertEqual(set(by_function), {("first", 0x100), ("second", 0x100)})

    def test_wrong_build_missing_owner_wrong_basis_and_offset_reject(self):
        for mutation in ("build", "owner", "basis", "offset"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                emitted, path, elf, body = self.fixture(Path(tmp))
                view = body["libraries"][0]
                if mutation == "build":
                    body["build_id"] = "different-build"
                elif mutation == "owner":
                    view["instructions"].pop()
                elif mutation == "basis":
                    view["address_basis"] = "function_object_relative"
                else:
                    view["instructions"][0]["host_start"] += 4
                self.write_map(path, body)
                with self.assertRaises(InputError):
                    self.load(emitted, path, elf)

    def test_predeclared_scope_keeps_both_owners_and_checks_their_entire_functions(self):
        with tempfile.TemporaryDirectory() as tmp:
            emitted, path, elf, body = self.fixture(Path(tmp))
            rows = list(read_jsonl(emitted / 'sr-map.jsonl.gz'))
            unrelated = {**rows[0], 'function': 'unrequested', 'symbol': 'sr_other',
                         'rva': 0x180, 'guest_pc': 0x10000180,
                         'host_start': 0, 'host_end': 0}
            rows.append(unrelated)
            elf.symbols['sr_other'] = (0x4000, 32)
            body['libraries'][0]['instructions'].append(
                {**unrelated, 'host_start': 0x4000, 'host_end': 0x4000})
            write_gzip_jsonl(emitted / 'sr-map.jsonl.gz', rows)
            self.write_map(path, body)
            owners, functions = _linked_map(emitted, path, elf, library='libfixture.so',
                build_id='fixture-build', guest_base=0x10000000,
                requested_rvas=frozenset({0x100}))
            self.assertEqual(len(owners[0x100]), 2)
            self.assertEqual(set(functions), {('first', 0x100), ('second', 0x100)})
            with self.assertRaisesRegex(InputError, 'empty or merged'):
                self.load(emitted, path, elf)
            # An unpatched row in a selected owner still requires exact C7 binding.
            sibling = {**rows[0], 'rva': 0x104, 'guest_pc': 0x10000104,
                       'host_start': 24, 'host_end': 28}
            write_gzip_jsonl(emitted / 'sr-map.jsonl.gz', rows+[sibling])
            with self.assertRaisesRegex(InputError, 'linked and emitter maps differ'):
                _linked_map(emitted, path, elf, library='libfixture.so',
                    build_id='fixture-build', guest_base=0x10000000,
                    requested_rvas=frozenset({0x100}))

if __name__ == "__main__":
    unittest.main()
