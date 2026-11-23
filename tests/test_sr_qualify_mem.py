from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from armport.io import write_jsonl
from armport.sr_qualify import SrQualificationCase
from armport.sr_qualify_mem import (
    MemoryQualificationPlan,
    _canonical_memory_censuses,
    _memory_vector_profile,
    _patched_host_pages,
    select_memory_canary,
    shard_memory_cases,
)
from armport.sr_qualify_int import select_complete_campaign_shards
from armport.sr_target_exec import SrMappedPage
from armport.sr_template_core import TemplateContext, TemplateInstance
from armport.sr_templates_mem import memory_template_registry


def _case(identifier: int, mnemonic: str, form: dict, *, pc: int = 0x10000) -> SrQualificationCase:
    instance = TemplateInstance(
        "A32", bytes.fromhex("000091e5"), None,
        {"base_mnemonic": mnemonic, **form}, "lib.so",
    )
    return SrQualificationCase(
        identifier, pc, identifier, 80, instance, instance.form_key, 1, 0,
    )


class SrMemoryQualificationTests(unittest.TestCase):
    def test_thumb_barriers_and_clrex_use_semantic_decode(self) -> None:
        barrier = TemplateInstance("T32", bytes.fromhex("bff35b8f"), "ne",
                                   {"base_mnemonic": "dmb"})
        clear = TemplateInstance("T32", bytes.fromhex("bff32f8f"), None,
                                 {"base_mnemonic": "clrex"})
        context = TemplateContext.create(1, guest_pc=0x1002)
        registry = memory_template_registry()
        with patch("armport.sr_templates_mem._decode", side_effect=AssertionError):
            barrier_result = registry.emit(barrier, context)
            clear_result = registry.emit(clear, context)
        self.assertIsNone(barrier_result.trap_code)
        self.assertTrue(barrier_result.lines[0].startswith("b.eq "))
        self.assertIn("dmb ish", barrier_result.lines)
        self.assertEqual(clear_result.lines, ("clrex", "str wzr, [x15, #60]"))
        self.assertEqual(clear_result.memory_effects, {"exclusive"})

    def test_cache_canary_preserves_complete_campaign_shards(self) -> None:
        cases = tuple(_case(index, "ldr", {}) for index in range(1, 7))
        shards = ((cases[0], cases[1]), (cases[2], cases[3]), (cases[4], cases[5]))
        selected, ordinals = select_complete_campaign_shards(shards, (2, 5))
        self.assertEqual(ordinals, (1, 3))
        self.assertEqual(
            tuple(case.instance_id for shard in selected for case in shard),
            (1, 2, 5, 6),
        )

    def test_census_order_is_canonical_and_duplicate_library_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fmod = root / "one.jsonl"
            mbexp = root / "two.jsonl"
            write_jsonl(fmod, [{"library": "libfmodex.so"}])
            write_jsonl(mbexp, [{"library": "libMBExpMobile.so"}])
            forward = _canonical_memory_censuses((fmod, mbexp))
            reverse = _canonical_memory_censuses((mbexp, fmod))
            self.assertEqual(forward, reverse)
            self.assertEqual([library for library, _ in forward], sorted((
                "libfmodex.so", "libMBExpMobile.so",
            )))
            with self.assertRaisesRegex(Exception, "duplicate canonical library"):
                _canonical_memory_censuses((fmod, fmod, mbexp))

    def test_memory_profile_comes_from_decoded_base_and_index(self) -> None:
        context = TemplateContext.create(1, guest_pc=0x10001000)
        double = _memory_vector_profile(
            TemplateInstance("A32", bytes.fromhex("d000c0e1"), None,
                             {"base_mnemonic": "ldrd"}, "lib.so"),
            context,
        )
        indexed = _memory_vector_profile(
            TemplateInstance("A32", bytes.fromhex("042143e6"), None,
                             {"base_mnemonic": "strb"}, "lib.so"),
            context,
        )
        literal = _memory_vector_profile(
            TemplateInstance("T16", bytes.fromhex("0148"), None,
                             {"base_mnemonic": "ldr"}, "lib.so"),
            context,
        )
        self.assertEqual((double.base_register, double.index_register), (0, None))
        self.assertEqual(double.minimum_alignment, 4)
        self.assertEqual((indexed.base_register, indexed.index_register), (3, 4))
        self.assertEqual(indexed.minimum_alignment, 1)
        self.assertIsNone(literal)

    def test_patched_host_page_matches_oracle_instruction_scaffolding(self) -> None:
        case = _case(1, "ldr", {})
        untouched = bytes(4096)
        pages = (
            SrMappedPage(0x10000, bytes(4096), True, True),
            SrMappedPage(0x28002000, untouched, True, True),
        )
        result = _patched_host_pages(case, pages)
        indexed = _patched_host_pages(
            case, pages, {page.guest_address: page for page in pages},
        )
        patched = result[0].contents
        self.assertEqual(patched[:4], bytes.fromhex("000091e5"))
        self.assertEqual(patched[4:8], bytes.fromhex("f000f0e7"))
        self.assertIs(result[1].contents, untouched)
        self.assertEqual(indexed, result)

    def test_sharding_is_library_stable_and_bounded(self) -> None:
        cases = tuple(
            _case(index + 1, "ldr", {}, pc=0x10000 + index * 0x1000)
            for index in range(20)
        )
        shards = shard_memory_cases(cases)
        self.assertGreater(len(shards), 1)
        self.assertEqual(sum(map(len, shards)), len(cases))
        self.assertTrue(all(sum(case.vector_count for case in shard) <= 150_000 for shard in shards))

    def test_canary_fails_closed_when_required_shape_is_absent(self) -> None:
        plan = MemoryQualificationPlan((_case(1, "ldr", {}),), 0, 0, 0, 0, 0)
        with self.assertRaisesRegex(Exception, "required stratum"):
            select_memory_canary(plan)


if __name__ == "__main__":
    unittest.main()
