from __future__ import annotations

import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

from armport.io import write_gzip_jsonl
from armport.sr_qualify_fp import _fp_memory_vector_profile, run_fp_qualification
from armport.sr_qualify_int import select_complete_campaign_shards
from armport.sr_qualify import SrQualificationCase
from armport.sr_template_core import TemplateContext, TemplateInstance
from armport.sr_templates_fp import fp_literal_guest_address, fp_template_registry
from armport.sr_vectors import SrMemoryVectorProfile


def _instance(encoding: str, mnemonic: str) -> TemplateInstance:
    return TemplateInstance(
        isa="A32",
        encoding=bytes.fromhex(encoding),
        it_cond=None,
        form_key={"isa": "A32", "base_mnemonic": mnemonic},
        library="fixture.so",
    )


class SrFpQualificationTests(unittest.TestCase):
    def test_cache_canary_preserves_complete_campaign_shards(self) -> None:
        cases = tuple(
            SrQualificationCase(
                index, 0x10000 + index * 4, index, 80,
                _instance("000a901d", "vldr"),
                {"base_mnemonic": "vldr"}, 1, 0,
            )
            for index in range(1, 7)
        )
        shards = ((cases[0], cases[1]), (cases[2], cases[3]), (cases[4], cases[5]))
        selected, ordinals = select_complete_campaign_shards(shards, (2, 5))
        self.assertEqual(ordinals, (1, 3))
        self.assertEqual(
            tuple(case.instance_id for shard in selected for case in shard),
            (1, 2, 5, 6),
        )

    def test_empty_admitted_fp_family_publishes_without_device_contact(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            census = root / "census.jsonl.gz"
            image = root / "support.so"
            image.write_bytes(b"not opened for an empty family")
            write_gzip_jsonl(census, ({
                "library": "libsr_guest_support.so",
                "form_key": {"base_mnemonic": "add"},
            },))
            report = run_fp_qualification(
                endpoint="http://127.0.0.1:1",
                token="unused",
                censuses=(census,),
                images={"libsr_guest_support.so": image},
                cache_dir=root / "cache",
                output_dir=root / "run",
                phase="campaign",
                cache_read_policy="fresh",
            )
            self.assertEqual(report["decision"], "PASS")
            self.assertEqual(report["planned_exact_pc"], 0)
            self.assertTrue(report["empty_family"])

    def test_aligned_structure_profile_requires_sixteen_bytes(self) -> None:
        profile = _fp_memory_vector_profile(
            _instance("ef0a60f4", "vld1"), TemplateContext.create(1)
        )
        self.assertEqual(profile, SrMemoryVectorProfile(0, minimum_alignment=16))

    def test_scalar_vfp_memory_profile_is_word_aligned(self) -> None:
        profile = _fp_memory_vector_profile(
            _instance("000a901d", "vldr"), TemplateContext.create(2)
        )
        self.assertEqual(profile, SrMemoryVectorProfile(0, minimum_alignment=4))

    def test_thumb_scalar_vfp_literal_uses_semantic_decode(self) -> None:
        # vldrne d23, [pc, #-12] in an IT slot at a halfword-aligned PC.
        instance = TemplateInstance("T32", bytes.fromhex("5fed037b"), "ne",
                                    {"base_mnemonic": "vldr"})
        context = TemplateContext.create(2, guest_pc=0x1002)
        with patch("armport.sr_templates_fp._decode", side_effect=AssertionError):
            result = fp_template_registry().emit(instance, context)
            self.assertIsNone(result.trap_code)
            self.assertIn("ldr d16, [x12]", result.lines)
            self.assertIn("d23", result.writes)
            self.assertEqual(fp_literal_guest_address(instance, context), 0xFF8)
            self.assertIsNone(_fp_memory_vector_profile(instance, context))
            # Setting W changes this to a multiple transfer. The scalar
            # template must reject it even if the census still says vldr.
            near_miss = TemplateInstance("T32", bytes.fromhex("7fed037b"), "ne",
                                         {"base_mnemonic": "vldr"})
            self.assertIsNotNone(fp_template_registry().emit(near_miss, context).trap_code)

    def test_thumb_fpscr_transfers_use_semantic_decode(self) -> None:
        read = TemplateInstance("T32", bytes.fromhex("f1ee10fa"), "ne",
                                {"base_mnemonic": "vmrs"})
        write = TemplateInstance("T32", bytes.fromhex("e1ee105a"), None,
                                 {"base_mnemonic": "vmsr"})
        context = TemplateContext.create(2, guest_pc=0x1002)
        registry = fp_template_registry()
        with patch("armport.sr_templates_fp._decode", side_effect=AssertionError):
            read_result = registry.emit(read, context)
            write_result = registry.emit(write, context)
        self.assertIsNone(read_result.trap_code)
        self.assertTrue(read_result.lines[0].startswith("b.eq "))
        self.assertIn("msr nzcv, x11", read_result.lines)
        self.assertIsNone(write_result.trap_code)
        self.assertIn("fpscr", write_result.writes)
        self.assertIn("r5", write_result.reads)

    def test_nonmemory_instruction_has_no_profile(self) -> None:
        profile = _fp_memory_vector_profile(
            _instance("000a300e", "vadd"), TemplateContext.create(3)
        )
        self.assertIsNone(profile)


if __name__ == "__main__":
    unittest.main()
