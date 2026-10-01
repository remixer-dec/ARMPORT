from __future__ import annotations

import unittest
import tempfile
from pathlib import Path

from armport.io import write_gzip_jsonl
from armport.sr_qualify_fp import _fp_memory_vector_profile, run_fp_qualification
from armport.sr_qualify_int import select_complete_campaign_shards
from armport.sr_qualify import SrQualificationCase
from armport.sr_template_core import TemplateContext, TemplateInstance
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

    def test_nonmemory_instruction_has_no_profile(self) -> None:
        profile = _fp_memory_vector_profile(
            _instance("000a300e", "vadd"), TemplateContext.create(3)
        )
        self.assertIsNone(profile)


if __name__ == "__main__":
    unittest.main()
