from __future__ import annotations

import unittest

from armport.sr_qualify_fp import _fp_memory_vector_profile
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
