from __future__ import annotations

import sys
import unittest
from pathlib import Path

from armport.coverage_union import (
    CoverageUnionError,
    component_for_symbol,
    ensure_within_structural_set,
    executable_sections,
    normalize_isa,
    role_for_instruction,
    union_of,
    validated_exact_pcs,
)


def instruction(mnemonic, *registers):
    return {
        "mnemonic": mnemonic,
        "operands": [{"type": "register", "name": value} for value in registers],
    }


class CoverageUnionTests(unittest.TestCase):
    def test_isa_normalization(self):
        self.assertEqual(normalize_isa("thumb1"), "thumb")
        self.assertEqual(normalize_isa("thumb2"), "thumb")
        self.assertEqual(normalize_isa("ARM"), "arm")
        self.assertEqual(normalize_isa("A32"), "arm")
        self.assertEqual(normalize_isa("T16"), "thumb")
        self.assertEqual(normalize_isa("T32"), "thumb")
        with self.assertRaises(CoverageUnionError):
            normalize_isa("aarch64")

    def test_executable_section_base_comes_from_elf_headers(self):
        path = Path(sys.executable)
        sections = executable_sections(path)
        self.assertTrue(sections)
        self.assertTrue(all(int(item["address"]) >= 0 for item in sections.values()))
        self.assertIn(".text", {item["name"] for item in sections.values()})

    def test_union_deduplicates_exact_keys(self):
        key = (0x1000, "arm", 4)
        self.assertEqual(union_of({"one": {key}, "two": {key}}), {key})
        self.assertEqual(validated_exact_pcs([key, key], source="fixture"), {key})
        with self.assertRaises(CoverageUnionError):
            validated_exact_pcs([key, (0x1000, "thumb", 2)], source="fixture")

    def test_rejects_backend_key_outside_structural_set(self):
        with self.assertRaises(CoverageUnionError):
            ensure_within_structural_set(
                "fixture", {(0x1004, "arm", 4)}, {(0x1000, "arm", 4)}
            )

    def test_role_rules_and_near_misses(self):
        cases = [
            (instruction("bl"), "call"),
            (instruction("blx"), "call"),
            (instruction("blne"), "call"),
            (instruction("bls"), "interior"),
            (instruction("blxne"), "interior"),
            (instruction("push", "r4"), "prologue"),
            (instruction("vpush", "d8"), "prologue"),
            (instruction("pusher", "r4"), "prologue"),
            (instruction("pop", "r4"), "epilogue"),
            (instruction("vpop", "d8"), "epilogue"),
            (instruction("bx", "lr"), "return"),
            (instruction("bx", "r3"), "interior"),
            (instruction("ldmia", "sp", "pc"), "epilogue"),
            (instruction("ldmia", "sp", "lr"), "interior"),
            (instruction("stmdb", "sp", "r4"), "prologue"),
            (instruction("stmdb", "r3", "sp"), "interior"),
            (instruction("add", "sp", "r0"), "sp-adjust"),
            (instruction("sub", "sp", "r0"), "sp-adjust"),
            (instruction("adds", "sp", "r0"), "interior"),
        ]
        for item, expected in cases:
            with self.subTest(item=item):
                self.assertEqual(role_for_instruction(item), expected)

    def test_component_prefixes(self):
        self.assertEqual(component_for_symbol("hidden_abcd"), "stripped")
        self.assertEqual(component_for_symbol("Curl_connect"), "curl")
        self.assertEqual(component_for_symbol("_ZNKSt6vector4sizeEv"), "libstdc++")
        self.assertEqual(component_for_symbol("_ZN13rglNumber_box8get_typeEv"), "rgl_engine")
        self.assertEqual(component_for_symbol("_Z9rgl_errorPKcz"), "rgl_engine")
        self.assertEqual(component_for_symbol("_ZN7Mission4tickEv"), "game_cpp")


if __name__ == "__main__":
    unittest.main()
