import copy
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.io import read_json, write_json
from armport.sr_patch_declare import declare_instruction_patches, load_patch_declarations
from tests.fixtures.sr_patch_elf import elf_bytes


class SrPatchDeclareTests(unittest.TestCase):
    def declaration(self, rva):
        return {"rva": rva, "isa": "A32", "original": {"control": "branch", "condition": "ne", "link": False, "target_isa": "arm"},
                "replacement": "00f020e3"}

    def test_branch_preimages_are_source_bound_and_generalize_to_other_offsets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source.so"
            source.write_bytes(elf_bytes(32, writes=[(0x100, bytes.fromhex("0200001a")), (0x120, bytes.fromhex("0400001a"))]))
            report = declare_instruction_patches(source=source, library="libfixture.so", guest_base=0x10000000,
                                                  declarations=[self.declaration(0x120), self.declaration(0x100)])
            self.assertEqual([row["expected"] for row in report["patches"]], ["0200001a", "0400001a"])
            self.assertEqual(report["accepted_exact_pcs"], 0)
            artifact = root / "declarations.json"
            write_json(artifact, report)
            self.assertEqual(load_patch_declarations(artifact, source=source, library="libfixture.so", guest_base=0x10000000), report["patches"])
            source.write_bytes(source.read_bytes() + b"changed")
            with self.assertRaisesRegex(InputError, "source or contract"):
                load_patch_declarations(artifact, source=source, library="libfixture.so", guest_base=0x10000000)

    def test_condition_call_indirect_and_wrong_explicit_preimage_near_misses_reject(self):
        for encoding in ("0200000a", "0200001b", "1eff2fe1", "00f020e3"):
            with self.subTest(encoding=encoding), tempfile.TemporaryDirectory() as tmp:
                source = Path(tmp) / "source.so"
                source.write_bytes(elf_bytes(32, writes=[(0x100, bytes.fromhex(encoding))]))
                with self.assertRaises(InputError):
                    declare_instruction_patches(source=source, library="libfixture.so", guest_base=0x10000000,
                                                declarations=[self.declaration(0x100)])

    def test_duplicate_and_explicit_preimage_mismatch_reject(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source.so"
            source.write_bytes(elf_bytes(32, writes=[(0x100, bytes.fromhex("0200001a"))]))
            row = self.declaration(0x100)
            for declarations in ([row, copy.deepcopy(row)], [{**row, "expected": "0400001a"}]):
                with self.assertRaises(InputError):
                    declare_instruction_patches(source=source, library="libfixture.so", guest_base=0x10000000, declarations=declarations)

    def test_real_postfx_recipe_keeps_both_declared_offsets_without_engine_pc_rules(self):
        recipe = read_json(Path(__file__).resolve().parents[1] / "examples/sr-postfx-restore.json")
        self.assertEqual(recipe["library"], "libMBExpMobile.so")
        self.assertEqual([row["rva"] for row in recipe["declarations"]], [0x1f0098, 0x212388])
        self.assertTrue(all(row["replacement"] == "00f020e3" for row in recipe["declarations"]))


if __name__ == "__main__":
    unittest.main()
