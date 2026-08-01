from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from armport.extract import _function_identity, _proven_plt_layout, scan_elf

from .helpers import write_arm_call_elf, write_arm_elf, write_arm_exidx_elf


class ExtractTests(unittest.TestCase):
    def test_plt_symbols_require_a_proven_arm_layout(self) -> None:
        self.assertEqual(_proven_plt_layout(".plt", 32 + 7 * 16, 7), (32, 16))
        self.assertEqual(_proven_plt_layout(".plt", 20 + 5 * 12, 5), (20, 12))
        self.assertEqual(_proven_plt_layout(".plt.sec", 4 * 16, 4), (0, 16))
        self.assertIsNone(_proven_plt_layout(".plt", 84, 5))

    def test_duplicate_local_symbol_names_get_distinct_packet_identities(
        self,
    ) -> None:
        duplicates = {"helper"}

        self.assertEqual(
            _function_identity("helper", 2, 16, duplicates),
            "helper#section_2_10",
        )
        self.assertEqual(
            _function_identity("helper", 3, 16, duplicates),
            "helper#section_3_10",
        )
        self.assertEqual(_function_identity("unique", 2, 16, duplicates), "unique")

    def test_strictly_extracts_complete_arm_function(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "input.o"
            write_arm_elf(elf)
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(len(functions), 1)
        function = functions[0]
        self.assertEqual(function["symbol"], "add_one")
        self.assertEqual(function["source_isa"], "arm")
        self.assertEqual(function["decode_confidence"], 1.0)
        self.assertEqual([item["mnemonic"] for item in function["instructions"]],
                         ["add", "bx"])
        self.assertNotIn("0x", function["assembly"])

    def test_rejects_partially_decoded_function(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "bad.o"
            write_arm_elf(elf, valid=False)
            functions, rejected = scan_elf(elf)

        self.assertEqual(functions, [])
        self.assertEqual(rejected[0]["status"], "unsupported_decode")
        self.assertIn("consumed", rejected[0]["reason"])

    def test_relocation_backed_call_is_not_mistaken_for_local_branch(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "call.o"
            write_arm_call_elf(elf)
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(functions[0]["calls"], ["helper"])
        self.assertIn("bl helper", functions[0]["assembly"])

    def test_reachable_literal_pool_is_data_not_garbage_code(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "literal.o"
            write_arm_elf(
                elf,
                text=bytes.fromhex(
                    "00009fe5"  # ldr r0, [pc]
                    "1eff2fe1"  # bx lr
                    "78563412"  # referenced literal
                ),
            )
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        self.assertEqual(len(functions), 1)
        function = functions[0]
        self.assertEqual(
            [item["mnemonic"] for item in function["instructions"]],
            ["ldr", "bx"],
        )
        self.assertEqual(function["embedded_data"][0]["offset"], 8)
        self.assertEqual(function["embedded_data"][0]["bytes"], "78563412")
        self.assertEqual(
            function["extraction_evidence"]["regions"][-1]["evidence"],
            "pc_relative_literal",
        )
        self.assertTrue(
            function["extraction_evidence"]["coverage"]["complete"]
        )

    def test_known_linker_trap_fill_is_proven_padding(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "padding.o"
            write_arm_elf(
                elf,
                text=bytes.fromhex(
                    "010080e2"
                    "1eff2fe1"
                    "d4d4d4d4"
                ),
            )
            functions, rejected = scan_elf(elf)

        self.assertEqual(rejected, [])
        regions = functions[0]["extraction_evidence"]["regions"]
        self.assertEqual(regions[-1]["kind"], "padding")
        self.assertEqual(regions[-1]["evidence"], "llvm_lld_trap_fill")
        self.assertIn("4 bytes omitted", functions[0]["assembly"])

    def test_exidx_and_direct_call_recover_stable_hidden_function(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "hidden.o"
            write_arm_exidx_elf(elf)
            first, first_rejected = scan_elf(elf)
            second, second_rejected = scan_elf(elf)

        self.assertEqual(first_rejected, [])
        self.assertEqual(second_rejected, [])
        self.assertEqual(first, second)
        self.assertEqual(len(first), 2)
        hidden = next(
            item
            for item in first
            if item["extraction_evidence"]["identity"]["kind"] == "hidden"
        )
        self.assertTrue(hidden["symbol"].startswith("hidden_"))
        self.assertEqual(
            hidden["extraction_evidence"]["identity"]["seed_sources"],
            ["arm_exidx", "direct_call"],
        )
        self.assertEqual(
            hidden["extraction_evidence"]["unwind"]["kind"], "cantunwind"
        )
        self.assertNotIn(
            "address", str(hidden["extraction_evidence"]).lower()
        )

    def test_rejects_unreachable_bytes_that_are_not_data_or_padding(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "hole.o"
            write_arm_elf(
                elf,
                text=bytes.fromhex(
                    "000000ea"  # b to offset 8
                    "010080e2"  # valid instruction, but unreachable
                    "1eff2fe1"  # bx lr
                ),
            )
            functions, rejected = scan_elf(elf)

        self.assertEqual(functions, [])
        self.assertEqual(len(rejected), 1)
        self.assertIn("unexplained range", rejected[0]["reason"])

    def test_rejects_branch_into_referenced_literal_data(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "overlap.o"
            write_arm_elf(
                elf,
                text=bytes.fromhex(
                    "00009fe5"  # ldr r0, [pc], claims offset 8 as data
                    "ffffffea"  # b to offset 8
                    "78563412"
                ),
            )
            functions, rejected = scan_elf(elf)

        self.assertEqual(functions, [])
        self.assertEqual(len(rejected), 1)
        self.assertIn("embedded data", rejected[0]["reason"])

    def test_ldm_to_pc_is_not_assumed_to_be_a_stack_return(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            elf = Path(temporary) / "computed.o"
            write_arm_elf(elf, text=bytes.fromhex("008090e8"))
            functions, rejected = scan_elf(elf)

        self.assertEqual(functions, [])
        self.assertEqual(len(rejected), 1)
        self.assertIn("indirect control flow", rejected[0]["reason"])


if __name__ == "__main__":
    unittest.main()
