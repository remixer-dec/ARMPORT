from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from armport.cli import build_parser, main
from armport.errors import InputError
from armport.extract import scan_elf
from armport.io import (
    read_json,
    read_jsonl,
    sha256_file,
    write_gzip_jsonl,
    write_json,
    write_jsonl,
)
from armport.sr_forms import run_sr_form_census

from .helpers import write_arm_elf


class SrFormCensusTests(unittest.TestCase):
    def test_a32_carry_form_s_bit_comes_from_exact_encoding(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "adc.o"
            # adc r0, r0, #0; adcs r0, r0, #0
            write_arm_elf(
                source, text=bytes.fromhex("0000a0e20000b0e21eff2fe1")
            )
            packets = _scan_to_packets(source, root / "functions.jsonl")
            output = root / "census"
            run_sr_form_census(
                source=source,
                packets=packets,
                library="adc.so",
                output_dir=output,
            )
            records = list(read_jsonl(output / "instances.jsonl.gz"))

        flags_by_encoding = {
            item["instance_key"]["encoding"]: item["form_key"]["s_bit"]
            for item in records
            if item["form_key"]["base_mnemonic"] == "adc"
        }
        self.assertEqual(flags_by_encoding, {"0000a0e2": False, "0000b0e2": True})

    def test_it_context_splits_instances_and_changes_effective_s_bit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, packets = _thumb_fixture(root)
            output = root / "census"

            summary = run_sr_form_census(
                source=source,
                packets=packets,
                library="fixture.so",
                output_dir=output,
                expected_packet_pcs=4,
                expected_base_instances=3,
            )
            instances = list(read_jsonl(output / "instances.jsonl.gz"))

        self.assertEqual(summary["status"], "passed")
        self.assertEqual(summary["counts"]["mapped_pcs"], 4)
        self.assertEqual(summary["counts"]["instances"], 4)
        self.assertEqual(summary["counts"]["base_instances_without_it_context"], 3)
        self.assertEqual(summary["counts"]["it_context_split_delta"], 1)
        adds = [
            item
            for item in instances
            if item["instance_key"]["encoding"] == "401c"
        ]
        self.assertEqual(len(adds), 2)
        by_condition = {item["instance_key"]["it_cond"]: item for item in adds}
        self.assertTrue(by_condition[None]["form_key"]["s_bit"])
        self.assertEqual(by_condition[None]["form_key"]["condition_class"], "AL")
        self.assertFalse(by_condition["eq"]["form_key"]["s_bit"])
        self.assertEqual(by_condition["eq"]["form_key"]["condition_class"], "COND")

    def test_form_key_preserves_alias_patterns_and_pc_sp_roles(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            # add r0, r0, r1; add r0, r1, r2; ldr r3, [sp]; bx lr
            source = root / "alias.o"
            write_arm_elf(
                source,
                text=bytes.fromhex("010080e0020081e000309de51eff2fe1"),
            )
            packets = _scan_to_packets(source, root / "functions.jsonl")
            output = root / "census"
            run_sr_form_census(
                source=source,
                packets=packets,
                library="alias.so",
                output_dir=output,
            )
            records = list(read_jsonl(output / "instances.jsonl.gz"))

        adds = [
            item["form_key"]
            for item in records
            if item["form_key"]["base_mnemonic"] == "add"
        ]
        self.assertEqual(len(adds), 2)
        aliases = [
            [operand.get("alias") for operand in key["operand_kind_signature"]]
            for key in adds
        ]
        self.assertIn([0, 0, 1], aliases)
        self.assertIn([0, 1, 2], aliases)
        load = next(
            item["form_key"]
            for item in records
            if item["form_key"]["base_mnemonic"] == "ldr"
        )
        self.assertIn(
            {"path": "operand[1].base", "role": "sp"}, load["pc_sp_roles"]
        )

    def test_source_bytes_are_authoritative_and_mismatch_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, packets = _thumb_fixture(root)
            values = list(read_jsonl(packets))
            values[0]["instructions"][0]["mnemonic"] = "sub"
            write_jsonl(packets, values)

            output = root / "census"
            summary = run_sr_form_census(
                source=source,
                packets=packets,
                library="fixture.so",
                output_dir=output,
            )

        self.assertEqual(summary["status"], "failed")
        self.assertEqual(summary["counts"]["mapped_pcs"], 3)
        self.assertEqual(summary["counts"]["unknown_or_undecodable"], 1)
        self.assertEqual(
            summary["unknown_or_undecodable"][0]["reason_code"],
            "PACKET_SOURCE_DECODE_MISMATCH",
        )

    def test_vfp_decoder_internal_alias_is_not_used_as_the_base_mnemonic(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "vfp.o"
            # vmov.f32 s2, #1.0; vmrs apsr_nzcv, fpscr; bx lr
            write_arm_elf(
                source,
                text=bytes.fromhex("001ab7ee10faf1ee1eff2fe1"),
            )
            packets = _scan_to_packets(source, root / "functions.jsonl")
            output = root / "census"
            summary = run_sr_form_census(
                source=source,
                packets=packets,
                library="vfp.so",
                output_dir=output,
                expected_packet_pcs=3,
                expected_base_instances=3,
            )
            bases = {
                item["form_key"]["base_mnemonic"]
                for item in read_jsonl(output / "instances.jsonl.gz")
            }

        self.assertEqual(summary["status"], "passed")
        self.assertTrue({"vmov", "vmrs", "bx"}.issubset(bases))

    def test_optional_dynarmic_join_aggregates_opcodes_by_form(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, packets = _thumb_fixture(root)
            ir = root / "ir.jsonl.gz"
            write_gzip_jsonl(
                ir,
                [
                    {
                        "pc": 0,
                        "mode": "thumb",
                        "size": 2,
                        "status": "ok",
                        "block": {"operations": [{"opcode": "Add"}]},
                    },
                    {
                        "pc": 2,
                        "mode": "thumb",
                        "size": 2,
                        "status": "classified_failure",
                        "reason_code": "IT_CONTEXT_MISMATCH",
                        "block": {"operations": []},
                    },
                ],
            )
            output = root / "census"
            summary = run_sr_form_census(
                source=source,
                packets=packets,
                library="fixture.so",
                output_dir=output,
                ir_census=ir,
            )
            forms = list(read_jsonl(output / "forms.jsonl"))

        self.assertEqual(summary["dynarmic_ir_join"]["joined_packet_pcs"], 2)
        self.assertEqual(summary["dynarmic_ir_join"]["census_pcs_without_ir_record"], 2)
        self.assertTrue(any(item["dynarmic_opcodes"] == ["Add"] for item in forms))

    def test_structural_scope_covers_unowned_pcs_without_admitting_ownership(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "structural.o"
            # The repeated ADD proves that owned and unowned occurrences share
            # one instance while retaining separate ownership counts.
            write_arm_elf(
                source,
                text=bytes.fromhex("010080e2010080e21eff2fe1"),
            )
            packets, rejected = scan_elf(source)
            self.assertEqual(rejected, [])
            packets[0]["instructions"] = [
                item for item in packets[0]["instructions"] if item["offset"] != 4
            ]
            packet_path = root / "functions.jsonl"
            write_jsonl(packet_path, packets)
            scope = root / "scope.json"
            write_json(
                scope,
                {
                    "source_sha256": sha256_file(source),
                    "library": "structural.so",
                    "eligible_source_instructions": [
                        [0, "arm", 4],
                        [4, "arm", 4],
                        [8, "arm", 4],
                    ],
                },
            )
            output = root / "census"
            summary = run_sr_form_census(
                source=source,
                packets=packet_path,
                library="structural.so",
                output_dir=output,
                structural_scope=scope,
                expected_packet_pcs=2,
                expected_structural_pcs=3,
                expected_base_instances=2,
            )
            instances = list(read_jsonl(output / "instances.jsonl.gz"))

        self.assertEqual(summary["status"], "passed")
        self.assertEqual(summary["counts"]["mapped_packet_pcs"], 2)
        self.assertEqual(summary["counts"]["mapped_structural_pcs"], 3)
        self.assertEqual(summary["counts"]["sr_unowned_pcs"], 1)
        repeated = next(
            item for item in instances if item["instance_key"]["encoding"] == "010080e2"
        )
        self.assertEqual(repeated["pc_count"], 2)
        self.assertEqual(
            repeated["ownership_pc_counts"],
            {"owned_packet": 1, "sr_unowned": 1},
        )

    def test_fallback_lookup_is_qualified_but_excluded_from_accepted_gate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "fallback.o"
            write_arm_elf(
                source,
                text=bytes.fromhex("010080e2010080e21eff2fe1"),
            )
            packets, rejected = scan_elf(source)
            self.assertEqual(rejected, [])
            packets[0]["extraction_evidence"]["aligned_a32_residual_lookup"] = {
                "mode": "arm",
                "word_size": 4,
                "dispatch_scope": "exact_pc_within_function",
                "miss_action": "SR_UNOWNED",
                "lowering_admission": "per_instruction_fail_closed",
                "ranges": [{"offset": 4, "size": 4}],
            }
            packet_path = root / "functions.jsonl"
            write_jsonl(packet_path, packets)

            output = root / "census"
            summary = run_sr_form_census(
                source=source,
                packets=packet_path,
                library="fallback.so",
                output_dir=output,
            )

        self.assertEqual(summary["status"], "passed")
        self.assertEqual(summary["counts"]["fallback_lookup_qualified_pcs"], 1)
        self.assertEqual(summary["counts"]["accepted_exact_pcs"], 2)
        self.assertEqual(
            summary["gate"]["checks"]["accepted_exact_pc_mapping"],
            {
                "status": "passed",
                "numerator": 2,
                "denominator": 2,
                "excluded_qualified_fallback_lookup_pcs": 1,
            },
        )

    def test_only_ledger_proved_shared_packet_claims_are_deduplicated(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "shared.o"
            write_arm_elf(source, text=bytes.fromhex("010080e21eff2fe1"))
            packets, rejected = scan_elf(source)
            self.assertEqual(rejected, [])
            packets.append(dict(packets[0]))
            packet_path = root / "functions.jsonl"
            write_jsonl(packet_path, packets)
            boundary = packets[0]["extraction_evidence"]["boundary"]
            ledger = root / "ownership.json"
            write_json(
                ledger,
                {
                    "schema_version": 1,
                    "module_id": packets[0]["module_id"],
                    "sections": [
                        {
                            "section_index": boundary["section_index"],
                            "section": ".text",
                            "size": boundary["size"],
                            "role": "code",
                            "regions": [
                                {
                                    "offset": 0,
                                    "size": boundary["size"],
                                    "classification": "proved_shared_tail",
                                }
                            ],
                        }
                    ],
                },
            )

            summary = run_sr_form_census(
                source=source,
                packets=packet_path,
                library="shared.so",
                output_dir=root / "census",
                executable_ownership=ledger,
            )
            instances = list(read_jsonl(root / "census" / "instances.jsonl.gz"))

        self.assertEqual(summary["status"], "passed")
        self.assertEqual(summary["counts"]["packet_pcs"], 4)
        self.assertEqual(summary["counts"]["unique_packet_pcs"], 2)
        self.assertEqual(summary["counts"]["shared_tail_duplicate_claims"], 2)
        self.assertEqual(
            sum(
                sum(item["ownership_pc_counts"].values()) for item in instances
            ),
            summary["counts"]["unique_packet_pcs"],
        )

    def test_structural_scope_from_another_source_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, packets = _thumb_fixture(root)
            scope = root / "scope.json"
            write_json(
                scope,
                {
                    "source_sha256": "0" * 64,
                    "library": "fixture.so",
                    "eligible_source_instructions": [[0, "thumb", 2]],
                },
            )
            with self.assertRaisesRegex(InputError, "scope source differs"):
                run_sr_form_census(
                    source=source,
                    packets=packets,
                    library="fixture.so",
                    output_dir=root / "census",
                    structural_scope=scope,
                )

    def test_artifacts_are_byte_deterministic_and_cli_is_nested(self) -> None:
        arguments = build_parser().parse_args(
            ["sr", "census", "source.so", "packets.jsonl", "--library", "x", "-o", "out"]
        )
        self.assertEqual((arguments.command, arguments.sr_command), ("sr", "census"))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, packets = _thumb_fixture(root)
            outputs = [root / "one", root / "two"]
            for output in outputs:
                self.assertEqual(
                    main(
                        [
                            "sr",
                            "census",
                            str(source),
                            str(packets),
                            "--library",
                            "fixture.so",
                            "-o",
                            str(output),
                            "--expected-packet-pcs",
                            "4",
                            "--expected-base-instances",
                            "3",
                        ]
                    ),
                    0,
                )
            for name in ("instances.jsonl.gz", "forms.jsonl", "census-summary.json"):
                self.assertEqual((outputs[0] / name).read_bytes(), (outputs[1] / name).read_bytes())
            summary = read_json(outputs[0] / "census-summary.json")
            self.assertEqual(summary["gate"]["decision"], "PASS")


def _thumb_fixture(root: Path) -> tuple[Path, Path]:
    source = root / "thumb.o"
    # adds r0, #1; it eq; addeq r0, #1; bx lr
    write_arm_elf(source, text=bytes.fromhex("401c08bf401c7047"), thumb=True)
    return source, _scan_to_packets(source, root / "functions.jsonl")


def _scan_to_packets(source: Path, path: Path) -> Path:
    packets, rejected = scan_elf(source)
    if rejected:
        raise AssertionError(rejected)
    write_jsonl(path, packets)
    return path


if __name__ == "__main__":
    unittest.main()
