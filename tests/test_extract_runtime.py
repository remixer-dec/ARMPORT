from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from elftools.elf.elffile import ELFFile

from armport.extract_runtime import validate_runtime_matches
from armport.extract import scan_elf
from tests.helpers import (
    write_arm_call_elf,
    write_arm_elf,
    write_arm_runtime_unwind_elf,
)


class RuntimeReferenceTests(unittest.TestCase):
    @staticmethod
    def _write_archive(path: Path, members: list[tuple[str, bytes]]) -> None:
        image = bytearray(b"!<arch>\n")
        for name, raw in members:
            image.extend(
                (f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(raw):<10}`\n").encode()
            )
            image.extend(raw)
            if len(raw) % 2:
                image.extend(b"\n")
        path.write_bytes(image)

    def _validate(self, *, tamper=False, spoof=False, relocation=False):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            reference, source = root / "ref.o", root / "source.o"
            if relocation:
                write_arm_call_elf(reference)
                write_arm_call_elf(source)
            else:
                write_arm_elf(reference)
                write_arm_elf(source, text=bytes.fromhex("020080e21eff2fe1") if tamper else None)
            raw = reference.read_bytes()
            archive = root / "reference.a"
            self._write_archive(archive, [("ref.o", raw)])
            matches = root / "matches.jsonl"
            matches.write_text(json.dumps({
                "section_index": 1, "section_offset": 0,
                "matches": [{"member": "ref.o", "reference_section": 1,
                             "reference_offset": 0, "size": 8,
                             "symbol": "caller" if relocation else "add_one",
                             "mode": "thumb" if spoof else "arm"}],
            })+"\n")
            with source.open("rb") as handle:
                return validate_runtime_matches(ELFFile(handle), archive, matches)

    def test_exact_reference_bytes_and_symbol_supply_state(self):
        proofs, rejected = self._validate()
        self.assertEqual(rejected, {})
        self.assertEqual(set(proofs), {(1, 0)})
        self.assertEqual(proofs[(1, 0)].mode, "arm")
        self.assertEqual(proofs[(1, 0)].method, "runtime_object_link_replay_v1")
        self.assertEqual(
            [(item.offset, item.size, item.kind) for item in proofs[(1, 0)].layout_regions],
            [(0, 8, "arm")],
        )
        self.assertNotIn("layout_regions", proofs[(1, 0)].to_dict())

    def test_exact_runtime_mapping_owns_unreachable_code(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            reference, source = root / "ref.o", root / "source.o"
            body = bytes.fromhex(
                "1eff2fe1"  # bx lr
                "010080e2"  # unreachable add r0,r0,#1
                "1eff2fe1"  # unreachable bx lr
            )
            write_arm_elf(reference, text=body)
            write_arm_elf(source, text=body)
            archive = root / "reference.a"
            self._write_archive(archive, [("ref.o", reference.read_bytes())])
            matches = root / "matches.jsonl"
            matches.write_text(json.dumps({
                "section_index": 1,
                "section_offset": 0,
                "matches": [{
                    "member": "ref.o",
                    "reference_section": 1,
                    "reference_offset": 0,
                    "size": len(body),
                    "symbol": "add_one",
                    "mode": "arm",
                }],
            }) + "\n")

            plain_functions, plain_rejected = scan_elf(source)
            functions, rejected = scan_elf(
                source, runtime_reference=(archive, matches)
            )

        self.assertEqual(plain_rejected, [])
        self.assertIn("aligned_a32_residual_lookup", {
            region["evidence"] for region in plain_functions[0]["extraction_evidence"]["regions"]
        })
        self.assertEqual(rejected, [])
        self.assertEqual(len(functions), 1)
        regions = functions[0]["extraction_evidence"]["regions"]
        self.assertIn(
            {
                "offset": 4,
                "size": 8,
                "kind": "code",
                "evidence": "runtime_object_mapping_code",
            },
            regions,
        )

    def test_mutated_source_does_not_inherit_reference_state(self):
        proofs, rejected = self._validate(tamper=True)
        self.assertFalse(proofs)
        self.assertEqual(rejected, {"immutable_bytes": 1})

    def test_spoofed_state_does_not_override_reference_symbol(self):
        with self.assertRaisesRegex(ValueError, "state/range mismatch"):
            self._validate(spoof=True)

    def test_unresolved_relocation_cannot_be_masked_into_a_match(self):
        proofs, rejected = self._validate(relocation=True)
        self.assertFalse(proofs)
        self.assertEqual(rejected, {"branch_symbol": 1})

    def test_robust_callee_bytes_resolve_caller_without_admitting_callee(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            caller, helper, source = (
                root / "caller.o",
                root / "helper.o",
                root / "source.o",
            )
            write_arm_call_elf(caller)
            tail = bytes.fromhex("0000a0e10000a0e10000a0e1")
            write_arm_call_elf(
                helper,
                caller="helper",
                callee="absent",
                tail=tail,
            )
            helper_text = bytes.fromhex("feffffeb1eff2fe1") + tail
            write_arm_elf(
                source,
                text=bytes.fromhex("000000eb1eff2fe1") + helper_text,
            )
            archive = root / "reference.a"
            self._write_archive(
                archive,
                [("caller.o", caller.read_bytes()), ("helper.o", helper.read_bytes())],
            )
            matches = root / "matches.jsonl"
            matches.write_text(
                json.dumps({
                    "section_index": 1,
                    "section_offset": 0,
                    "matches": [{
                        "member": "caller.o",
                        "reference_section": 1,
                        "reference_offset": 0,
                        "size": 8,
                        "symbol": "caller",
                        "mode": "arm",
                    }],
                }) + "\n" +
                json.dumps({
                    "section_index": 1,
                    "section_offset": 8,
                    "matches": [{
                        "member": "helper.o",
                        "reference_section": 1,
                        "reference_offset": 0,
                        "size": len(helper_text),
                        "symbol": "helper",
                        "mode": "arm",
                    }],
                }) + "\n"
            )
            with source.open("rb") as handle:
                proofs, rejected = validate_runtime_matches(
                    ELFFile(handle), archive, matches
                )
        self.assertEqual(set(proofs), {(1, 0)})
        self.assertEqual(rejected, {"branch_symbol": 1})

    def test_short_callee_match_cannot_seed_another_proof(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            caller, helper, source = (
                root / "caller.o",
                root / "helper.o",
                root / "source.o",
            )
            write_arm_call_elf(caller)
            write_arm_call_elf(helper, caller="helper", callee="absent")
            helper_text = bytes.fromhex("feffffeb1eff2fe1")
            write_arm_elf(
                source,
                text=bytes.fromhex("000000eb1eff2fe1") + helper_text,
            )
            archive = root / "reference.a"
            self._write_archive(
                archive,
                [("caller.o", caller.read_bytes()), ("helper.o", helper.read_bytes())],
            )
            matches = root / "matches.jsonl"
            rows = [
                {
                    "section_index": 1,
                    "section_offset": offset,
                    "matches": [{
                        "member": member,
                        "reference_section": 1,
                        "reference_offset": 0,
                        "size": 8,
                        "symbol": symbol,
                        "mode": "arm",
                    }],
                }
                for offset, member, symbol in (
                    (0, "caller.o", "caller"),
                    (8, "helper.o", "helper"),
                )
            ]
            matches.write_text("".join(json.dumps(row) + "\n" for row in rows))
            with source.open("rb") as handle:
                proofs, rejected = validate_runtime_matches(
                    ELFFile(handle), archive, matches
                )
        self.assertFalse(proofs)
        self.assertEqual(rejected, {"branch_symbol": 2})

    def test_exact_archive_leaf_backtracks_a_short_wrapper_relocation(self):
        for mutate_leaf in (False, True):
            with self.subTest(mutate_leaf=mutate_leaf):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    caller, leaf, source = (
                        root / "caller.o",
                        root / "leaf.o",
                        root / "source.o",
                    )
                    write_arm_call_elf(caller, callee="add_one")
                    write_arm_elf(leaf)
                    leaf_body = bytes.fromhex(
                        "020080e21eff2fe1"
                        if mutate_leaf else "010080e21eff2fe1"
                    )
                    write_arm_elf(
                        source,
                        text=bytes.fromhex("000000eb1eff2fe1") + leaf_body,
                    )
                    archive = root / "reference.a"
                    self._write_archive(
                        archive,
                        [
                            ("caller.o", caller.read_bytes()),
                            ("leaf.o", leaf.read_bytes()),
                        ],
                    )
                    matches = root / "matches.jsonl"
                    matches.write_text(json.dumps({
                        "section_index": 1,
                        "section_offset": 0,
                        "matches": [{
                            "member": "caller.o",
                            "reference_section": 1,
                            "reference_offset": 0,
                            "size": 8,
                            "symbol": "caller",
                            "mode": "arm",
                        }],
                    }) + "\n")
                    with source.open("rb") as handle:
                        proofs, rejected = validate_runtime_matches(
                            ELFFile(handle), archive, matches
                        )
                if mutate_leaf:
                    self.assertFalse(proofs)
                    self.assertEqual(rejected, {"branch_symbol": 1})
                else:
                    self.assertEqual(set(proofs), {(1, 0)})
                    self.assertEqual(rejected, {})

    def test_code_and_unwind_correspondence_proves_state_separately(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            reference, source = root / "ref.o", root / "source.o"
            write_arm_runtime_unwind_elf(reference)
            write_arm_runtime_unwind_elf(source)
            archive = root / "reference.a"
            self._write_archive(archive, [("ref.o", reference.read_bytes())])
            matches = root / "matches.jsonl"
            matches.write_text(json.dumps({
                "section_index": 1,
                "section_offset": 0,
                "matches": [{
                    "member": "ref.o",
                    "reference_section": 1,
                    "reference_offset": 0,
                    "size": 20,
                    "symbol": "caller",
                    "mode": "arm",
                }],
            }) + "\n")
            with source.open("rb") as handle:
                proofs, rejected = validate_runtime_matches(
                    ELFFile(handle), archive, matches
                )
        self.assertEqual(rejected, {"branch_symbol": 1})
        self.assertEqual(
            proofs[(1, 0)].method,
            "runtime_object_unwind_correspondence_v1",
        )

    def test_unwind_mismatch_and_short_code_fail_closed(self):
        for changed_unwind, robust in ((True, True), (False, False)):
            with self.subTest(changed_unwind=changed_unwind, robust=robust):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    reference, source = root / "ref.o", root / "source.o"
                    write_arm_runtime_unwind_elf(reference, robust=robust)
                    write_arm_runtime_unwind_elf(
                        source,
                        unwind_word=(
                            0x80A8B0B0 if changed_unwind else 0x80B0B0B0
                        ),
                        robust=robust,
                    )
                    archive = root / "reference.a"
                    self._write_archive(
                        archive, [("ref.o", reference.read_bytes())]
                    )
                    size = 20 if robust else 8
                    matches = root / "matches.jsonl"
                    matches.write_text(json.dumps({
                        "section_index": 1,
                        "section_offset": 0,
                        "matches": [{
                            "member": "ref.o",
                            "reference_section": 1,
                            "reference_offset": 0,
                            "size": size,
                            "symbol": "caller",
                            "mode": "arm",
                        }],
                    }) + "\n")
                    with source.open("rb") as handle:
                        proofs, rejected = validate_runtime_matches(
                            ELFFile(handle), archive, matches
                        )
                self.assertFalse(proofs)
                self.assertEqual(rejected, {"branch_symbol": 1})


if __name__ == "__main__":
    unittest.main()
