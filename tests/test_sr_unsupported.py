from __future__ import annotations

import copy
import io
import json
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from armport.cli import EXIT_INCOMPLETE, EXIT_INPUT, main
from armport.errors import InputError
from armport.io import read_json, stable_digest
from armport.sr_unsupported import (
    AddressRange,
    RuntimeUnsupportedDetector,
    UnsupportedFeatureTrap,
    runtime_unsupported_report,
    scan_unsupported_elf,
    validate_unsupported_report,
)


PRODUCT = Path(
    "armport-workspace/runs/"
    "mnb_noobb_3-1-5ec62d1760c8-20260801-073731/"
    "source-libraries/armeabi-v7a/libfmodex.so"
)
PRODUCT_MAIN = PRODUCT.with_name("libMBExpMobile.so")


class SrUnsupportedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = RuntimeUnsupportedDetector(
            translated_images=("libMBExpMobile.so", "libfmodex.so"),
            executable_ranges=(AddressRange(0x1000, 0x2000, "guest-rx"),),
            owned_entries=(
                AddressRange(0x1100, 0x1200, "arm-owner", "A32"),
                AddressRange(0x1300, 0x1400, "thumb-owner", "THUMB"),
            ),
        )

    def test_runtime_code_generation_traps_when_mprotect_adds_exec(self) -> None:
        finding = self.detector.observe({
            "kind": "mprotect", "address": 0x3000, "size": 0x1000,
            "old_prot": 3, "new_prot": 5,
        })
        self.assertEqual(finding["class"], "SR_RUNTIME_CODE_GENERATION")
        self.assertEqual(finding["action"], "trap")
        self.assertIsNone(self.detector.observe({
            "kind": "mprotect", "address": 0x3000, "size": 0x1000,
            "old_prot": 3, "new_prot": 1,
        }))
        combined = self.detector.observe_all({
            "kind": "mprotect", "address": 0x3000, "size": 0x1000,
            "old_prot": 3, "new_prot": 7,
        })
        self.assertEqual(
            [item["class"] for item in combined],
            ["SR_RUNTIME_CODE_GENERATION", "SR_SELF_MODIFYING_CODE"],
        )
        with self.assertRaises(UnsupportedFeatureTrap) as trapped:
            self.detector.enforce({
                "kind": "mprotect", "address": 0x3000, "size": 0x1000,
                "old_prot": 3, "new_prot": 5,
            })
        self.assertEqual(trapped.exception.findings[0]["action"], "trap")

    def test_untranslated_private_arm32_dlopen_traps(self) -> None:
        finding = self.detector.observe({
            "kind": "dlopen", "path": "/data/user/0/game/lib/extra.so", "elf_class": 32,
        })
        self.assertEqual(finding["class"], "SR_UNTRANSLATED_ARM32_DLOPEN")
        self.assertIsNone(self.detector.observe({
            "kind": "dlopen", "path": "/data/app/game/lib/libfmodex.so", "elf_class": 32,
        }))
        self.assertIsNone(self.detector.observe({
            "kind": "dlopen", "path": "/system/lib/libc.so", "elf_class": 32,
        }))
        traversed = self.detector.observe({
            "kind": "android_dlopen_ext",
            "path": "/system/../data/user/0/game/extra.so",
            "elf_class": None,
        })
        self.assertEqual(traversed["class"], "SR_UNTRANSLATED_ARM32_DLOPEN")

    def test_self_modifying_write_traps(self) -> None:
        finding = self.detector.observe({
            "kind": "memory_write", "address": 0x1FFC, "size": 8,
        })
        self.assertEqual(finding["class"], "SR_SELF_MODIFYING_CODE")
        self.assertIsNone(self.detector.observe({
            "kind": "memory_write", "address": 0x2000, "size": 8,
        }))

    def test_unowned_and_wrong_isa_entries_trap(self) -> None:
        unowned = self.detector.observe({"kind": "entry", "target": 0x1200, "isa": "A32"})
        wrong_isa = self.detector.observe({"kind": "entry", "target": 0x1101, "isa": "THUMB"})
        self.assertEqual(unowned["class"], "SR_UNOWNED_ENTRY")
        self.assertEqual(wrong_isa["class"], "SR_ENTRY_ISA_MISMATCH")
        self.assertIsNone(self.detector.observe(
            {"kind": "entry", "target": 0x1100, "isa": "A32"}
        ))
        self.assertIsNone(self.detector.observe(
            {"kind": "entry", "target": 0x1301, "isa": "THUMB"}
        ))
        encoded_wrong = self.detector.observe(
            {"kind": "entry", "target": 0x1101, "isa": "A32"}
        )
        self.assertEqual(encoded_wrong["class"], "SR_ENTRY_ISA_MISMATCH")

    def test_malformed_runtime_event_fails_closed(self) -> None:
        with self.assertRaisesRegex(InputError, "event kind"):
            self.detector.observe({"kind": "unknown"})
        with self.assertRaisesRegex(InputError, "event range"):
            self.detector.observe({
                "kind": "memory_write", "address": 0x1000, "size": 0,
            })
        with self.assertRaisesRegex(InputError, "guest address space"):
            self.detector.observe({
                "kind": "entry", "target": 1 << 32, "isa": "A32",
            })
        without_write_map = RuntimeUnsupportedDetector(
            translated_images=("main.so",), executable_ranges=(), owned_entries=(),
        )
        with self.assertRaisesRegex(InputError, "executable ranges"):
            without_write_map.observe({
                "kind": "memory_write", "address": 0x1000, "size": 4,
            })

    def test_runtime_report_is_complete_replayable_and_identity_checked(self) -> None:
        report = runtime_unsupported_report(
            self.detector,
            (
                {
                    "kind": "mprotect", "address": 0x3000, "size": 0x1000,
                    "old_prot": 3, "new_prot": 7,
                },
                {
                    "kind": "dlopen", "path": "/data/app/game/extra.so",
                    "elf_class": 32,
                },
                {"kind": "memory_write", "address": 0x1000, "size": 4},
                {"kind": "entry", "target": 0x1200, "isa": "A32"},
            ),
            source="events.jsonl",
            source_sha256="0" * 64,
        )
        validate_unsupported_report(report)
        self.assertEqual(report["decision"], "TRAP_REQUIRED")
        self.assertEqual(report["event_count"], 4)
        self.assertEqual(sum(report["finding_counts"].values()), 5)
        self.assertEqual(
            set(report["finding_counts"]),
            {
                "SR_RUNTIME_CODE_GENERATION",
                "SR_UNTRANSLATED_ARM32_DLOPEN",
                "SR_SELF_MODIFYING_CODE",
                "SR_UNOWNED_ENTRY",
            },
        )
        tampered = copy.deepcopy(report)
        tampered["finding_counts"]["SR_SELF_MODIFYING_CODE"] = 1
        tampered["report_id"] = stable_digest({
            key: value for key, value in tampered.items() if key != "report_id"
        })
        with self.assertRaisesRegex(InputError, "finding counts"):
            validate_unsupported_report(tampered)

    def test_wrong_host_elf_is_an_explicit_census_trap(self) -> None:
        report = scan_unsupported_elf(Path(sys.executable))
        validate_unsupported_report(report)
        self.assertEqual(report["decision"], "TRAP_REQUIRED")
        self.assertIn("SR_UNSUPPORTED_ELF_ABI", report["finding_counts"])
        self.assertEqual(len(report["source_sha256"]), 64)

    def test_writable_executable_segment_is_a_static_self_modify_trap(self) -> None:
        if not PRODUCT.is_file():
            self.skipTest("product ELF fixture is not present")
        image = bytearray(PRODUCT.read_bytes())
        self.assertEqual(image[4:6], b"\x01\x01")
        program_offset = struct.unpack_from("<I", image, 28)[0]
        program_size = struct.unpack_from("<H", image, 42)[0]
        program_count = struct.unpack_from("<H", image, 44)[0]
        changed = False
        for index in range(program_count):
            offset = program_offset + index * program_size
            kind = struct.unpack_from("<I", image, offset)[0]
            flags = struct.unpack_from("<I", image, offset + 24)[0]
            if kind == 1 and flags & 1:
                struct.pack_into("<I", image, offset + 24, flags | 2)
                changed = True
                break
        self.assertTrue(changed)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "writable-text.so"
            path.write_bytes(image)
            report = scan_unsupported_elf(path)
        validate_unsupported_report(report)
        self.assertEqual(report["decision"], "TRAP_REQUIRED")
        self.assertIn("SR_SELF_MODIFYING_CODE", report["finding_counts"])

    def test_known_dynamic_entry_outside_ownership_traps_at_census(self) -> None:
        if not PRODUCT.is_file():
            self.skipTest("product ELF fixture is not present")
        report = scan_unsupported_elf(
            PRODUCT,
            owned_code=(AddressRange(0, 1, "deliberately-incomplete", "BOTH"),),
        )
        validate_unsupported_report(report)
        self.assertIn("SR_UNOWNED_ENTRY", report["finding_counts"])

    def test_real_product_elf_has_runtime_dlopen_guard_and_no_static_trap(self) -> None:
        if not PRODUCT.is_file():
            self.skipTest("product ELF fixture is not present")
        report = scan_unsupported_elf(PRODUCT)
        validate_unsupported_report(report)
        self.assertEqual(report, scan_unsupported_elf(PRODUCT))
        self.assertEqual(report["decision"], "RUNTIME_GUARD_REQUIRED")
        self.assertIn("arm32_dlopen", report["runtime_guards"])
        self.assertIn("guest_executable_write", report["runtime_guards"])
        self.assertIn("owned_entry_dispatch", report["runtime_guards"])
        self.assertEqual(report["findings"], [])

    def test_product_without_sensitive_imports_still_requires_runtime_guards(self) -> None:
        if not PRODUCT_MAIN.is_file():
            self.skipTest("product ELF fixture is not present")
        report = scan_unsupported_elf(PRODUCT_MAIN)
        validate_unsupported_report(report)
        self.assertEqual(report["decision"], "RUNTIME_GUARD_REQUIRED")
        self.assertEqual(
            report["runtime_guards"],
            ["guest_executable_write", "owned_entry_dispatch"],
        )
        self.assertEqual(report["findings"], [])

    def test_cli_preserves_guard_required_and_refuses_output_reuse(self) -> None:
        if not PRODUCT.is_file():
            self.skipTest("product ELF fixture is not present")
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "g2"
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                status = main([
                    "sr", "unsupported-scan", str(PRODUCT), "-o", str(output),
                ])
            self.assertEqual(status, EXIT_INCOMPLETE)
            self.assertIn("decision=RUNTIME_GUARD_REQUIRED", stdout.getvalue())
            report = read_json(output / f"{PRODUCT.name}.unsupported.json")
            validate_unsupported_report(report)
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                second = main([
                    "sr", "unsupported-scan", str(PRODUCT), "-o", str(output),
                ])
            self.assertEqual(second, EXIT_INPUT)
            self.assertIn("output namespace is not empty", stderr.getvalue())

    def test_cli_runtime_report_binds_named_guard_contract(self) -> None:
        if not PRODUCT.is_file():
            self.skipTest("product ELF fixture is not present")
        whole_window = {
            "start": "0x0", "end": "0x100000000", "label": "guest", "isa": "BOTH",
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "ranges.json"
            events = root / "events.jsonl"
            output = root / "g2"
            config.write_text(json.dumps({
                "executable_ranges": [whole_window],
                "owned_entries": [whole_window],
                "elf_owned_entries": {PRODUCT.name: [whole_window]},
            }), encoding="utf-8")
            events.write_text("", encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                status = main([
                    "sr", "unsupported-scan", str(PRODUCT), "-o", str(output),
                    "--owned-ranges", str(config),
                    "--runtime-events", str(events),
                ])
            self.assertEqual(status, EXIT_INCOMPLETE)
            report = read_json(output / "runtime-unsupported.json")
            validate_unsupported_report(report)
            self.assertEqual(report["event_count"], 0)
            self.assertEqual(
                report["runtime_contract"]["owned_entries"][0]["end"], 1 << 32,
            )
            census = read_json(output / f"{PRODUCT.name}.unsupported.json")
            validate_unsupported_report(census)
            self.assertEqual(census["owned_entry_contract"][0]["end"], 1 << 32)


if __name__ == "__main__":
    unittest.main()
