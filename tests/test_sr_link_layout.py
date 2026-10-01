from __future__ import annotations

import tempfile
import unittest
import shutil
from pathlib import Path

from armport.errors import ToolchainError
from armport.sr_link_layout import (
    audit_sr_c5r_layout,
    build_sr_c5r_layout_proof,
    write_android_audit,
)


class SrLinkLayoutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._temporary = tempfile.TemporaryDirectory(prefix="armport-sr-c5r-")
        cls.output = Path(cls._temporary.name) / "proof"
        cls.result = build_sr_c5r_layout_proof(cls.output)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._temporary.cleanup()

    def test_both_layouts_pass(self) -> None:
        self.assertEqual(self.result["decision"], "PASS")
        self.assertEqual(self.result["configurations"], 2)
        self.assertEqual(self.result["linked_libraries"], 5)

    def test_load_and_registration_mismatch_gates_pass(self) -> None:
        report = (self.output / "load-run.tsv").read_text(encoding="utf-8")
        self.assertIn("embedded\tPASS\tPASS", report)
        self.assertIn("extracted\tPASS\tPASS", report)
        self.assertEqual(report.count("initializer-order=1,2"), 2)

    def test_product_and_extracted_library_sets(self) -> None:
        embedded = {path.name for path in (self.output / "embedded").glob("*.so")}
        extracted = {path.name for path in (self.output / "extracted").glob("*.so")}
        self.assertIn("libMBExpMobile.so", embedded)
        self.assertIn("libfmodex.so", embedded)
        self.assertNotIn("libsr-c5r-support.so", embedded)
        self.assertIn("libsr-c5r-support.so", extracted)

    def test_same_translated_bytes_survive_extraction(self) -> None:
        self.assertEqual(self.result["translated_symbols_identical"], 3)

    def test_android_link_kit_reuses_host_assembled_objects(self) -> None:
        kit = self.output / "android-link-kit"
        for name in (
            "c5r_translated_mb.o",
            "c5r_translated_fmod.o",
            "c5r_translated_support.o",
            "libsr_runtime.a",
            "libsr_stubs.a",
            "build-c5r-android.sh",
        ):
            self.assertTrue((kit / name).is_file(), name)

    def test_combined_audit_requires_and_records_host_execution_gate(self) -> None:
        android = self.output / "android-test"
        android.mkdir()
        for name in ("embedded", "extracted"):
            shutil.copytree(self.output / name, android / name)
        report = self.output / "combined-test.tsv"
        write_android_audit(android, report)
        text = report.read_text(encoding="utf-8")
        self.assertIn("host_load_runs\t2/2", text)
        self.assertIn("android_linked_libraries\t5/5", text)

    def test_audit_fails_closed_on_product_library_set_change(self) -> None:
        extra = self.output / "embedded" / "libunexpected.so"
        extra.write_bytes((self.output / "embedded" / "libfmodex.so").read_bytes())
        try:
            with self.assertRaisesRegex(ToolchainError, "SR_C5R_LIBRARY_SET"):
                audit_sr_c5r_layout(self.output)
        finally:
            extra.unlink()


if __name__ == "__main__":
    unittest.main()
