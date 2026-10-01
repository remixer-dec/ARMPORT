from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.io import stable_digest
from armport.sr_boundary import (
    BoundaryImage,
    build_boundary_ledger,
    generate_prototype_proof,
    validate_boundary_ledger,
)


PRODUCT_ROOT = Path(
    "armport-workspace/runs/"
    "mnb_noobb_3-1-5ec62d1760c8-20260801-073731/"
    "source-libraries/armeabi-v7a"
)


class SrBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not (PRODUCT_ROOT / "libMBExpMobile.so").is_file():
            raise unittest.SkipTest("product ELF fixture is not present")
        cls.ledger = build_boundary_ledger([
            BoundaryImage("libMBExpMobile.so", PRODUCT_ROOT / "libMBExpMobile.so"),
            BoundaryImage("libfmodex.so", PRODUCT_ROOT / "libfmodex.so"),
        ])

    def test_complete_product_import_inventory_is_classified(self) -> None:
        sources = {item["name"]: item["imports"] for item in self.ledger["sources"]}
        self.assertEqual(sources["libMBExpMobile.so"], 380)
        self.assertEqual(sources["libfmodex.so"], 110)
        self.assertEqual(self.ledger["summary"]["kind_counts"]["import"], 423)
        self.assertEqual(self.ledger["summary"]["import_unimplemented"], 0)
        self.assertEqual(self.ledger["summary"]["kind_counts"]["export"], 3)
        self.assertGreaterEqual(self.ledger["summary"]["kind_counts"]["callback"], 20)

    def test_width_struct_and_special_classes_are_explicit(self) -> None:
        entries = {item["key"]: item for item in self.ledger["entries"]}
        self.assertEqual(entries["import:nv_android_init"]["boundary_class"], "WEAK_ABSENT")
        self.assertEqual(entries["import:__cxa_type_match"]["boundary_class"], "WEAK_ABSENT")
        self.assertEqual(entries["import:__cxa_begin_cleanup"]["boundary_class"], "G2G")
        self.assertEqual(entries["import:__sF"]["boundary_class"], "DATA")
        self.assertEqual(entries["import:sigsetjmp"]["boundary_class"], "INLINE")
        self.assertTrue(entries["import:strtol"]["width_sensitive"])
        self.assertIn("LP32", entries["import:strtol"]["width_rule"])
        self.assertTrue(any(
            item["class"].startswith("struct(stat32)")
            for item in entries["import:stat"]["parameters"]
        ))
        self.assertEqual(entries["import:dlopen"]["boundary_class"], "HLE_NATIVE")

    def test_prototype_proof_assigns_real_header_symbols(self) -> None:
        source = generate_prototype_proof(self.ledger)
        self.assertIn("#include <android/configuration.h>", source)
        self.assertIn("#include <GLES2/gl2.h>", source)
        self.assertIn("= &AConfiguration_new;", source)
        self.assertIn("= &pthread_create;", source)
        self.assertNotIn("FMOD_System_Create", source)
        self.assertEqual(
            source.count("typedef "),
            self.ledger["summary"]["prototype_proof_counts"]["assignment"],
        )

    def test_identity_and_generation_are_deterministic(self) -> None:
        second = build_boundary_ledger([
            BoundaryImage("libMBExpMobile.so", PRODUCT_ROOT / "libMBExpMobile.so"),
            BoundaryImage("libfmodex.so", PRODUCT_ROOT / "libfmodex.so"),
        ])
        self.assertEqual(second, self.ledger)
        self.assertEqual(generate_prototype_proof(second), generate_prototype_proof(self.ledger))

    def test_unknown_class_and_missing_width_rule_fail_closed(self) -> None:
        for mutate, message in (
            (lambda value: value["entries"][0].__setitem__("boundary_class", "UNKNOWN"),
             "invalid class"),
            (lambda value: _remove_width_rule(value), "missing width rule"),
        ):
            changed = copy.deepcopy(self.ledger)
            mutate(changed)
            changed["summary"] = _summary_like(changed)
            changed["boundary_ledger_id"] = stable_digest({
                key: item for key, item in changed.items() if key != "boundary_ledger_id"
            })
            with self.assertRaisesRegex(InputError, message):
                validate_boundary_ledger(changed)


def _remove_width_rule(value: dict) -> None:
    entry = next(item for item in value["entries"] if item["width_sensitive"])
    entry["width_rule"] = None


def _summary_like(value: dict) -> dict:
    # Validation reaches entry checks before comparing this intentionally stale
    # summary.  Keeping the helper explicit makes that ordering part of the test.
    return value["summary"]


if __name__ == "__main__":
    unittest.main()
