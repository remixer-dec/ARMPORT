from __future__ import annotations

import gzip
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.io import read_json, write_json
from armport.sr_image import (
    SrBoundaryBinding,
    SrGuestImageSpec,
    _resolve_symbol,
    _write_jsonl_gzip,
    build_boundary_objects,
    build_guest_images,
    relocation_plan,
    run_sr_image,
)


class SrImageTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("arm-linux-gnueabihf-as")
                         and shutil.which("arm-linux-gnueabihf-ld"), "ARM binutils required")
    def test_prelink_blocks_competing_visible_definitions(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            def image(name, base, visibility="", flags=()):
                source = root / f"{name}.s"
                source.write_text(
                    ".data\n.global shared_value\n"
                    f"{visibility}\n"
                    ".type shared_value, %object\nshared_value: .word 7\n"
                    ".size shared_value, .-shared_value\n.word shared_value\n"
                )
                obj = source.with_suffix(".o")
                library = root / name
                subprocess.run(["arm-linux-gnueabihf-as", "-o", str(obj), str(source)],
                               check=True, capture_output=True)
                subprocess.run(["arm-linux-gnueabihf-ld", "-shared", *flags, "-o",
                                str(library), str(obj)], check=True, capture_output=True)
                return SrGuestImageSpec(name, library, base)

            root_image = image("root.so", 0x1000_0000, ".protected shared_value")
            dependency = image("dependency.so", 0x1400_0000)
            for specs in ((root_image, dependency), (dependency, root_image)):
                with self.subTest(order=[spec.name for spec in specs]):
                    plan = relocation_plan(specs)
                    self.assertEqual(plan["decision"], "BLOCKED_ON_SYMBOL_PREEMPTION")
                    blocked = [row for row in plan["records"]
                               if row["classification"] == "BLOCKED_SYMBOL_PREEMPTION"]
                    self.assertEqual([(row["library"], row["symbol"], row["competing_images"])
                                      for row in blocked], [("dependency.so", "shared_value", ["root.so"])])
            output = root / "blocked"
            with self.assertRaisesRegex(InputError, "SR_IMAGE_SYMBOL_PREEMPTION"):
                build_guest_images((root_image, dependency), {}, output)
            self.assertEqual(list(output.glob("*.srimg")), [])
            ledger = root / "boundary.json"
            write_json(ledger, {"schema_version": 1, "bindings": []})
            with self.assertRaisesRegex(InputError, "SR_IMAGE_SYMBOL_PREEMPTION"):
                run_sr_image((root_image, dependency), root / "plan", boundary_ledger=ledger)
            summary = read_json(root / "plan" / "relocation-plan-summary.json")
            self.assertEqual(summary["classification_counts"]["BLOCKED_SYMBOL_PREEMPTION"], 1)
            self.assertFalse((root / "plan" / "prelinked").exists())

            for name, visibility, flags in (
                ("protected.so", ".protected shared_value", ()),
                ("hidden.so", ".hidden shared_value", ()),
                ("symbolic.so", "", ("-Bsymbolic",)),
            ):
                with self.subTest(name=name):
                    local = image(name, dependency.guest_base, visibility, flags)
                    self.assertEqual(relocation_plan((root_image, local))["decision"], "READY")
                    self.assertEqual(build_guest_images(
                        (root_image, local), {}, root / f"prelinked-{name}",
                    )["decision"], "PASS")

    def test_symbol_resolution_covers_internal_g2g_import_data_and_weak(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "image.so"
            source.write_bytes(b"elf-placeholder")
            spec = SrGuestImageSpec("one.so", source, 0x1000_0000)
            exports = {"guest": (("two.so", 0x1234),)}
            bases = {"one.so": 0x1000_0000, "two.so": 0x1400_0000}
            bindings = {
                "guest": SrBoundaryBinding(
                    "guest", "G2G", 0, target_image="two.so", target_symbol="guest",
                ),
                "host": SrBoundaryBinding("host", "IMPORT", 0x10000, size=8),
                "data": SrBoundaryBinding("data", "DATA", 0x10008, size=4),
                "weak": SrBoundaryBinding("weak", "WEAK_ABSENT", 0),
            }
            internal = {
                "symbol": "local", "defined": True, "symbol_value": 0x88,
            }
            self.assertEqual(
                _resolve_symbol(spec, internal, bindings, exports, bases),
                (0x1000_0088, "INTERNAL"),
            )
            for symbol, expected in (
                ("guest", (0x1400_1234, "G2G")),
                ("host", (0x10000, "IMPORT")),
                ("data", (0x10008, "DATA")),
                ("weak", (0, "WEAK_ABSENT")),
            ):
                self.assertEqual(_resolve_symbol(
                    spec, {"symbol": symbol, "defined": False}, bindings, exports, bases,
                ), expected)

    def test_boundary_objects_are_deterministic_and_reject_overlap(self) -> None:
        bindings = {
            "call": SrBoundaryBinding("call", "IMPORT", 0x10000, size=8),
            "word": SrBoundaryBinding(
                "word", "DATA", 0x10008, size=4, contents=b"\x01\x02\x03\x04",
            ),
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = build_boundary_objects(bindings, root / "first.bin")
            second = build_boundary_objects(bindings, root / "second.bin")
            self.assertEqual(first, second)
            self.assertEqual((root / "first.bin").read_bytes(), (root / "second.bin").read_bytes())
            self.assertEqual((root / "first.bin").read_bytes()[8:12], b"\x01\x02\x03\x04")
            overlapping = {
                **bindings,
                "bad": SrBoundaryBinding("bad", "DATA", 0x10004, size=4),
            }
            with self.assertRaisesRegex(InputError, "overlap"):
                build_boundary_objects(overlapping, root / "bad.bin")

    def test_relocation_audit_gzip_has_stable_bytes(self) -> None:
        records = ({"offset": 4, "type": "R_ARM_RELATIVE", "result": 8},)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _write_jsonl_gzip(root / "a.gz", records)
            _write_jsonl_gzip(root / "b.gz", records)
            self.assertEqual((root / "a.gz").read_bytes(), (root / "b.gz").read_bytes())
            with gzip.open(root / "a.gz", "rt") as handle:
                self.assertIn("R_ARM_RELATIVE", handle.read())

    def test_unknown_symbol_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "image.so"
            source.write_bytes(b"placeholder")
            spec = SrGuestImageSpec("one.so", source, 0x1000_0000)
            with self.assertRaisesRegex(InputError, "UNRESOLVED"):
                _resolve_symbol(
                    spec, {"symbol": "missing", "defined": False}, {}, {},
                    {"one.so": 0x1000_0000},
                )


if __name__ == "__main__":
    unittest.main()
