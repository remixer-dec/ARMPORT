from __future__ import annotations

import gzip
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.sr_image import (
    SrBoundaryBinding,
    SrGuestImageSpec,
    _resolve_symbol,
    _write_jsonl_gzip,
    build_boundary_objects,
)


class SrImageTests(unittest.TestCase):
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
