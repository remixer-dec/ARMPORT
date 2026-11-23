from __future__ import annotations

import gzip
import hashlib
import json
import struct
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from armport import sr_loader
from armport.errors import InputError


ROOT = Path(__file__).resolve().parents[1]


def _text(value: str, size: int) -> bytes:
    raw = value.encode("ascii")
    return raw + bytes(size - len(raw))


def _valid_output() -> bytes:
    bases = (0x7000_0000, 0x7100_0000)
    images = (
        sr_loader._IMAGE_RESULT.pack(
            _text("libfmodex.so", 48), b"a" * 32,
            bases[0], 0, 0x1000, 0x100, 4, 0, 1, 0, 4, 0,
        ),
        sr_loader._IMAGE_RESULT.pack(
            _text("libMBExpMobile.so", 48), b"b" * 32,
            bases[1], 0, 0x1000, 0x100, 4, 1, 1, 4, 4, 0,
        ),
    )
    relative = sr_loader._RELOCATION_RESULT.pack(
        0, 23, 0x100, 0x200, bases[0] + 0x200, bases[0] + 0x200,
        0, 0, sr_loader.SR_LOADER_IN_RELRO | sr_loader.SR_LOADER_EXPECTED_MATCH,
        0, 0x200, 0, bytes(160), _text("libfmodex.so", 48),
    )
    imported = sr_loader._RELOCATION_RESULT.pack(
        1, 22, 0x200, 0, 0x1234, 0x1234, 1, 0,
        sr_loader.SR_LOADER_EXPECTED_MATCH | sr_loader.SR_LOADER_DLSYM_FOUND
        | sr_loader._SR_LOADER_LEGACY_DLSYM_MATCH,
        sr_loader.SR_LOADER_EXTERNAL_PROVIDER, 0, 0,
        _text("puts", 160), _text("libc.so", 48),
    )
    relro = struct.pack("<II", bases[0] + 0x200, 0)
    images_offset = sr_loader._OUTPUT_HEADER.size
    relocations_offset = images_offset + sum(map(len, images))
    relro_offset = relocations_offset + len(relative) + len(imported)
    total = relro_offset + len(relro)
    header = sr_loader._OUTPUT_HEADER.pack(
        sr_loader.SR_LOADER_OUTPUT_MAGIC, sr_loader.SR_LOADER_ABI_VERSION,
        sr_loader._OUTPUT_HEADER.size, total, sr_loader.SR_LOADER_OK, 0,
        2, images_offset, 2, relocations_offset, len(relro), relro_offset,
        1000, 0, 0, 0, 0,
    )
    return header + b"".join(images) + relative + imported + relro


class SrLoaderTests(unittest.TestCase):
    def test_request_binds_semantics_and_transport_safe_output_limit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            images = {}
            for name in sr_loader.SR_LOADER_IMAGE_NAMES:
                path = root / name
                path.write_bytes(name.encode("ascii"))
                images[name] = path
            request = sr_loader.encode_loader_request(images)
        header = sr_loader._INPUT_HEADER.unpack_from(request)
        self.assertEqual(header[4], sr_loader.SR_LOADER_SEMANTICS_VERSION)
        self.assertEqual(header[7], sr_loader.SR_LOADER_MAX_OUTPUT_BYTES)
        self.assertLessEqual(
            2 * sr_loader.SR_LOADER_MAX_OUTPUT_BYTES + 16 * 1024,
            sr_loader.SR_LOADER_HTTP_MAX_RESPONSE_BYTES,
        )

    def test_parser_accepts_exact_frame_and_rejects_trailing_status_header(self) -> None:
        raw = _valid_output()
        result = sr_loader.parse_loader_output(raw)
        self.assertEqual(len(result.images), 2)
        self.assertEqual(len(result.relocations), 2)
        self.assertEqual(result.images[1].relocation_first, 1)
        trailing = sr_loader._OUTPUT_HEADER.pack(
            sr_loader.SR_LOADER_OUTPUT_MAGIC, sr_loader.SR_LOADER_ABI_VERSION,
            sr_loader._OUTPUT_HEADER.size, sr_loader._OUTPUT_HEADER.size,
            8, 0x0840_0006, 0, sr_loader._OUTPUT_HEADER.size,
            0, sr_loader._OUTPUT_HEADER.size, 0, sr_loader._OUTPUT_HEADER.size,
            0, 0, 0, 0, 0,
        )
        with self.assertRaisesRegex(InputError, "header binding"):
            sr_loader.parse_loader_output(raw + trailing)

    def test_parser_rejects_overlapping_image_coverage_and_provider_mismatch(self) -> None:
        raw = bytearray(_valid_output())
        second_image = sr_loader._OUTPUT_HEADER.size + sr_loader._IMAGE_RESULT.size
        # relocation_first is the sixth integer after name and digest.
        struct.pack_into("<I", raw, second_image + 80 + 5 * 4, 0)
        with self.assertRaisesRegex(InputError, "image range"):
            sr_loader.parse_loader_output(bytes(raw))

        raw = bytearray(_valid_output())
        relocations_offset = sr_loader._OUTPUT_HEADER.unpack_from(raw)[9]
        # Corrupt the internal provider RVA while keeping its provider index.
        struct.pack_into("<I", raw, relocations_offset + 10 * 4, 0x204)
        with self.assertRaisesRegex(InputError, "provider"):
            sr_loader.parse_loader_output(bytes(raw))

    def test_comparator_normalizes_device_addresses_and_relro(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            product = root / "product"
            prelinked = root / "prelinked"
            product.mkdir()
            prelinked.mkdir()
            sources = {}
            guest_bases = (0x1000_0000, 0x1400_0000)
            device_bases = (0x7000_0000, 0x7100_0000)
            audits = (
                (
                    {"offset": 0x100, "type": "R_ARM_RELATIVE", "symbol": "",
                     "class": "R_ARM_RELATIVE", "result": guest_bases[0] + 0x200},
                    {"offset": 0x204, "type": "R_ARM_ABS32",
                     "symbol": "__cxa_finalize", "class": "G2G",
                     "result": 0x1600_0100},
                ),
                (
                    {"offset": 0x200, "type": "R_ARM_JUMP_SLOT", "symbol": "puts",
                     "class": "IMPORT", "result": 0x1234},
                ),
            )
            (prelinked / "sr_guest_support.srimg.json").write_text(json.dumps({
                "library": "sr_guest_support", "guest_base": 0x1600_0000,
                "rva_low": 0, "rva_high": 0x1000,
            }), encoding="utf-8")
            for index, name in enumerate(sr_loader.SR_LOADER_IMAGE_NAMES):
                source = product / name
                source.write_bytes((name + "-source").encode("ascii"))
                sources[name] = source
                image = bytearray(0x400)
                if index == 0:
                    struct.pack_into("<I", image, 0x100, audits[index][0]["result"])
                (prelinked / f"{name}.srimg").write_bytes(image)
                (prelinked / f"{name}.srimg.json").write_text(json.dumps({
                    "library": name, "image_bytes": len(image),
                    "guest_base": guest_bases[index],
                    "relro": {"rva": 0x100, "size": 4},
                }), encoding="utf-8")
                with gzip.open(prelinked / f"{name}.relocations.jsonl.gz", "wt") as output:
                    for audit in audits[index]:
                        output.write(json.dumps(audit) + "\n")

            images = (
                sr_loader.LoaderImageResult(
                    sr_loader.SR_LOADER_IMAGE_NAMES[0], hashlib.sha256(
                        sources[sr_loader.SR_LOADER_IMAGE_NAMES[0]].read_bytes(),
                    ).digest(), device_bases[0], 0, 0x400, 0x100, 4, 0, 2, 0, 4, 0,
                ),
                sr_loader.LoaderImageResult(
                    sr_loader.SR_LOADER_IMAGE_NAMES[1], hashlib.sha256(
                        sources[sr_loader.SR_LOADER_IMAGE_NAMES[1]].read_bytes(),
                    ).digest(), device_bases[1], 0, 0x400, 0x100, 4, 2, 1, 4, 4, 0,
                ),
            )
            relocations = (
                sr_loader.LoaderRelocationResult(
                    0, 23, 0x100, 0x200, device_bases[0] + 0x200,
                    device_bases[0] + 0x200, 0, 0,
                    sr_loader.SR_LOADER_IN_RELRO | sr_loader.SR_LOADER_EXPECTED_MATCH,
                    0, 0x200, 0, "", "libfmodex.so",
                ),
                sr_loader.LoaderRelocationResult(
                    0, 2, 0x204, 4, 0x8004, 0x8004, 1, 0,
                    sr_loader.SR_LOADER_EXPECTED_MATCH | sr_loader.SR_LOADER_DLSYM_FOUND,
                    sr_loader.SR_LOADER_EXTERNAL_PROVIDER, 0, 0,
                    "__cxa_finalize", "libc.so",
                ),
                sr_loader.LoaderRelocationResult(
                    1, 22, 0x200, 0, 0x9000, 0x9000, 1, 0,
                    sr_loader.SR_LOADER_EXPECTED_MATCH | sr_loader.SR_LOADER_DLSYM_FOUND,
                    sr_loader.SR_LOADER_EXTERNAL_PROVIDER, 0, 0,
                    "puts", "libc.so",
                ),
            )
            result = sr_loader.LoaderOracleResult(
                sr_loader.SR_LOADER_OK, 0, 1000, images, relocations,
                struct.pack("<II", device_bases[0] + 0x200, 0), b"fixture",
            )
            report = sr_loader.compare_loader_result(
                result, product_images=sources, prelinked_dir=prelinked,
            )
            self.assertEqual(report["decision"], "PASS", report["reasons"])
            self.assertEqual(report["relocations"], 3)
            self.assertEqual(report["images"][0]["external_g2g_substitutions"], 1)
            self.assertEqual(sr_loader.expected_loader_output_bytes(prelinked), 1088)

            audits[0][1]["type"] = "R_ARM_GLOB_DAT"
            with gzip.open(prelinked / "libfmodex.so.relocations.jsonl.gz", "wt") as output:
                for audit in audits[0]:
                    output.write(json.dumps(audit) + "\n")
            unresolved = replace(
                relocations[1], relocation_type=21, source_addend=0, loaded_word=0x9000,
                resolution_flags=sr_loader.SR_LOADER_DLSYM_FOUND |
                    sr_loader._SR_LOADER_LEGACY_DLSYM_MATCH | sr_loader.SR_LOADER_CONSTRUCTOR_WRITE,
            )
            near_miss = sr_loader.LoaderOracleResult(
                sr_loader.SR_LOADER_OK, 0, 1000, images,
                (relocations[0], unresolved, relocations[2]), result.relro, b"fixture",
            )
            rejected = sr_loader.compare_loader_result(
                near_miss, product_images=sources, prelinked_dir=prelinked,
            )
            self.assertEqual(rejected["decision"], "FAIL")
            self.assertIn("g2g_external_resolution:libfmodex.so", rejected["reasons"])

    def test_native_oracle_exits_without_guest_teardown(self) -> None:
        source = (ROOT / "android-remote-worker" / "src" / "app" / "src" / "main"
                  / "cpp" / "loader_oracle.cpp").read_text(encoding="utf-8")
        self.assertIn("_exit(status);", source)
        self.assertNotIn("return emit(failure", source)


if __name__ == "__main__":
    unittest.main()
