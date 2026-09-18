from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

import unicorn

from armport.apk import (
    _align_apk_native_entries,
    _verify_packaged_libraries,
    inventory_apk,
)
from armport.elf_audit import audit_elf_load_alignment, audit_native_elf
from armport.errors import InputError, ToolchainError
from armport.mproj_bridge import MprojCacheError
from armport.mproj_emulator import MprojUnicornBoundaryRunner
from armport.mproj_unicorn_resources import (
    ExecutionPageGeometry,
    LogicalGuestMemoryIndex,
    _OwnedEngine,
    UnicornMeasurements,
    checked_memory_interval,
)
from armport.target_profile import normalize_page_compatibility


class Task7DPageSizeTests(unittest.TestCase):
    def test_page_policy_is_strict_and_preserves_guest_defaults(self) -> None:
        self.assertEqual(
            normalize_page_compatibility(),
            {
                "supported_host_page_sizes": [4096],
                "required_elf_load_alignment": 4096,
                "required_apk_native_entry_alignment": 4096,
                "apk_native_libraries_uncompressed": False,
            },
        )
        policy = normalize_page_compatibility(
            {
                "supported_host_page_sizes": [4096, 16384],
                "required_elf_load_alignment": 16384,
                "required_apk_native_entry_alignment": 16384,
                "apk_native_libraries_uncompressed": True,
            }
        )
        self.assertEqual(policy["required_elf_load_alignment"], 16384)
        with self.assertRaisesRegex(InputError, "unknown field"):
            normalize_page_compatibility(
                {
                    "supported_host_page_sizes": [4096],
                    "required_elf_load_alignment": 4096,
                    "required_apk_native_entry_alignment": 4096,
                    "apk_native_libraries_uncompressed": False,
                    "host_page_size": 16384,
                }
            )
        with self.assertRaisesRegex(InputError, "sorted"):
            normalize_page_compatibility(
                {
                    "supported_host_page_sizes": [16384, 4096],
                    "required_elf_load_alignment": 16384,
                    "required_apk_native_entry_alignment": 16384,
                    "apk_native_libraries_uncompressed": True,
                }
            )

    def test_geometry_and_checked_interval_keep_logical_and_mapping_ranges(self) -> None:
        geometry = ExecutionPageGeometry(
            host_page_size=16384,
            mapping_granule=4096,
            guest_page_size=4096,
            tracking_granule=4096,
        )
        self.assertEqual(geometry.as_record()["host_page_size"], 16384)
        interval = checked_memory_interval(
            0x1FFC, 8, alignment=16384, upper_bound=0x10000
        )
        self.assertEqual((interval.logical_start, interval.logical_end), (0x1FFC, 0x2004))
        self.assertEqual((interval.mapping_start, interval.mapping_end), (0, 0x4000))
        with self.assertRaisesRegex(OverflowError, "exceeds"):
            checked_memory_interval(
                0xFFFF, 2, alignment=4096, upper_bound=0x10000
            )

    def test_host_16k_geometry_does_not_relabel_unicorn_guest_tracking(self) -> None:
        geometry = ExecutionPageGeometry(
            host_page_size=16384,
            mapping_granule=4096,
            guest_page_size=4096,
            tracking_granule=4096,
        )
        measurements = UnicornMeasurements(page_geometry=geometry)
        engine = _OwnedEngine(
            unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM),
            measurements,
            geometry=geometry,
        )
        engine.mem_map(0x1000, 0x1000, unicorn.UC_PROT_READ)
        self.assertEqual(engine.tracking_granule, 4096)
        self.assertEqual(measurements.as_record()["execution_page_geometry"], geometry.as_record())
        engine.mem_unmap(0x1000, 0x1000)

    def test_guest_interval_index_finds_exact_denial_and_rejects_bad_pages(self) -> None:
        index = LogicalGuestMemoryIndex.from_pages(
            {
                0x1000: unicorn.UC_PROT_READ,
                0x2000: unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE,
                0x4000: unicorn.UC_PROT_READ,
            },
            page_size=4096,
        )
        self.assertIsNone(index.first_denied(0x1FFF, 2, unicorn.UC_PROT_READ))
        self.assertEqual(
            index.first_denied(0x1FFF, 2, unicorn.UC_PROT_WRITE),
            (0x1FFF, "permission"),
        )
        self.assertEqual(
            index.first_denied(0x2FFF, 2, unicorn.UC_PROT_READ),
            (0x3000, "unmapped"),
        )
        self.assertIsNone(index.permissions_at(0x3000))
        with self.assertRaisesRegex(ValueError, "invalid guest page"):
            LogicalGuestMemoryIndex.from_pages(
                {0x1001: unicorn.UC_PROT_READ}, page_size=4096
            )
        with self.assertRaises(OverflowError):
            index.first_denied(0xFFFF_FFFF, 2, unicorn.UC_PROT_READ)

    def test_unqualified_larger_backend_mapping_granule_fails_closed(self) -> None:
        with self.assertRaisesRegex(MprojCacheError, "PAGE_GEOMETRY"):
            MprojUnicornBoundaryRunner(
                cache=None,
                source_path=Path("unused"),
                runtime_sha256="0" * 64,
                page_geometry=ExecutionPageGeometry(
                    host_page_size=16384,
                    mapping_granule=16384,
                ),
            )

    @unittest.skipUnless(
        shutil.which("aarch64-linux-gnu-as")
        and shutil.which("aarch64-linux-gnu-ld"),
        "GNU AArch64 binutils are required",
    )
    def test_elf_profile_alignment_is_independent_of_host_page_size(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "fixture.S"
            object_path = root / "fixture.o"
            library = root / "libfixture.so"
            source.write_text(".text\n.global entry\nentry:\n ret\n", encoding="utf-8")
            subprocess.run(
                ["aarch64-linux-gnu-as", "-o", str(object_path), str(source)],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    "aarch64-linux-gnu-ld",
                    "-shared",
                    "-z",
                    "max-page-size=0x4000",
                    "-o",
                    str(library),
                    str(object_path),
                ],
                check=True,
                capture_output=True,
            )
            self.assertEqual(
                audit_elf_load_alignment(
                    library, required_alignment=16384
                )["status"],
                "passed",
            )
            failure = audit_elf_load_alignment(library, required_alignment=65536)
        self.assertEqual(failure["status"], "failed")
        self.assertIn(
            "ELF_LOAD_ALIGNMENT_BELOW_PROFILE",
            {item["code"] for item in failure["diagnostics"]},
        )

    @unittest.skipUnless(
        shutil.which("aarch64-linux-gnu-as")
        and shutil.which("aarch64-linux-gnu-ld"),
        "GNU AArch64 binutils are required",
    )
    def test_native_audit_keeps_executable_stack_gate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "fixture.S"
            object_path = root / "fixture.o"
            library = root / "libfixture.so"
            source.write_text(".text\n.global entry\nentry:\n ret\n", encoding="utf-8")
            subprocess.run(
                ["aarch64-linux-gnu-as", "-o", str(object_path), str(source)],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    "aarch64-linux-gnu-ld",
                    "-shared",
                    "-z",
                    "execstack",
                    "-o",
                    str(library),
                    str(object_path),
                ],
                check=True,
                capture_output=True,
            )
            report = audit_native_elf(library)
        self.assertEqual(report["status"], "failed")
        self.assertIn(
            "ELF_EXECUTABLE_STACK",
            {item["code"] for item in report["diagnostics"]},
        )

    @unittest.skipUnless(
        shutil.which("aarch64-linux-gnu-as")
        and shutil.which("aarch64-linux-gnu-ld"),
        "GNU AArch64 binutils are required",
    )
    def test_apk_native_offsets_and_compression_are_audited(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            library = root / "libfixture.so"
            self._write_aarch64_library(library)
            source = root / "source.apk"
            with zipfile.ZipFile(source, "w") as archive:
                archive.writestr("assets/prefix", b"prefix")
                archive.write(library, "lib/arm64-v8a/libfixture.so")
            with self.assertRaises(ToolchainError):
                _verify_packaged_libraries(
                    source,
                    set(),
                    page_compatibility=normalize_page_compatibility(),
                )
            aligned = root / "aligned.apk"
            _align_apk_native_entries(source, aligned, 4096)
            item = next(
                item
                for item in inventory_apk(aligned)["native_libraries"]
                if item["abi"] == "arm64-v8a"
            )
            self.assertEqual(item["data_offset"] % 4096, 0)
            audit = _verify_packaged_libraries(
                aligned,
                {"libfixture.so"},
                page_compatibility=normalize_page_compatibility(),
            )
            self.assertEqual(audit["status"], "passed")

            compressed = root / "compressed.apk"
            with zipfile.ZipFile(compressed, "w") as archive:
                archive.writestr(
                    "lib/arm64-v8a/libfixture.so",
                    library.read_bytes(),
                    compress_type=zipfile.ZIP_DEFLATED,
                )
            strict_policy = normalize_page_compatibility(
                {
                    "supported_host_page_sizes": [4096],
                    "required_elf_load_alignment": 4096,
                    "required_apk_native_entry_alignment": 4096,
                    "apk_native_libraries_uncompressed": True,
                }
            )
            with self.assertRaisesRegex(ToolchainError, "COMPRESSED"):
                _verify_packaged_libraries(
                    compressed, set(), page_compatibility=strict_policy
                )

    def test_unknown_native_abi_role_fails_profiled_packaging(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "ambiguous.apk"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("lib/vendor-abi/libunknown.so", b"not an ELF")
            with self.assertRaisesRegex(ToolchainError, "unresolved roles"):
                _verify_packaged_libraries(
                    path, set(), page_compatibility=normalize_page_compatibility()
                )

    @staticmethod
    def _write_aarch64_library(path: Path) -> None:
        source = path.with_suffix(".S")
        object_path = path.with_suffix(".o")
        source.write_text(
            ".text\n.global entry\nentry:\n ret\n",
            encoding="utf-8",
        )
        subprocess.run(
            ["aarch64-linux-gnu-as", "-o", str(object_path), str(source)],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["aarch64-linux-gnu-ld", "-shared", "-o", str(path), str(object_path)],
            check=True,
            capture_output=True,
        )


if __name__ == "__main__":
    unittest.main()
