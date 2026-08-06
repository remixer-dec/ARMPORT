from __future__ import annotations

import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from armport.apk import inventory_apk, translate_apk
from armport.errors import InputError
from armport.io import write_json

from .helpers import write_arm_elf


class ApkPipelineTests(unittest.TestCase):
    def test_apk_pipeline_adds_verified_arm64_library_and_strips_old_signature(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            arm = root / "libdemo.so"
            arm64 = root / "libdemo-arm64.so"
            write_arm_elf(arm)
            _write_aarch64_elf(arm64)
            source_apk = root / "source.apk"
            with zipfile.ZipFile(source_apk, "w") as archive:
                archive.writestr("AndroidManifest.xml", b"manifest-fixture")
                archive.writestr("META-INF/OLD.SF", b"invalid-after-repack")
                archive.write(arm, "lib/armeabi-v7a/libdemo.so")
            config = root / "release.json"
            write_json(
                config,
                {
                    "schema_version": 1,
                    "translation": {"route": ["rules"]},
                    "apk": {"allow_unsigned": True},
                },
            )

            def runner(_source: Path, run_dir: Path, _config: Path, _paths: list[Path]) -> dict[str, object]:
                run_dir.mkdir(parents=True, exist_ok=True)
                output = run_dir / "libdemo_arm64.so"
                output.write_bytes(arm64.read_bytes())
                summary = {"status": "linked", "pre_release": True, "output_library": str(output)}
                write_json(run_dir / "summary.json", summary)
                return summary

            report = translate_apk(
                source_apk,
                config_path=config,
                output_apk=root / "rebuilt.apk",
                work_dir=root / "work",
                library_runner=runner,
            )
            output = Path(report["output"]["path"])
            final_inventory = inventory_apk(output)
            with zipfile.ZipFile(output) as archive:
                names = set(archive.namelist())

        self.assertEqual(report["status"], "unsigned_diagnostic")
        self.assertFalse(report["release_ready"])
        self.assertIn("lib/arm64-v8a/libdemo.so", names)
        self.assertNotIn("META-INF/OLD.SF", names)
        self.assertEqual(set(final_inventory["abis"]), {"arm64-v8a", "armeabi-v7a"})

    def test_apk_inventory_rejects_path_escape(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "bad.apk"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("../escape", b"bad")
            with self.assertRaisesRegex(InputError, "unsafe entry"):
                inventory_apk(path)

    def test_apk_diagnostic_attempts_every_library_without_repacking_partial_work(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            arm_a = root / "liba.so"
            arm_b = root / "libb.so"
            arm64 = root / "fixture-arm64.so"
            write_arm_elf(arm_a)
            write_arm_elf(arm_b)
            _write_aarch64_elf(arm64)
            source_apk = root / "source.apk"
            with zipfile.ZipFile(source_apk, "w") as archive:
                archive.writestr("AndroidManifest.xml", b"manifest-fixture")
                archive.write(arm_a, "lib/armeabi-v7a/liba.so")
                archive.write(arm_b, "lib/armeabi-v7a/libb.so")
            config = root / "release.json"
            write_json(
                config,
                {
                    "schema_version": 1,
                    "translation": {"route": ["rules"]},
                    "apk": {"allow_unsigned": True},
                },
            )
            attempted: list[str] = []

            def runner(source: Path, run_dir: Path, _config: Path, _paths: list[Path]) -> dict[str, object]:
                attempted.append(source.name)
                run_dir.mkdir(parents=True, exist_ok=True)
                if source.name == "liba.so":
                    summary: dict[str, object] = {
                        "status": "partial_translation",
                        "pre_release": False,
                        "output_library": None,
                        "counts": {"extracted": 3, "rejected_decode": 1},
                        "translation": {
                            "counts": {
                                "source_instructions": 12,
                                "verified_source_instructions": 8,
                            }
                        },
                        "module_eligibility": {
                            "status": "unsupported_module",
                            "counts": {"blockers": 2},
                        },
                        "artifacts": {
                            "partial_translation_report": str(
                                run_dir / "partial-translation-report.json"
                            )
                        },
                    }
                else:
                    output = run_dir / "libb_arm64.so"
                    output.write_bytes(arm64.read_bytes())
                    summary = {
                        "status": "linked",
                        "pre_release": True,
                        "output_library": str(output),
                        "counts": {"extracted": 1, "rejected_decode": 0},
                    }
                write_json(run_dir / "summary.json", summary)
                return summary

            destination = root / "rebuilt.apk"
            report = translate_apk(
                source_apk,
                config_path=config,
                output_apk=destination,
                work_dir=root / "work",
                library_runner=runner,
            )

        self.assertEqual(attempted, ["liba.so", "libb.so"])
        self.assertEqual(report["status"], "incomplete")
        self.assertFalse(report["release_ready"])
        self.assertIsNone(report["output"])
        self.assertFalse(destination.exists())
        diagnostics = report["diagnostic_library_results"]
        self.assertEqual(
            [item["status"] for item in diagnostics],
            ["partial_translation", "translated"],
        )
        self.assertEqual(
            diagnostics[0]["instruction_coverage"][
                "verified_source_instructions"
            ],
            8,
        )


def _write_aarch64_elf(path: Path) -> None:
    ident = b"\x7fELF" + bytes([2, 1, 1, 0, 0]) + b"\x00" * 7
    path.write_bytes(
        struct.pack(
            "<16sHHIQQQIHHHHHH",
            ident,
            1,
            183,
            1,
            0,
            0,
            0,
            0,
            64,
            0,
            0,
            64,
            0,
            0,
        )
    )


if __name__ == "__main__":
    unittest.main()
