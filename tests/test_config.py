from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from armport.cli import _material_config_overrides, build_parser, main
from armport.config import load_run_config
from armport.errors import (
    ArmportError,
    InputError,
    ProviderError,
    ToolchainError,
)
from armport.io import sha256_file

from .helpers import write_arm_elf


class ReleaseConfigTests(unittest.TestCase):
    def test_address_profile_is_optional_and_strict(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            profile = Path(temporary) / "release.json"
            for selection, expected in ((None, None), ("compat32", "compat32"), ("wide_data64", "wide_data64")):
                translation = {} if selection is None else {"address_profile": selection}
                profile.write_text(
                    json.dumps({"schema_version": 1, "translation": translation}),
                    encoding="utf-8",
                )
                self.assertEqual(
                    load_run_config(profile).settings.get("address_profile"), expected
                )
            for selection in ("wide", "", 4, None):
                profile.write_text(
                    json.dumps({"schema_version": 1, "translation": {"address_profile": selection}}),
                    encoding="utf-8",
                )
                with self.assertRaisesRegex(InputError, "address_profile"):
                    load_run_config(profile)
        self.assertIsNone(build_parser().parse_args(["run", "input.so"]).address_profile)
        self.assertEqual(
            build_parser().parse_args(["translate", "functions.jsonl", "--context", "context.json", "--layout-candidates", "candidates.json", "-o", "out", "--address-profile", "wide_data64"]).address_profile,
            "wide_data64",
        )
        self.assertEqual(
            build_parser().parse_args([
                "analyze", "functions.jsonl", "-o", "out",
                "--address-profile", "wide_data64",
            ]).address_profile,
            "wide_data64",
        )
        self.assertEqual(
            build_parser().parse_args([
                "run", "input.so", "--runtime-compiler", "clang",
            ]).runtime_compiler,
            "clang",
        )

    def test_loads_strict_profile_and_resolves_relative_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            profile = root / "profiles" / "release.json"
            profile.parent.mkdir()
            profile.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "output_dir": "../out",
                        "target_profile": "target.json",
                        "target_reference_elf": "../reference.so",
                        "provider": {
                            "kind": "http",
                            "url": "https://model.invalid/translate",
                            "token_env": "MODEL_TOKEN",
                        },
                        "analysis": {"prototypes": "../prototypes.json"},
                        "validation": {
                            "differential": {
                                "suite": "../cases.json",
                                "command": "python3 runner.py",
                            }
                        },
                        "release": {"reproducibility_runs": 3},
                    }
                ),
                encoding="utf-8",
            )

            loaded = load_run_config(profile)

            self.assertEqual(loaded.path, profile.resolve())
            self.assertEqual(
                loaded.settings["output_dir"], (root / "out").resolve()
            )
            self.assertEqual(
                loaded.settings["prototypes"],
                (root / "prototypes.json").resolve(),
            )
            self.assertEqual(
                loaded.settings["target_profile"],
                (profile.parent / "target.json").resolve(),
            )
            self.assertEqual(
                loaded.settings["target_reference_elf"],
                (root / "reference.so").resolve(),
            )
            self.assertEqual(
                loaded.settings["validation_suite"],
                (root / "cases.json").resolve(),
            )
            self.assertEqual(loaded.settings["reproducibility_runs"], 3)
            self.assertEqual(loaded.provider["token_env"], "MODEL_TOKEN")

    def test_rejects_unknown_secret_field_instead_of_persisting_it(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            profile = Path(temporary) / "release.json"
            profile.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "provider": {
                            "kind": "http",
                            "url": "https://model.invalid/translate",
                            "api_key": "must-not-be-accepted",
                        },
                    }
                ),
                encoding="utf-8",
            )

            with self.assertRaisesRegex(InputError, "unknown field: api_key"):
                load_run_config(profile)

    def test_material_cli_override_is_release_visible(self) -> None:
        arguments = build_parser().parse_args(
            ["run", "input.so", "--config", "release.json", "--jobs", "2"]
        )
        self.assertEqual(_material_config_overrides(arguments), ["jobs"])

        reference_arguments = build_parser().parse_args(
            ["run", "input.so", "--target-reference-elf", "target.so"]
        )
        self.assertEqual(
            _material_config_overrides(reference_arguments),
            ["target_reference_elf"],
        )

    def test_config_only_cli_run_publishes_hash_bound_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "input.o"
            profile = root / "release.json"
            output = root / "out"
            write_arm_elf(source)
            target_profile = root / "target.json"
            target_profile.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "name": "empty-fixture-api-21",
                        "source_abi": "armeabi-v7a",
                        "target_abi": "arm64-v8a",
                        "android_api_level": 21,
                        "ndk_sysroot_identity": {"name": "fixture"},
                        "link_time_library_roots": [],
                        "runtime_library_roots": [],
                        "soname_aliases": {},
                        "symbol_aliases": {},
                        "approved_adapter_shims": {},
                        "device_runtime_validation_identity": {
                            "name": "fixture"
                        },
                    }
                ),
                encoding="utf-8",
            )
            provider = (
                Path(__file__).parent / "fixtures" / "add_one_provider.py"
            ).resolve()
            provider_command = f"python3 {provider}"
            profile.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "output_dir": "out",
                        "target_profile": "target.json",
                        "provider": {
                            "kind": "command",
                            "command": provider_command,
                            "timeout": 30,
                        },
                        "translation": {"jobs": 1},
                        "toolchain": {
                            "assembler": "aarch64-linux-gnu-as",
                            "linker": "aarch64-linux-gnu-ld",
                            "allow_non_android_toolchain": True,
                        },
                        "release": {"reproducibility_runs": 2},
                    }
                ),
                encoding="utf-8",
            )
            environment = dict(os.environ)
            environment["PYTHONPATH"] = str(
                (Path(__file__).parents[1] / "src").resolve()
            )

            completed = subprocess.run(
                [
                    "python3",
                    "-m",
                    "armport",
                    "run",
                    str(source),
                    "--config",
                    str(profile),
                ],
                text=True,
                capture_output=True,
                check=False,
                timeout=30,
                env=environment,
            )

            self.assertEqual(completed.returncode, 0, completed.stderr)
            summary = json.loads(completed.stdout)
            manifest_path = output / "run-manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(summary["status"], "linked")
            self.assertTrue(summary["release_gates"]["release_profile"])
            self.assertTrue(
                summary["release_gates"]["target_dependency_resolution"]
            )
            self.assertTrue(summary["release_gates"]["release_manifest"])
            self.assertFalse(summary["pre_release"])
            self.assertEqual(
                manifest["configuration"]["profile_sha256"],
                sha256_file(profile),
            )
            self.assertEqual(
                manifest["output"]["sha256"],
                sha256_file(Path(summary["output_library"])),
            )
            self.assertEqual(
                manifest["configuration"]["material_cli_overrides"], []
            )
            self.assertEqual(
                manifest["configuration"]["target_profile"]["sha256"],
                sha256_file(target_profile),
            )
            self.assertEqual(
                manifest["configuration"]["dependency_resolution_id"],
                summary["dependency_resolution"]["resolution_id"],
            )
            self.assertTrue((output / "dependency-resolution.json").is_file())
            self.assertGreater(manifest["total_duration_ms"], 0)
            self.assertTrue(manifest["stage_timings"])
            self.assertIn("version", manifest["tools"]["assembler"])
            self.assertNotIn(
                provider_command, manifest_path.read_text(encoding="utf-8")
            )

    def test_invalid_profile_has_stable_input_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "input.o"
            profile = root / "invalid.json"
            write_arm_elf(source)
            profile.write_text(
                '{"schema_version": 99, "provider": {}}',
                encoding="utf-8",
            )
            environment = dict(os.environ)
            environment["PYTHONPATH"] = str(
                (Path(__file__).parents[1] / "src").resolve()
            )

            completed = subprocess.run(
                [
                    "python3",
                    "-m",
                    "armport",
                    "run",
                    str(source),
                    "--config",
                    str(profile),
                ],
                text=True,
                capture_output=True,
                check=False,
                timeout=30,
                env=environment,
            )

            self.assertEqual(completed.returncode, 3)
            self.assertIn("schema_version must be 1", completed.stderr)

    def test_cli_exit_categories_and_partial_result_are_stable(self) -> None:
        arguments = [
            "run",
            "input.so",
            "--provider-command",
            "model-adapter",
        ]
        cases = (
            (ArmportError("uncategorized"), 1),
            (InputError("input"), 3),
            (ProviderError("provider"), 4),
            (ToolchainError("toolchain"), 5),
            (OSError("filesystem"), 6),
        )
        for error, expected in cases:
            with self.subTest(expected=expected), patch(
                "armport.cli._run", side_effect=error
            ), redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(main(arguments), expected)
        with patch(
            "armport.cli._run",
            return_value={"status": "partial_linked"},
        ), redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            self.assertEqual(main(arguments), 2)


if __name__ == "__main__":
    unittest.main()
