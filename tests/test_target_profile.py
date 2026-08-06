from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.loader import run_loader_validation
from armport.target_profile import (
    load_target_profile,
    resolve_target_dependencies,
    target_profile_import_lowerings,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class TargetProfileTests(unittest.TestCase):
    def test_rejects_android_api_before_aarch64_was_available(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "profile.json"
            path.write_text(
                json.dumps(
                    _profile_value(
                        name="invalid-aarch64-api",
                        link_roots=[],
                        runtime_roots=[],
                        api_level=20,
                    )
                ),
                encoding="utf-8",
            )

            with self.assertRaisesRegex(InputError, "at least 21 for AArch64"):
                load_target_profile(path)

    def test_resolves_only_aarch64_dependency_and_records_hash(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target_root = root / "target"
            target_root.mkdir()
            target = target_root / "libfixture.so"
            _write_aarch64_library(target, exports=["fixture_export"])
            path = root / "profile.json"
            path.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "name": "paired-sample-api-21",
                        "source_abi": "armeabi-v7a",
                        "target_abi": "arm64-v8a",
                        "android_api_level": 21,
                        "ndk_sysroot_identity": {"name": "sample-only"},
                        "link_time_library_roots": [str(target_root)],
                        "runtime_library_roots": [str(target_root)],
                        "soname_aliases": {},
                        "symbol_aliases": {"source_export": "fixture_export"},
                        "approved_adapter_shims": {},
                        "device_runtime_validation_identity": {"name": "fixture"},
                    }
                ),
                encoding="utf-8",
            )
            profile = load_target_profile(path)
            result = resolve_target_dependencies(
                source_inventory={
                    "dynamic": {"needed": [target.name]},
                    "symbols": {
                        "imports": [{"name": "source_export"}],
                        "undefined": [],
                    },
                },
                profile=profile,
            )

        self.assertEqual(result["status"], "resolved")
        chosen = result["dependencies"][0]["chosen"]
        self.assertEqual(chosen["machine"], "AArch64")
        self.assertEqual(len(chosen["sha256"]), 64)
        self.assertEqual(result["symbols"][0]["status"], "resolved")
        self.assertEqual(
            result["symbols"][0]["reason_code"],
            "TARGET_REVIEWED_SYMBOL_ALIAS",
        )
        self.assertEqual(
            target_profile_import_lowerings(result)["source_export"]["target"],
            "fixture_export",
        )
        self.assertTrue(result["logical_graph_precedes_target_selection"])

    def test_wrong_architecture_candidate_fails_closed(self) -> None:
        source_root = PROJECT_ROOT / "samples/armeabi-v7a"
        source = source_root / "libsurface_util_jni.so"
        if not source.is_file():
            self.skipTest("paired ARMv7 sample is unavailable")
        profile = {
            "name": "wrong-architecture",
            "profile_id": "fixture",
            "profile_sha256": "0" * 64,
            "source_abi": "armeabi-v7a",
            "target_abi": "arm64-v8a",
            "android_api_level": 21,
            "link_time_library_roots": [str(source_root)],
            "runtime_library_roots": [str(source_root)],
            "soname_aliases": {},
            "symbol_aliases": {},
            "approved_adapter_shims": {},
        }
        result = resolve_target_dependencies(
            source_inventory={
                "dynamic": {"needed": [source.name]},
                "symbols": {"imports": [], "undefined": []},
            },
            profile=profile,
        )

        self.assertEqual(result["status"], "unresolved")
        candidate = result["dependencies"][0]["candidates"][0]
        self.assertEqual(candidate["reason_code"], "TARGET_WRONG_ELF_CLASS_OR_ENDIAN")

    def test_ndk_api_layout_and_calling_contract_mismatch_are_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sysroot = root / "ndk-sysroot"
            ndk_lib = sysroot / "usr/lib/aarch64-linux-android/29/libcontract.so"
            ndk_lib.parent.mkdir(parents=True)
            _write_aarch64_library(ndk_lib, exports=["contract_call"])
            runtime = root / "runtime"
            runtime.mkdir()
            _write_aarch64_library(runtime / "libcontract.so", exports=["contract_call"])
            profile_path = root / "profile.json"
            profile_path.write_text(
                json.dumps(
                    _profile_value(
                        name="ndk-api-29",
                        link_roots=[],
                        runtime_roots=[runtime],
                        sysroot=sysroot,
                        contracts={
                            "contract_call": {
                                "target_symbol": "contract_call",
                                "source_signature": "int(int)",
                                "target_signature": "long(long)",
                            }
                        },
                    )
                ),
                encoding="utf-8",
            )
            result = resolve_target_dependencies(
                source_inventory={
                    "module_id": "contract.so:fixture",
                    "dynamic": {"needed": ["libcontract.so"]},
                    "symbols": {
                        "imports": [{"name": "contract_call"}],
                        "undefined": [],
                    },
                },
                profile=load_target_profile(profile_path),
            )

        self.assertEqual(
            result["dependencies"][0]["chosen_link"]["origin"],
            "ndk_sysroot_api",
        )
        self.assertEqual(result["status"], "unresolved")
        self.assertEqual(
            result["symbols"][0]["reason_code"],
            "TARGET_SYMBOL_CALLING_CONTRACT_MISMATCH",
        )

    def test_real_graphics_dependencies_plan_against_two_profiles(self) -> None:
        source = PROJECT_ROOT / "samples/armeabi-v7a/libjetcarstunts.so"
        if not source.is_file():
            self.skipTest("ARMv7 graphics sample is unavailable")
        from armport.inventory import inventory_elf

        inventory = inventory_elf(source)
        graph_inventory = {
            "module_id": inventory["module_id"],
            "dynamic": {
                "needed": inventory["dynamic"]["needed"],
                "soname": inventory["dynamic"]["soname"],
            },
            "symbols": {"imports": [], "undefined": []},
        }
        target_reference = (
            PROJECT_ROOT / "samples/arm64-v8a/libjetcarstunts.so"
        )
        if not target_reference.is_file():
            self.skipTest("AArch64 graphics reference is unavailable")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            complete = root / "complete"
            incomplete = root / "incomplete"
            complete.mkdir()
            incomplete.mkdir()
            for name in inventory["dynamic"]["needed"]:
                _write_aarch64_library(complete / name)
                if name != "libEGL.so":
                    _write_aarch64_library(incomplete / name)
            results = []
            for ordinal, library_root in enumerate((complete, incomplete), 1):
                profile_path = root / f"graphics-{ordinal}.json"
                profile_path.write_text(
                    json.dumps(
                        _profile_value(
                            name=f"graphics-{ordinal}",
                            link_roots=[library_root],
                            runtime_roots=[library_root],
                        )
                    ),
                    encoding="utf-8",
                )
                results.append(
                    resolve_target_dependencies(
                        source_inventory=graph_inventory,
                        profile=load_target_profile(profile_path),
                        target_reference_elf=target_reference,
                    )
                )

        self.assertEqual(results[0]["status"], "resolved")
        reference = results[0]["target_reference"]
        self.assertEqual(reference["status"], "accepted")
        self.assertFalse(reference["is_dependency_provider"])
        egl_mapping = next(
            item
            for item in reference["dependency_mappings"]
            if item["source_dependency"] == "libEGL.so"
        )
        self.assertEqual(
            egl_mapping,
            {
                "source_dependency": "libEGL.so",
                "target_dependency": "libEGL.so",
                "status": "confirmed",
                "reason_code": "TARGET_REFERENCE_EXACT_DEPENDENCY",
            },
        )
        dependencies = {
            item["target_dependency"]: item for item in results[0]["dependencies"]
        }
        self.assertEqual(
            dependencies["libEGL.so"]["library_classification"]["family"],
            "egl",
        )
        self.assertEqual(
            dependencies["libGLESv1_CM.so"]["library_classification"]["family"],
            "opengl_es_1",
        )
        self.assertTrue(
            all(
                item["chosen"]["machine"] == "AArch64"
                for item in results[0]["dependencies"]
            )
        )
        self.assertEqual(results[1]["status"], "unresolved")
        missing = [
            item
            for item in results[1]["dependencies"]
            if item["target_dependency"] == "libEGL.so"
        ][0]
        self.assertEqual(missing["reason_code"], "TARGET_LIBRARY_NOT_FOUND")
        self.assertEqual(
            missing["target_reference_evidence"]["status"], "confirmed"
        )

    def test_real_gles3_pair_is_exact_ndk_builtin_mapping(self) -> None:
        source = (
            PROJECT_ROOT
            / "samples/armeabi-v7a/libtensorflowlite_jni_gms_client.so"
        )
        target = (
            PROJECT_ROOT
            / "samples/arm64-v8a/libtensorflowlite_jni_gms_client.so"
        )
        if not source.is_file() or not target.is_file():
            self.skipTest("paired TensorFlow Lite graphics sample is unavailable")
        from armport.inventory import inventory_elf

        inventory = inventory_elf(source)
        graph_inventory = {
            "module_id": inventory["module_id"],
            "dynamic": {
                "needed": inventory["dynamic"]["needed"],
                "soname": inventory["dynamic"]["soname"],
            },
            "symbols": {"imports": [], "undefined": []},
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            libraries = root / "libraries"
            libraries.mkdir()
            for name in inventory["dynamic"]["needed"]:
                _write_aarch64_library(libraries / name)
            profile_path = root / "profile.json"
            profile_path.write_text(
                json.dumps(
                    _profile_value(
                        name="tensorflow-gles3",
                        link_roots=[libraries],
                        runtime_roots=[libraries],
                    )
                ),
                encoding="utf-8",
            )
            result = resolve_target_dependencies(
                source_inventory=graph_inventory,
                profile=load_target_profile(profile_path),
                target_reference_elf=target,
            )

        dependency = next(
            item
            for item in result["dependencies"]
            if item["target_dependency"] == "libGLESv3.so"
        )
        self.assertEqual(result["status"], "resolved")
        self.assertEqual(dependency["library_classification"]["family"], "opengl_es_3")
        self.assertEqual(
            dependency["library_classification"]["minimum_api_level"], 18
        )
        self.assertEqual(
            dependency["target_reference_evidence"]["reason_code"],
            "TARGET_REFERENCE_EXACT_DEPENDENCY",
        )

    def test_sdl_pair_maps_real_gles1_imports_to_builtin_provider(self) -> None:
        source = PROJECT_ROOT / "samples/armeabi-v7a/libsdl-1.2.so"
        target = PROJECT_ROOT / "samples/arm64-v8a/libsdl-1.2.so"
        if not source.is_file() or not target.is_file():
            self.skipTest("paired SDL graphics sample is unavailable")
        from armport.inventory import inventory_elf

        inventory = inventory_elf(source)
        graphics_imports = [
            item
            for item in (
                inventory["symbols"]["imports"]
                + inventory["symbols"]["undefined"]
            )
            if item["name"].split("@", 1)[0].startswith("gl")
        ]
        graphics_names = sorted(
            {item["name"].split("@", 1)[0] for item in graphics_imports}
        )
        self.assertGreater(len(graphics_names), 20)
        graph_inventory = {
            "module_id": inventory["module_id"],
            "dynamic": {
                "needed": inventory["dynamic"]["needed"],
                "soname": inventory["dynamic"]["soname"],
            },
            "symbols": {"imports": graphics_imports, "undefined": []},
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in inventory["dynamic"]["needed"]:
                _write_aarch64_library(
                    root / name,
                    exports=(
                        graphics_names if name == "libGLESv1_CM.so" else None
                    ),
                )
            profile_path = root / "profile.json"
            profile_path.write_text(
                json.dumps(
                    _profile_value(
                        name="sdl-gles1",
                        link_roots=[root],
                        runtime_roots=[root],
                    )
                ),
                encoding="utf-8",
            )
            result = resolve_target_dependencies(
                source_inventory=graph_inventory,
                profile=load_target_profile(profile_path),
                target_reference_elf=target,
            )

        dependency = next(
            item
            for item in result["dependencies"]
            if item["target_dependency"] == "libGLESv1_CM.so"
        )
        self.assertEqual(result["status"], "resolved")
        self.assertEqual(dependency["target_reference_evidence"]["status"], "confirmed")
        self.assertEqual(dependency["library_classification"]["family"], "opengl_es_1")
        self.assertEqual(len(result["symbols"]), len(graphics_names))
        self.assertTrue(
            all(item["status"] == "resolved" for item in result["symbols"])
        )
        self.assertEqual(
            {
                provider["soname"]
                for item in result["symbols"]
                for provider in item["providers"]
            },
            {"libGLESv1_CM.so"},
        )

    def test_egl_and_gles_builtins_resolve_exact_symbol_provider(self) -> None:
        cases = (
            ("libEGL.so", "eglGetDisplay", "egl"),
            ("libGLESv2.so", "glCreateShader", "opengl_es_2"),
            ("libGLESv3.so", "glDispatchCompute", "opengl_es_3"),
        )
        for library_name, symbol_name, family in cases:
            with (
                self.subTest(library=library_name),
                tempfile.TemporaryDirectory() as temporary,
            ):
                root = Path(temporary)
                libraries = root / "libraries"
                libraries.mkdir()
                _write_aarch64_library(
                    libraries / library_name, exports=[symbol_name]
                )
                reference = root / "reference/libfixture.so"
                reference.parent.mkdir()
                _write_aarch64_consumer(
                    reference,
                    dependency_root=libraries,
                    dependency=library_name,
                    imported_symbol=symbol_name,
                )
                profile_path = root / "profile.json"
                profile_path.write_text(
                    json.dumps(
                        _profile_value(
                            name=f"{family}-api-29",
                            link_roots=[libraries],
                            runtime_roots=[libraries],
                        )
                    ),
                    encoding="utf-8",
                )
                result = resolve_target_dependencies(
                    source_inventory={
                        "module_id": "libfixture.so:source",
                        "dynamic": {
                            "soname": "libfixture.so",
                            "needed": [library_name],
                        },
                        "symbols": {
                            "imports": [{"name": symbol_name}],
                            "undefined": [],
                        },
                    },
                    profile=load_target_profile(profile_path),
                    target_reference_elf=reference,
                )

            dependency = result["dependencies"][0]
            symbol = result["symbols"][0]
            self.assertEqual(result["status"], "resolved")
            self.assertEqual(result["schema_version"], 4)
            self.assertEqual(
                result["ndk_builtin_dependencies"][0]["target_dependency"],
                library_name,
            )
            self.assertEqual(
                dependency["library_classification"]["family"], family
            )
            self.assertEqual(
                dependency["target_reference_evidence"]["status"], "confirmed"
            )
            self.assertEqual(symbol["status"], "resolved")
            self.assertEqual(symbol["providers"][0]["soname"], library_name)
            self.assertEqual(
                symbol["providers"][0]["library_classification"]["family"],
                family,
            )

    def test_builtin_library_api_floor_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _write_aarch64_library(root / "libvulkan.so")
            profile_path = root / "profile.json"
            profile_path.write_text(
                json.dumps(
                    _profile_value(
                        name="vulkan-too-old",
                        link_roots=[root],
                        runtime_roots=[root],
                        api_level=21,
                    )
                ),
                encoding="utf-8",
            )
            result = resolve_target_dependencies(
                source_inventory={
                    "dynamic": {"needed": ["libvulkan.so"]},
                    "symbols": {"imports": [], "undefined": []},
                },
                profile=load_target_profile(profile_path),
            )

        dependency = result["dependencies"][0]
        self.assertEqual(result["status"], "unresolved")
        self.assertEqual(
            dependency["reason_code"], "TARGET_NDK_LIBRARY_UNAVAILABLE_AT_API"
        )
        self.assertEqual(dependency["library_classification"]["minimum_api_level"], 24)
        self.assertFalse(dependency["library_classification"]["api_level_compatible"])

    def test_target_reference_must_be_paired_aarch64_consumer(self) -> None:
        source = PROJECT_ROOT / "samples/armeabi-v7a/libjetcarstunts.so"
        if not source.is_file():
            self.skipTest("ARMv7 graphics sample is unavailable")
        from armport.inventory import inventory_elf

        inventory = inventory_elf(source)
        profile = {
            "name": "reference-architecture-check",
            "profile_id": "fixture",
            "profile_sha256": "0" * 64,
            "source_abi": "armeabi-v7a",
            "target_abi": "arm64-v8a",
            "android_api_level": 21,
            "link_time_library_roots": [],
            "runtime_library_roots": [],
            "soname_aliases": {},
            "symbol_aliases": {},
            "approved_adapter_shims": {},
        }

        with self.assertRaisesRegex(InputError, "TARGET_WRONG_ELF_CLASS_OR_ENDIAN"):
            resolve_target_dependencies(
                source_inventory=inventory,
                profile=profile,
                target_reference_elf=source,
            )

    def test_loader_evidence_is_bound_to_profile_and_runtime_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            library = root / "translated.so"
            runtime = root / "libfixture.so"
            _write_aarch64_library(library, exports=["entry"])
            _write_aarch64_library(runtime)
            profile = {
                "name": "loader-fixture",
                "profile_id": "profile-id",
                "android_api_level": 29,
                "device_runtime_validation_identity": {"name": "fixture"},
            }
            from armport.io import sha256_file

            runtime_record = {
                "path": str(runtime),
                "soname": runtime.name,
                "sha256": sha256_file(runtime),
            }
            runner = root / "runner.py"
            runner.write_text(
                "import json,sys\n"
                "r=json.load(sys.stdin)\n"
                "deps={x['soname']:x['sha256'] for x in r['runtime_dependencies']}\n"
                "print(json.dumps({'status':'ok','loaded':True,"
                "'constructors':'completed','resolved_exports':r['expected_exports'],"
                "'evidence':{'executed':True,'architecture':'aarch64',"
                "'library_sha256':r['library_sha256'],'runtime':'fixture',"
                "'target_profile_id':r['target_profile']['id'],"
                "'dependency_sha256':deps}}))\n",
                encoding="utf-8",
            )

            result = run_loader_validation(
                library=library,
                expected_exports=["entry"],
                runner_command=f"python3 {runner}",
                target_profile=profile,
                runtime_dependencies=[runtime_record],
            )

        self.assertEqual(result["status"], "passed")
        self.assertTrue(result["execution_evidence_complete"])


def _profile_value(
    *,
    name: str,
    link_roots: list[Path],
    runtime_roots: list[Path],
    sysroot: Path | None = None,
    contracts: dict[str, object] | None = None,
    api_level: int = 29,
) -> dict[str, object]:
    ndk: dict[str, object] = {"name": "fixture-ndk"}
    if sysroot is not None:
        ndk["sysroot"] = str(sysroot)
    return {
        "schema_version": 1,
        "name": name,
        "source_abi": "armeabi-v7a",
        "target_abi": "arm64-v8a",
        "android_api_level": api_level,
        "ndk_sysroot_identity": ndk,
        "link_time_library_roots": [str(item) for item in link_roots],
        "runtime_library_roots": [str(item) for item in runtime_roots],
        "soname_aliases": {},
        "symbol_aliases": {},
        "symbol_contracts": contracts or {},
        "approved_adapter_shims": {},
        "device_runtime_validation_identity": {
            "name": "fixture-runtime",
            "api_level": api_level,
            "architecture": "aarch64",
        },
    }


def _write_aarch64_library(path: Path, exports: list[str] | None = None) -> None:
    assembler = shutil.which("aarch64-linux-gnu-as")
    linker = shutil.which("aarch64-linux-gnu-ld")
    if not assembler or not linker:
        raise unittest.SkipTest("AArch64 binutils are required")
    source = path.with_suffix(".S")
    object_path = path.with_suffix(".o")
    lines = [".text"]
    for name in exports or []:
        lines.extend(
            [
                f".global {name}",
                f".type {name}, %function",
                f"{name}:",
                "    ret",
                f".size {name}, .-{name}",
            ]
        )
    if not exports:
        lines.extend([".global fixture", "fixture:", "    ret"])
    source.write_text("\n".join(lines) + "\n", encoding="utf-8")
    subprocess.run([assembler, "-o", object_path, source], check=True)
    subprocess.run(
        [linker, "-shared", "-soname", path.name, "-o", path, object_path],
        check=True,
    )


def _write_aarch64_consumer(
    path: Path,
    *,
    dependency_root: Path,
    dependency: str,
    imported_symbol: str,
) -> None:
    assembler = shutil.which("aarch64-linux-gnu-as")
    linker = shutil.which("aarch64-linux-gnu-ld")
    if not assembler or not linker:
        raise unittest.SkipTest("AArch64 binutils are required")
    source = path.with_suffix(".S")
    object_path = path.with_suffix(".o")
    source.write_text(
        ".text\n"
        ".global reference_entry\n"
        ".type reference_entry, %function\n"
        "reference_entry:\n"
        f"    bl {imported_symbol}\n"
        "    ret\n"
        ".size reference_entry, .-reference_entry\n",
        encoding="utf-8",
    )
    subprocess.run([assembler, "-o", object_path, source], check=True)
    subprocess.run(
        [
            linker,
            "-shared",
            "-soname",
            path.name,
            "-o",
            path,
            object_path,
            "--no-as-needed",
            "-L",
            dependency_root,
            f"-l:{dependency}",
        ],
        check=True,
    )


if __name__ == "__main__":
    unittest.main()
