from __future__ import annotations

import io
import struct
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from armport.cli import EXIT_INPUT, _emit_library_spec, main
from armport.errors import InputError
from armport.io import read_json, write_json
from armport.sr_contract import serialize_sr_contract
from armport.sr_function import run_sr_emit
from armport.sr_program import EmitLibrary
from armport.sr_product import LEGACY_PROFILE, load_product_profile, product_image_bases
from armport.sr_project import (
    init_sr_project, inspect_sr_project, list_sr_projects, load_sr_project,
)
from tests.fixtures.sr_patch_elf import elf_bytes

BUILD_SCRIPT = "/builder/remote-build.sh"


def product(name="libothergame.so"):
    return {
        "schema": "armport_sr_product_v1", "runtime_owner": name,
        "boundary_owner": name, "boundary_base": 65536, "lookup_owners": [],
        "libraries": [{"name": name, "tag": "other", "dependencies": [],
                       "android_libraries": ["m", "dl"]}],
        "images": [{"name": name, "owner": name, "guest_base": 0x12000000},
                   {"name": "sr_guest_support", "owner": name, "guest_base": 0x16000000}],
        "gl_uploads": {name: []},
    }


class SrProjectTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.workspace = self.root / "workspace"

    def apk(self, name="game.apk", abi="armeabi-v7a", bits=32):
        path = self.root / name
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr(f"lib/{abi}/libothergame.so", elf_bytes(bits))
        return path

    def test_legacy_adapter_keeps_paths_and_official_builder_without_writes(self):
        before = serialize_sr_contract()
        with patch.dict("os.environ", {"ARMPORT_WARBAND_BUILD_SCRIPT": BUILD_SCRIPT}):
            projects = list_sr_projects(self.workspace)
        self.assertEqual(len(projects), 1)
        legacy = projects[0]
        self.assertEqual(legacy["id"], "warband")
        self.assertEqual(legacy["runs"], str(self.workspace / "runs"))
        self.assertEqual(legacy["configs"], str(self.workspace / "configs"))
        self.assertEqual(legacy["product_profile"], str(LEGACY_PROFILE))
        self.assertEqual(legacy["build_script"], BUILD_SCRIPT)
        self.assertEqual(serialize_sr_contract(), before)
        self.assertFalse(self.workspace.exists())

    def test_isolated_intake_snapshots_apk_and_profile_and_keeps_shared_cache(self):
        apk = self.apk()
        profile_path = self.root / "product.json"
        write_json(profile_path, product())
        first = init_sr_project(self.workspace, "one", apk=apk, product_profile=profile_path)
        second = init_sr_project(self.workspace, "two", apk=apk)
        self.assertNotEqual(first["runs"], second["runs"])
        self.assertEqual(first["cache"], second["cache"])
        self.assertEqual(first["cache"], str(self.workspace / "cache"))
        self.assertEqual(first["status"], "STAGED_UNQUALIFIED")
        self.assertIsNone(first["build_script"])
        apk.write_bytes(b"changed original")
        write_json(profile_path, {"changed": True})
        source = Path(first["sources"]["libothergame.so"])
        self.assertEqual(source.read_bytes(), elf_bytes(32))
        self.assertEqual(load_product_profile(Path(first["product_profile"])), product())
        self.assertTrue(zipfile.is_zipfile(first["source_apk"]))
        inventory = read_json(Path(first["root"]) / "inputs/apk-inventory.json")
        self.assertEqual(inventory["input"], first["source_apk"])
        self.assertEqual([p["id"] for p in list_sr_projects(self.workspace)], ["warband", "one", "two"])

    def test_reserved_existing_and_unsafe_ids_never_replace_inputs(self):
        for name in ("warband", "../other", "/tmp/other", "UPPER", ""):
            with self.subTest(name=name), self.assertRaises(InputError):
                init_sr_project(self.workspace, name)
        project = init_sr_project(self.workspace, "one")
        manifest = Path(project["root"]) / "project.json"
        before = manifest.read_bytes()
        with self.assertRaisesRegex(InputError, "already exists"):
            init_sr_project(self.workspace, "one", apk=self.apk())
        self.assertEqual(manifest.read_bytes(), before)

    def test_empty_project_has_no_implicit_warband_profile_or_build(self):
        project = init_sr_project(self.workspace, "next")
        self.assertIsNone(project["product_profile"])
        self.assertIsNone(project["build_script"])
        report = inspect_sr_project(project)
        self.assertEqual(report["decision"], "BLOCKED")
        self.assertEqual(report["reasons"], {"PRODUCT_PROFILE_REQUIRED": 1, "SOURCE_INPUTS_REQUIRED": 1})

    def test_failed_apk_intake_does_not_publish_project(self):
        for index, abi in enumerate(("armeabi", "arm64-v8a")):
            with self.subTest(abi=abi), self.assertRaisesRegex(InputError, "no armeabi-v7a"):
                init_sr_project(self.workspace, f"bad{index}", apk=self.apk(f"{index}.apk", abi=abi))
        self.assertEqual([p["id"] for p in list_sr_projects(self.workspace)], ["warband"])

    def test_duplicate_unsafe_zip_and_explicit_source_inputs_are_rejected(self):
        library = self.root / "libothergame.so"
        library.write_bytes(elf_bytes(32))
        with self.assertRaisesRegex(InputError, "duplicate"):
            init_sr_project(self.workspace, "dup", apk=self.apk(), sources={library.name: library})
        with self.assertRaisesRegex(InputError, "invalid library"):
            init_sr_project(self.workspace, "escape", sources={"../escape.so": library})
        apk = self.root / "unsafe.apk"
        with zipfile.ZipFile(apk, "w") as archive:
            archive.writestr("../escape.so", b"bad")
        with self.assertRaisesRegex(InputError, "unsafe"):
            init_sr_project(self.workspace, "badzip", apk=apk)

    def test_static_inspection_reports_abi_and_profile_blockers_without_promotion(self):
        project = init_sr_project(self.workspace, "wrongabi", apk=self.apk(bits=64))
        report = inspect_sr_project(project)
        self.assertEqual(report["decision"], "BLOCKED")
        self.assertEqual(report["reasons"]["SR_UNSUPPORTED_ELF_ABI"], 1)
        self.assertEqual(report["qualification"], "REQUIRED")
        self.assertNotIn("sha256", repr(report))
        self.assertNotIn("report_id", repr(report))

    def test_valid_arm_library_still_requires_application_entry_contract(self):
        profile_path = self.root / "product.json"
        write_json(profile_path, product())
        project = init_sr_project(self.workspace, "arm", apk=self.apk(), product_profile=profile_path)
        report = inspect_sr_project(project)
        self.assertEqual(report["reasons"], {"APPLICATION_ENTRY_CONTRACT_REQUIRED": 1})
        self.assertEqual(report["libraries"][0]["name"], "libothergame.so")
        self.assertGreater(report["libraries"][0]["load_span"], 0)
        self.assertEqual(report["qualification"], "REQUIRED")

    def test_static_layout_rejects_source_that_grows_into_support_reservation(self):
        profile_path = self.root / "product.json"
        write_json(profile_path, product())
        source = self.root / "libothergame.so"
        data = bytearray(elf_bytes(32))
        struct.pack_into("<I", data, 52 + 20, 0x04000001)
        source.write_bytes(data)
        project = init_sr_project(self.workspace, "overlap", sources={source.name: source},
                                  product_profile=profile_path)
        report = inspect_sr_project(project)
        self.assertEqual(report["reasons"]["IMAGE_RESERVATION_EXCEEDED"], 1)
        self.assertEqual(report["decision"], "BLOCKED")

    def test_project_manifest_identity_mismatch_is_rejected(self):
        project = init_sr_project(self.workspace, "one")
        path = Path(project["root"]) / "project.json"
        manifest = read_json(path)
        manifest["id"] = "other"
        write_json(path, manifest)
        with self.assertRaisesRegex(InputError, "identity"):
            load_sr_project(self.workspace, "one")

    def test_cli_commands_are_explicit_and_output_omits_hashes(self):
        workspace = ["--workspace", str(self.workspace)]
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr), patch.dict(
                "os.environ", {"ARMPORT_WARBAND_BUILD_SCRIPT": BUILD_SCRIPT}):
            self.assertEqual(main(["sr", "project", "init", "cli", *workspace]), 0)
            self.assertEqual(main(["sr", "project", "show", "warband", *workspace]), 0)
            self.assertEqual(main(["sr", "project", "list", *workspace]), 0)
            self.assertEqual(main(["sr", "project", "init", "warband", *workspace]), EXIT_INPUT)
        self.assertIn(BUILD_SCRIPT, stdout.getvalue())
        self.assertNotIn("sha256", stdout.getvalue())


class SrExplicitProductEmissionTests(unittest.TestCase):
    def test_new_names_and_bases_are_explicit_and_legacy_defaults_remain(self):
        before = serialize_sr_contract()
        bases = product_image_bases(product())
        actual = _emit_library_spec("libothergame.so:a:b:c", bases)
        self.assertEqual(actual.image_base, 0x12000000)
        self.assertEqual(_emit_library_spec("libsr_guest_support.so:a:b:c", bases).image_base, 0x16000000)
        with self.assertRaisesRegex(InputError, "no product image base"):
            _emit_library_spec("libothergame.so:a:b:c")
        self.assertEqual(_emit_library_spec("libMBExpMobile.so:a:b:c").image_base, 0x10000000)
        self.assertEqual(serialize_sr_contract(), before)

    def test_explicit_profile_does_not_fall_back_to_legacy_images(self):
        with self.assertRaisesRegex(InputError, "no product image base"):
            _emit_library_spec("libMBExpMobile.so:a:b:c", product_image_bases(product()))
        invalid = product()
        invalid["images"][0]["guest_base"] = 0x18000000
        with self.assertRaisesRegex(InputError, "outside"):
            product_image_bases(invalid)
        invalid = product()
        invalid["images"].append({"name": "libsr_guest_support.so", "owner": "libothergame.so",
                                  "guest_base": 0x17000000})
        with self.assertRaisesRegex(InputError, "ambiguous"):
            product_image_bases(invalid)

    def test_emission_rejects_profile_mismatch_before_creating_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "out"
            wrong = EmitLibrary("libothergame.so", Path("a"), Path("b"), Path("c"), 0x10000000)
            with self.assertRaisesRegex(InputError, "differs from explicit product"):
                run_sr_emit([wrong], output, product_profile=product())
            self.assertFalse(output.exists())

    def test_explicit_game_cannot_escape_predeclared_size_gate(self):
        libraries = [_emit_library_spec("libothergame.so:a:b:c", product_image_bases(product())),
                     _emit_library_spec("libsr_guest_support.so:a:b:c", product_image_bases(product()))]
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "out"
            with self.assertRaisesRegex(InputError, "cannot leave the size cohort"):
                run_sr_emit(libraries, output, product_profile=product(), range_optimizer_version="v2",
                            range_optimizer_size_gate_libraries=["libsr_guest_support.so"])
            self.assertFalse(output.exists())

    def test_cli_passes_profile_and_selected_base_to_emitter(self):
        with tempfile.TemporaryDirectory() as temporary:
            profile_path = Path(temporary) / "profile.json"
            write_json(profile_path, product())
            with patch("armport.cli.run_sr_emit", return_value={"decision": "PASS", "libraries": []}) as emit:
                self.assertEqual(main(["sr", "emit", "--product-profile", str(profile_path),
                    "--library", "libothergame.so:a:b:c", "-o", str(Path(temporary) / "out")]), 0)
            self.assertEqual(emit.call_args.args[0][0].image_base, 0x12000000)
            self.assertEqual(emit.call_args.kwargs["product_profile"], product())

    def test_explicit_emission_embeds_profile_without_changing_legacy_report(self):
        with tempfile.TemporaryDirectory() as temporary:
            library = _emit_library_spec("libothergame.so:a:b:c", product_image_bases(product()))
            summary = {"decision": "PASS", "library": library.name}
            with patch("armport.sr_function.emit_library", return_value=summary):
                report = run_sr_emit([library], Path(temporary) / "explicit", product_profile=product())
                legacy = run_sr_emit([library], Path(temporary) / "legacy")
            self.assertEqual(report["product"], product())
            self.assertNotIn("product", legacy)

    def test_dmtest_profile_keeps_unreal_and_support_in_one_runtime_owner(self):
        profile = load_product_profile(Path("native/sr_module/products/dmtest.json"))
        self.assertEqual(profile["runtime_owner"], "libUnrealEngine3.so")
        self.assertEqual(set(product_image_bases(profile)),
                         {"libUnrealEngine3.so", "sr_guest_support", "libsr_guest_support.so"})


if __name__ == "__main__":
    unittest.main()
