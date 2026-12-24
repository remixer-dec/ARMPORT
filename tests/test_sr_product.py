from __future__ import annotations

import copy
import gzip
import json
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.io import read_json, stable_digest, write_json
from armport.sr_boundary import PROTOTYPES, _image_bindings, _import_entry, _summary, load_boundary_ledger
from armport.sr_module import (_g2g_requires_dispatch, audit_product_link,
                               build_product_link_kit, load_product_module_inputs)
from armport.sr_product import (image_guest_code, load_product_profile, product_link_order, profile_from_manifest,
                                render_android_product_config, render_product_version_script,
                                safe_library_name, validate_product_profile, with_device_settings)
from armport.sr_thunkgen import ThunkDataInputs, audit_prebuilt_linkage, generate_thunk_kit, marshal_overlay_assembly
from armport.sr_marshal import generate_marshal_kit
from armport.sr_wide import _hostcall_body, audit_w0_android, check_w0_boundary


def product() -> dict:
    return {
        "schema": "armport_sr_product_v1", "runtime_owner": "libengine.so",
        "boundary_owner": "libengine.so", "boundary_base": 65536,
        "lookup_owners": ["libclient.so"],
        "libraries": [
            {"name": "libclient.so", "tag": "client", "dependencies": ["libmiddle.so", "libengine.so"], "android_libraries": ["m", "dl"]},
            {"name": "libmiddle.so", "tag": "middle", "dependencies": ["libengine.so"], "android_libraries": ["m", "dl"]},
            {"name": "libengine.so", "tag": "engine", "dependencies": [], "android_libraries": ["m", "dl"]},
        ],
        "images": [
            {"name": "libclient.so", "owner": "libclient.so", "guest_base": 0x11000000},
            {"name": "libmiddle.so", "owner": "libmiddle.so", "guest_base": 0x12000000},
            {"name": "libengine.so", "owner": "libengine.so", "guest_base": 0x13000000},
        ],
        "gl_uploads": {"libclient.so": ["glTexSubImage2D"], "libmiddle.so": ["glBufferSubData"], "libengine.so": []},
    }


class SrProductProfileTests(unittest.TestCase):
    def test_products_without_mods_embed_images_without_loader_tables(self) -> None:
        profile = product()
        self.assertEqual({image_guest_code(profile, v) for v in profile["images"]}, {"embed"})
        profile["mod_support"] = False
        self.assertEqual({image_guest_code(profile, v) for v in profile["images"]}, {"omit_loader"})
        profile["images"][0]["guest_code"] = "embed"
        validate_product_profile(profile)
        self.assertEqual(image_guest_code(profile, profile["images"][0]), "embed")
        profile["images"][0]["guest_code"] = "omit"
        with self.assertRaisesRegex(InputError, "address-use proof"):
            validate_product_profile(profile)

    def test_empty_marshal_owner_is_valid_but_unknown_symbols_fail(self) -> None:
        self.assertIn(".note.GNU-stack", marshal_overlay_assembly([], []))
        entries = [{"symbol": "example", "boundary_class": "HLE_DIRECT"}]
        self.assertIn("sr_hostcall_example", marshal_overlay_assembly(entries, []))
        with self.assertRaisesRegex(InputError, "marshal symbols differ"):
            marshal_overlay_assembly(entries, ["unknown"])

    def test_static_gl_scope_follows_renamed_census_including_other_two_apis(self) -> None:
        ledger_path = Path("armport-workspace/configs/sr-boundary-ledger-v1.json")
        if not ledger_path.is_file():
            self.skipTest("D1 fixture ledger unavailable")
        with tempfile.TemporaryDirectory(prefix="sr-product-static-gl-") as temporary:
            root = Path(temporary)
            ledger = copy.deepcopy(load_boundary_ledger(ledger_path))
            renamed = {"libMBExpMobile.so": "libclient.so", "libfmodex.so": "libmiddle.so"}
            for item in ledger["sources"]:
                item["name"] = renamed[item["name"]]
            ledger["sources"].append({"name": "libengine.so"})
            for item in ledger["entries"]:
                item["images"] = [renamed.get(name, name) for name in item["images"]]
                if item.get("target_image") in renamed:
                    item["target_image"] = renamed[item["target_image"]]
            for symbol in ("glTexSubImage2D", "glBufferSubData"):
                ledger["entries"].append(_import_entry(symbol, ["libmiddle.so"], "HLE_DIRECT", PROTOTYPES[symbol]))
            ledger["bindings"] = _image_bindings(ledger["entries"])
            ledger["summary"] = _summary(ledger)
            ledger["boundary_ledger_id"] = stable_digest({k: v for k, v in ledger.items() if k != "boundary_ledger_id"})
            write_json(root / "ledger.json", ledger)
            generate_thunk_kit(ledger, root / "d2", stub_mode=False,
                               data_inputs=ThunkDataInputs(bytes(1536), bytes(1536)))
            generate_marshal_kit(root / "ledger.json", root / "d2", root / "d4")
            result = check_w0_boundary(root / "d4")
            self.assertEqual(len(result["imported"]), 5)
            self.assertEqual(result["not_imported"], [])
            self.assertEqual(result["importers"]["libmiddle.so"], ["glTexSubImage2D", "glBufferSubData"])
            self.assertEqual(result["importers"]["libengine.so"], [])
            source = root / "d4/libmiddle_so/sr_thunks.c"
            text = source.read_text()
            body = "\n".join(_hostcall_body(text, "glBufferSubData"))
            self.assertIn(" = sr_guest_span_checked(", body)
            source.write_text(text.replace(body, body.replace(" = sr_guest_span_checked(", " = unproved_span("), 1))
            with self.assertRaisesRegex(InputError, "glBufferSubData does not validate its upload extent"):
                check_w0_boundary(root / "d4")

    def test_three_library_dependency_order_and_transitive_g2g(self) -> None:
        profile = product()
        validate_product_profile(profile)
        self.assertEqual(product_link_order(profile), ("libengine.so", "libmiddle.so", "libclient.so"))
        self.assertFalse(_g2g_requires_dispatch("libclient.so", "libengine.so", profile))
        self.assertTrue(_g2g_requires_dispatch("libengine.so", "libclient.so", profile))
        config = render_android_product_config(profile)
        self.assertIn("sr_product_library_count=3", config)
        self.assertIn("sr_link_owner libmiddle.so middle libmiddle_so libengine.so", config)
        self.assertNotIn("libMBExpMobile", config)
        self.assertNotIn("libfmodex", config)
        self.assertIn("sr_gl_hidden_extensions=\n", config)
        subprocess.run(["sh", "-n"], input=config, text=True, check=True)
        profile["gl_hidden_extensions"] = ["GL_EXT_one", "GL_EXT_two"]
        self.assertIn("sr_gl_hidden_extensions=GL_EXT_one,GL_EXT_two\n", render_android_product_config(profile))
        self.assertIn("sr_gl_hidden_vendors=''\nsr_gl_depth_offset_bits=0\nsr_arm32_cpu_identity=1\n", config)
        profile.update(gl_hidden_vendors=["Old Vendor", "Other"], gl_depth_offset_bits=16, arm32_cpu_identity=False)
        config = render_android_product_config(profile)
        self.assertIn("sr_gl_hidden_vendors='Old Vendor,Other'\nsr_gl_depth_offset_bits=16\nsr_arm32_cpu_identity=0\n", config)
        subprocess.run(["sh", "-n"], input=config, text=True, check=True)

    def test_start_screen_is_a_device_setting_with_a_resolved_buffer(self) -> None:
        linked, current = product(), product()
        current["start_screen"] = {"text": {"image": current["images"][0]["name"], "symbol": "line", "char_bytes": 4},
                                   "choices": [{"name": "Profile", "options": [
                                       {"name": "Auto", "build": {"MANUFACTURER": "a"}, "build_unless": {"MANUFACTURER": ["b"]}},
                                       {"name": "Full", "text": "-x=1"}]}]}
        self.assertEqual(with_device_settings(linked, current), current)
        config = render_android_product_config(current, start_text=(0x10020, 64, 4))
        self.assertIn("sr_start_text='-DSR_START_TEXT_ADDRESS=0x10020u -DSR_START_TEXT_SIZE=64u -DSR_START_TEXT_CHAR=4u'\n", config)
        self.assertNotIn("sr_start_text", render_android_product_config(linked))
        config = render_android_product_config(linked, frame_limit=(0x10, 0x20, 0x30))
        self.assertIn("sr_engine_functions='-DSR_FRAME_LIMIT_SLOT=0x10u -DSR_FRAME_LIMIT_SETTER=0x20u -DSR_FRAME_LIMIT_GETTER=0x30u'\n", config)
        del current["start_screen"]["text"]
        with self.assertRaisesRegex(InputError, "option text"):
            validate_product_profile(current)

    def test_linked_product_accepts_only_new_device_settings(self) -> None:
        linked, current = product(), product()
        current.update(egl_depth_bits=24, gl_hidden_vendors=["Vendor"])
        self.assertEqual(with_device_settings(linked, current), current)
        current["mod_support"] = False
        with self.assertRaisesRegex(InputError, "need a new link: mod_support"):
            with_device_settings(linked, current)

    def test_without_mod_support_only_linked_libraries_export_translated_entries(self) -> None:
        profile = product()
        for name in ("libclient.so", "libmiddle.so", "libengine.so"):
            self.assertIn("sr_f_*;", render_product_version_script(profile, name))
        profile["mod_support"] = False
        validate_product_profile(profile)
        client = render_product_version_script(profile, "libclient.so")
        self.assertNotIn("sr_f_", client)
        self.assertIn("sr_guest_to_host;", client)  # Lookup owners keep the window exports.
        profile["lookup_owners"] = []
        self.assertEqual(render_product_version_script(profile, "libclient.so"),
                         "SR_PRODUCT_1 {\n    local: *;\n};\n")
        self.assertIn("sr_f_*;", render_product_version_script(profile, "libmiddle.so"))
        engine = render_product_version_script(profile, "libengine.so")
        self.assertIn("sr_f_*;", engine)
        self.assertIn("sr_rt_*;", engine)
        single = product()
        single.update(mod_support=False, libraries=single["libraries"][2:], images=single["images"][2:],
                      lookup_owners=[], gl_uploads={"libengine.so": []})
        validate_product_profile(single)
        engine = render_product_version_script(single, "libengine.so")
        self.assertNotIn("sr_f_", engine)
        self.assertIn("sr_rt_*;", engine)
        # Libraries that only load after middle (compiled C#) need none of its entries.
        profile["libraries"][1]["order_only"] = True
        validate_product_profile(profile)
        self.assertNotIn("sr_f_", render_product_version_script(profile, "libmiddle.so"))
        profile["mod_support"] = True
        self.assertIn("sr_f_*;", render_product_version_script(profile, "libmiddle.so"))

    def test_malformed_and_ambiguous_profiles_fail_closed(self) -> None:
        mutations = [
            (lambda p: p["libraries"][0]["dependencies"].append("libunknown.so"), "unknown"),
            (lambda p: p["libraries"][2]["dependencies"].append("libclient.so"), "cyclic"),
            (lambda p: p["libraries"][0].update(tag="engine"), "duplicate"),
            (lambda p: p["images"][0].update(owner="libunknown.so"), "ownership"),
            (lambda p: p["images"][0].update(guest_base=0x13000000), "duplicate image bases"),
            (lambda p: p.update(runtime_owner="libunknown.so"), "runtime"),
            (lambda p: p["libraries"][0].update(android_libraries=["m; touch injected"]), "Android"),
            (lambda p: p["libraries"][0].update(dependencies=[]), "link to the runtime"),
            (lambda p: p["gl_uploads"].update({"libunknown.so": []}), "GL importer"),
            (lambda p: p.update(mod_support="no"), "mod_support"),
            (lambda p: p["libraries"][1].update(order_only="yes"), "order_only"),
            (lambda p: p.update(gl_hidden_extensions=["GL_EXT_one; touch injected"]), "hidden GL"),
            (lambda p: p.update(gl_hidden_vendors=["a\"b"]), "hidden GL vendors"),
            (lambda p: p.update(arm32_cpu_identity=0), "arm32_cpu_identity"),
            (lambda p: p.update(egl_depth_bits=20), "egl_depth_bits"),
            (lambda p: p.update(gl_depth_offset_bits=32), "gl_depth_offset_bits"),
            (lambda p: p.update(start_screen={"choices": [{"name": "a", "options": []}]}), "start_screen options"),
        ]
        for mutate, reason in mutations:
            with self.subTest(reason=reason):
                profile = product()
                mutate(profile)
                with self.assertRaisesRegex(InputError, reason):
                    validate_product_profile(profile)

    def test_legacy_manifest_adapter_and_immutable_embedded_profile(self) -> None:
        profile = load_product_profile()
        manifest = {"schema": "armport_sr_c5_link_kit_v1", "libraries": [v["name"] for v in profile["libraries"]]}
        self.assertEqual(profile_from_manifest(manifest), profile)
        self.assertIn("libfmodex.map", render_android_product_config(profile, legacy_layout=True))
        manifest["product"] = profile
        changed = copy.deepcopy(profile)
        changed["boundary_base"] += 65536
        with self.assertRaisesRegex(InputError, "immutable embedded"):
            profile_from_manifest(manifest, changed)

    def test_v2_config_requires_explicit_profile_and_exact_artifact_set(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-product-config-") as temporary:
            root = Path(temporary)
            profile = product()
            write_json(root / "product.json", profile)
            config = {"schema": "armport_sr_c5_build_config_v2", "product_profile": "product.json",
                      "prelink_dir": "prelink", "boundary_ledger": "ledger.json", "thunk_kit": "thunks",
                      "build_id": "fixture", "images": {
                          v["name"]: {"source": "source.so", "emit_dir": v["name"], "srimg": v["name"] + ".srimg"}
                          for v in profile["images"]}}
            write_json(root / "config.json", config)
            loaded = load_product_module_inputs(root / "config.json")
            self.assertEqual(loaded.images["libmiddle.so"]["source"], root / "source.so")
            config["images"].pop("libmiddle.so")
            write_json(root / "config.json", config)
            with self.assertRaisesRegex(InputError, "image set differs"):
                load_product_module_inputs(root / "config.json")


@unittest.skipUnless(platform.machine() == "aarch64" and shutil.which("gcc"), "native AArch64 gcc required")
class SrProductIntegrationTests(unittest.TestCase):
    def test_gl_audit_covers_new_apis_multiple_importers_and_owner_near_miss(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-product-gl-") as temporary:
            root = Path(temporary)
            profile = product()
            profile["gl_uploads"]["libclient.so"].append("glBufferSubData")
            driver = root / "driver.S"
            driver.write_text('.text\n.global glTexSubImage2D\nglTexSubImage2D: ret\n'
                              '.global glBufferSubData\nglBufferSubData: ret\n'
                              '.global sr_rt_capture_host_errno\nsr_rt_capture_host_errno: mov w0, #0\nret\n'
                              '.section .note.GNU-stack,"",%progbits\n')
            subprocess.run(["gcc", "-nostdlib", "-shared", str(driver), "-Wl,-soname,libdriver.so", "-o", str(root / "libdriver.so")], check=True, capture_output=True)
            libraries = root / "libraries"
            libraries.mkdir()
            for name, symbols in profile["gl_uploads"].items():
                source = root / (safe_library_name(name) + ".S")
                body = ".text\n.global anchor\nanchor: ret\n"
                for symbol in symbols:
                    body += (f".global sr_hostcall_{symbol}\n.hidden sr_hostcall_{symbol}\n"
                             f".type sr_hostcall_{symbol}, %function\nsr_hostcall_{symbol}:\n"
                             f"stp x29, x30, [sp, #-16]!\nbl {symbol}\nbl sr_rt_capture_host_errno\n"
                             f"ldp x29, x30, [sp], #16\nret\n.size sr_hostcall_{symbol}, .-sr_hostcall_{symbol}\n")
                source.write_text(body + '.section .note.GNU-stack,"",%progbits\n')
                subprocess.run(["gcc", "-nostdlib", "-shared", str(source), "-L", str(root), "-Wl,--no-as-needed", "-l:libdriver.so",
                                "-Wl,-z,max-page-size=16384", f"-Wl,-soname,{name}", "-o", str(libraries / name)], check=True, capture_output=True)
            report = audit_w0_android(libraries, root / "report.json", product=profile)
            self.assertEqual((report["libraries"], report["jump_slots"]), (3, 3))
            profile["gl_uploads"]["libmiddle.so"] = []
            with self.assertRaisesRegex(InputError, "libmiddle.so GL slots differ"):
                audit_w0_android(libraries, root / "near-miss.json", product=profile)

    def test_renamed_three_library_assembly_linux_load_and_audits(self) -> None:
        ledger_path = Path("armport-workspace/configs/sr-boundary-ledger-v1.json")
        if not ledger_path.is_file():
            self.skipTest("D1 fixture ledger unavailable")
        with tempfile.TemporaryDirectory(prefix="sr-product-integration-") as temporary:
            root = Path(temporary)
            profile = product()
            profile["gl_uploads"] = {v["name"]: [] for v in profile["libraries"]}
            profile["images"][1]["name"] = "middle_guest_image"
            profile["images"].append({"name": "helper_guest_image", "owner": "libengine.so", "guest_base": 0x14100000})
            names = sorted(profile["gl_uploads"])
            ledger = copy.deepcopy(load_boundary_ledger(ledger_path))
            ledger["entries"] = [v for v in ledger["entries"]
                                 if v["kind"] == "import" and v["symbol"] in {"__sF", "__stack_chk_guard", "_ctype_", "_tolower_tab_", "abort"}]
            for item in ledger["entries"]:
                item["images"] = [name for name in names if item["symbol"] != "abort" or name != "libmiddle.so"]
            ledger["sources"] = [{"name": name} for name in names]
            ledger["bindings"] = _image_bindings(ledger["entries"])
            ledger["summary"] = _summary(ledger)
            ledger["boundary_ledger_id"] = stable_digest({k: v for k, v in ledger.items() if k != "boundary_ledger_id"})
            write_json(root / "ledger.json", ledger)
            generate_thunk_kit(ledger, root / "thunks", stub_mode=True)
            prelink = root / "prelink"
            prelink.mkdir()
            (prelink / "sr-boundary-objects.bin").write_bytes(bytes(8192))
            source = root / "source.S"
            source.write_text('.text\n.global source_entry\n.type source_entry, %function\nsource_entry: ret\n.section .note.GNU-stack,"",%progbits\n')
            subprocess.run(["gcc", "-nostdlib", "-shared", str(source), "-o", str(root / "source.so")], check=True, capture_output=True)
            images = {}
            for item in profile["images"]:
                name, base = item["name"], item["guest_base"]
                emit = root / safe_library_name(name)
                (emit / "functions").mkdir(parents=True)
                symbol = f"sr_f_{base + 0x1000:08x}"
                assembly = emit / "function.S"
                assembly.write_text(f'.text\n.global {symbol}\n.type {symbol}, %function\n{symbol}: mov w0, #0\nret\n.size {symbol}, .-{symbol}\n.section .note.GNU-stack,"",%progbits\n')
                subprocess.run(["gcc", "-c", str(assembly), "-o", str(emit / "functions" / (symbol + ".o"))], check=True, capture_output=True)
                write_json(emit / "emit-summary.json", {"decision": "PASS", "assembly": {"failures": 0}, "functions": 1})
                write_json(emit / "function-table.json", {"functions": [{"symbol": symbol, "host_start": 0, "host_end": 8, "guest_entry": base + 0x1000}]})
                (emit / "entries.jsonl").write_text(json.dumps({"guest": base + 0x1000, "symbol": symbol, "mode": "arm"}) + "\n")
                with gzip.open(emit / "sr-map.jsonl.gz", "wt") as handle:
                    handle.write("")
                with gzip.open(prelink / f"{name}.relocations.jsonl.gz", "wt") as handle:
                    handle.write("")
                srimg = prelink / f"{name}.srimg"
                srimg.write_bytes(b"\x01" + bytes(15))
                write_json(srimg.with_name(srimg.name + ".json"), {"guest_base": base, "segments": [{"rva": 0, "memsz": 65536}]})
                images[name] = {"source": "source.so", "emit_dir": str(emit), "srimg": str(srimg)}
            write_json(root / "product.json", profile)
            write_json(root / "config.json", {"schema": "armport_sr_c5_build_config_v2", "product_profile": "product.json",
                      "prelink_dir": "prelink", "boundary_ledger": "ledger.json", "thunk_kit": "thunks", "build_id": "fixture", "images": images})
            report = build_product_link_kit(load_product_module_inputs(root / "config.json"), root / "build")
            self.assertEqual(report["linux"]["libraries"], 3)
            self.assertEqual(report["tables"]["libengine.so"]["dispatch_functions"], 2)
            libraries = root / "build/linux/libraries"
            # GNU Linux TLS is intentionally not admitted by the Android ELF
            # gate. Build independent no-TLS DSOs to test that gate's generic
            # ownership/dependency logic, rather than weakening its policy.
            audit_libraries = root / "audit-libraries"
            audit_libraries.mkdir()
            records = {v["name"]: v for v in profile["libraries"]}
            for name in product_link_order(profile):
                audit_source = root / (safe_library_name(name) + "-audit.S")
                runtime_code = ".global sr_rt_fixture\n.type sr_rt_fixture, %function\nsr_rt_fixture: ret\n" if name == profile["runtime_owner"] else ""
                tag = records[name]['tag']
                code = f".text\n.global sr_{tag}_text_begin\nsr_{tag}_text_begin:\n"
                for image in profile["images"]:
                    if image["owner"] == name:
                        symbol = f"sr_f_{image['guest_base'] + 0x1000:08x}"
                        code += f".global {symbol}\n.protected {symbol}\n.type {symbol}, %function\n{symbol}: ret\n"
                # The audit checks the declared translated extent even in
                # these no-TLS fixtures. Keep native provider code outside it.
                code += f".global sr_{tag}_text_end\nsr_{tag}_text_end:\n"
                audit_source.write_text(code + runtime_code + '.section .note.GNU-stack,"",%progbits\n')
                subprocess.run(["gcc", "-nostdlib", "-shared", "-Wl,-z,max-page-size=16384",
                                f"-Wl,-soname,{name}", str(audit_source), "-L", str(audit_libraries),
                                "-Wl,--no-as-needed", *("-l:" + v for v in records[name]["dependencies"]),
                                "-o", str(audit_libraries / name)], check=True, capture_output=True)
            audit = audit_product_link(audit_libraries, root / "build/link-kit/manifest.json", root / "audit")
            self.assertEqual(audit["decision"], "PASS", audit["reason_counts"])
            self.assertEqual((audit["libraries"], audit["product_interlibrary_edges"]), (3, 3))
            d2 = audit_prebuilt_linkage(root / "thunks/thunk-plan.json", libraries, root / "d2.json", target="linux-aarch64", prove_native_boundary=True)
            self.assertEqual(d2["libraries"], 3)
            gl = audit_w0_android(libraries, root / "gl.json", plan_path=root / "thunks/thunk-plan.json", product=profile)
            self.assertEqual((gl["libraries"], gl["jump_slots"]), (3, 0))


if __name__ == "__main__":
    unittest.main()
