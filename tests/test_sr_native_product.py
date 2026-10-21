from __future__ import annotations

import shutil
import gzip
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.io import read_json, write_json
from armport.sr_module import _tree_identity
from armport.sr_native_product import RUNTIME_SOURCES, _diagnostic_map, _jni_tables, audit_native_context, integrate_native_product, native_source_inventory
from armport.sr_product import load_product_profile, render_product_version_script


ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "armport-workspace/runs/sr-c5-module-20261003-v15/link-kit"
THUNKS = ROOT / "armport-workspace/runs/sr-d2-thunks-20261001-v1/full-v6"
LEDGER = ROOT / "armport-workspace/configs/sr-boundary-ledger-v1.json"
APK = ROOT / "armport-workspace/inputs/mnb_noobb_3.1-5ec62d1760c8.apk"


class SrNativeProductTests(unittest.TestCase):
    def test_current_runtime_inventory_compiles_fp_observation_entry(self):
        with tempfile.TemporaryDirectory(prefix="sr-runtime-inventory-") as temporary:
            root = Path(temporary)
            for relative, source in native_source_inventory(ROOT).items():
                destination = root / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, destination)
            for directory in ("include", "runtime"):
                self.assertTrue((root / directory / "sr_fp_status_asm.h").is_file())
                self.assertTrue((root / directory / "sr_tls29.h").is_file())
            result = subprocess.run(["gcc", "-march=armv8-a", "-I", str(root / "include"),
                                     "-c", str(root / "runtime/sr_entry.S"),
                                     "-o", str(root / "entry.o")], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            # Compile consumers only against staged headers. A source-tree
            # include directory would conceal an incomplete publication kit.
            for source in ('sr_hle_core.c', 'sr_marshal_bridge.c'):
                result = subprocess.run(['gcc', '-std=c11', '-D_GNU_SOURCE', '-O2',
                    '-Wall', '-Wextra', '-Werror', '-I', str(root/'include'), '-c',
                    str(root/'runtime'/source), '-o', str(root/(source+'.o'))],
                    capture_output=True, text=True, timeout=60)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_explicit_configuration_rejects_unsupported_or_diagnostic_product_mix(self):
        missing = Path('/missing-configuration-fixture')
        for options, reason in [
            ({'configuration': 'unknown'}, 'expected product or diagnostic'),
            ({'configuration': 'diagnostic'}, 'requires bound emission inputs'),
            ({'configuration': 'product', 'framebuffer_trace': True}, 'requires diagnostic configuration'),
        ]:
            with self.subTest(options=options), self.assertRaisesRegex(InputError, reason):
                integrate_native_product(missing, missing, missing, missing, missing, **options)

    def test_linked_context_checks_every_row_and_runtime_pointer_binding(self):
        with tempfile.TemporaryDirectory(prefix="sr-context-link-") as tmp:
            root = Path(tmp); kit = root / "kit"; libs = root / "libraries"; libs.mkdir()
            source = kit / "libraries/opaque_so/tables.S"; source.parent.mkdir(parents=True)
            source.write_text(".text\n.global sr_f_00000100\n.protected sr_f_00000100\n"
                ".type sr_f_00000100,%function\nsr_f_00000100:\nnop\nret\n"
                ".size sr_f_00000100,.-sr_f_00000100\n.section .data.rel.ro,\"aw\",%progbits\n"
                ".p2align 3\nsr_library_tables_anchor:\nsr_library_tables_host_map:\n"
                ".word sr_f_00000100 + 0 - sr_library_tables_anchor\n.word 4\n.word 0x00000100\n"
                ".byte 1, 4\n.hword 0\n.p2align 3\n.global sr_library_tables\n"
                ".type sr_library_tables,%object\nsr_library_tables:\n.space 120\n"
                ".xword sr_library_tables_host_map\n.word 1,0\n.space 24\n"
                ".xword sr_library_tables_anchor\n.xword 0\n.size sr_library_tables,.-sr_library_tables\n")
            linked = libs / "opaque.so"
            subprocess.run(["gcc", "-shared", "-nostdlib", str(source), "-o", str(linked)],
                           check=True, capture_output=True)
            manifest = {"schema":"armport_sr_c5_link_kit_v1", "diagnostic_context":True, "native_boundary":True,
                        "libraries":["opaque.so"], "tables":{"opaque.so":{"host_map":1}},
                        "artifact_identity":_tree_identity(kit)}
            write_json(kit / "manifest.json", manifest)
            result = audit_native_context(kit, libs, root / "pass.json")
            self.assertEqual((result["decision"], result["exact_instruction_rows"]), ("PASS", 1))
            self.assertEqual(result["game_execution"], "NOT_RUN")
            from elftools.elf.elffile import ELFFile
            with linked.open("rb") as stream:
                elf = ELFFile(stream)
                mapping = next(s for s in elf.get_section_by_name(".symtab").iter_symbols()
                               if s.name == "sr_library_tables_host_map")
                section = elf.get_section(mapping["st_shndx"])
                offset = section["sh_offset"] + mapping["st_value"] - section["sh_addr"]
            data = bytearray(linked.read_bytes()); data[offset + 4] ^= 4; linked.write_bytes(data)
            with self.assertRaisesRegex(InputError, "linked instruction row differs"):
                audit_native_context(kit, libs, root / "rejected.json")
            self.assertFalse((root / "rejected.json").exists())

    def test_exact_map_uses_real_object_placement_and_rejects_near_misses(self):
        with tempfile.TemporaryDirectory(prefix="sr-native-map-") as tmp:
            work = Path(tmp); emit = work / "emit"; functions = emit / "functions"
            functions.mkdir(parents=True)
            source = work / "functions.S"
            source.write_text(".text\n.global sr_f_00000300\n.type sr_f_00000300,%function\n"
                "sr_f_00000300:\nnop\nret\n.size sr_f_00000300,.-sr_f_00000300\n"
                ".global sr_f_00000100\n.type sr_f_00000100,%function\n"
                "sr_f_00000100:\nnop\nret\n.size sr_f_00000100,.-sr_f_00000100\n")
            obj = functions / "sr_f_00000300.o"; accepted = work / "accepted.o"
            subprocess.run(["gcc", "-c", str(source), "-o", str(obj)], check=True, capture_output=True)
            subprocess.run(["ld", "-r", str(obj), "-o", str(accepted)], check=True, capture_output=True)
            (emit / "emit-summary.json").write_text(json.dumps({"decision":"PASS", "functions":1,
                                                               "assembly":{"failures":0}}))
            for name in ("entries.jsonl", "function-table.json"):
                (emit / name).write_text("")
            rows = [{"symbol": "sr_f_00000100", "host_start":0, "host_end":4, "guest_pc":0x100,
                     "isa":"T16", "size":2},
                    {"symbol": "sr_f_00000300", "host_start":0, "host_end":8, "guest_pc":0x300,
                     "isa":"A32", "size":4}]
            def maps(records):
                with gzip.open(emit / "sr-map.jsonl.gz", "wt") as stream:
                    for r in records: stream.write(json.dumps(r) + "\n")
            maps(rows)
            tables = (".p2align 3\nsr_library_tables_ranges:\n.xword 0\n.word 0, 0\n"
                      ".xword sr_library_tables_functions\n")
            result, count = _diagnostic_map(tables, accepted, [emit], work / "check.o")
            self.assertEqual(count, 2)
            self.assertLess(result.index("sr_f_00000300"), result.index("sr_f_00000100"))
            self.assertIn(".word 2, 0\n.xword sr_library_tables_functions", result)
            for change in ({"host_end":12}, {"isa":"A32", "size":2}, {"guest_pc":0x301}):
                maps([dict(rows[0], **change), rows[1]])
                with self.subTest(change=change), self.assertRaises(InputError):
                    _diagnostic_map(tables, accepted, [emit], work / "check.o")
            maps(rows + rows[:1])
            with self.assertRaisesRegex(InputError, "overlapping"):
                _diagnostic_map(tables, accepted, [emit], work / "check.o")
            maps(rows)
            accepted.write_bytes(accepted.read_bytes() + b"different-code")
            with self.assertRaisesRegex(InputError, "accepted code"):
                _diagnostic_map(tables, accepted, [emit], work / "check.o")

    def test_generic_jni_dispatch_extends_sorted_routes_and_counts(self):
        source = ("sr_library_tables_dispatch:\n.word 0x00000080\n.hword 1, 1\n"
            ".word arbitrary_code - sr_library_tables_anchor\n.p2align 3\nsr_library_tables_functions:\n"
            "sr_library_tables_ranges:\n.word 0x00000080, 0x00000088\nsr_library_tables_images:\n"
            ".word 1, 0\n.xword sr_library_tables_ranges\n.word 1, 0\n.xword sr_library_tables_dispatch\n")
        record = {"guest_address": 0x40, "thunk_symbol": "arbitrary_import"}
        result, count = _jni_tables(source, [record])
        self.assertEqual(count, 1)
        self.assertIn(".word 0x00000040\n.hword 3, 3\n", result)
        self.assertLess(result.index("arbitrary_import"), result.index("arbitrary_code"))
        self.assertIn(".word 2, 0\n.xword sr_library_tables_dispatch", result)
        for guest in (0x80, 0x84, 0xffffffff):
            with self.subTest(guest=guest), self.assertRaises(InputError):
                _jni_tables(source, [dict(record, guest_address=guest)])
        with self.assertRaisesRegex(InputError, "dispatch row"):
            _jni_tables(source.replace(".hword 1, 1", ".byte 1, 1"), [record])

    def test_native_exports_are_explicit_and_do_not_change_legacy_scripts(self):
        profile = load_product_profile()
        name = profile["runtime_owner"]
        old = render_product_version_script(profile, name)
        new = render_product_version_script(profile, name, native_exports=["Some_jni_export"])
        self.assertNotIn("Some_jni_export", old)
        self.assertIn("Some_jni_export;", new)
        with self.assertRaises(InputError):
            render_product_version_script(profile, name, native_exports=["invalid; *"])

    def test_full_boundary_composition_preserves_translated_code_and_old_identity(self):
        if not BASE.is_dir() or not APK.is_file():
            self.skipTest("accepted native product fixture unavailable")
        before = (BASE / "manifest.json").read_bytes()
        with tempfile.TemporaryDirectory(prefix="sr-native-compose-") as tmp:
            output = Path(tmp) / "native"
            r = integrate_native_product(BASE, THUNKS, LEDGER, APK, output)
            self.assertEqual((r["decision"], r["reverse_exports"], r["jni_slots"]), ("GENERATED", 3, 64))
            self.assertEqual(r["marshal_slots"], 173)
            self.assertTrue(read_json(output / "marshal-plan.json")["pointer_slots"])
            calls = (output / "libraries/libMBExpMobile_so/sr_marshal_calls.c").read_text()
            self.assertIn("sr_marshal_hostcall_ALooper_pollAll", calls)
            self.assertIn("sr_rt_marshal_pointer_slot_out", calls)
            manifest = read_json(output / "manifest.json")
            owner = next(r for r in manifest["product"]["libraries"] if r["name"] == manifest["product"]["runtime_owner"])
            self.assertLessEqual({"EGL", "GLESv2", "log"}, set(owner["android_libraries"]))
            self.assertEqual(manifest["artifact_identity"], _tree_identity(output, exclude=("manifest.json",)))
            self.assertEqual(r["provider_admission"], "NOT_RUN")
            self.assertEqual(r["guest_execution"], "NOT_RUN")
            self.assertFalse((output / "trace-integration.json").exists())
            for name in RUNTIME_SOURCES:
                self.assertEqual((output / "runtime" / name).read_bytes(),
                                 (ROOT / "native/sr_runtime" / name).read_bytes())
            for name in ("sr_runtime.h", "sr_runtime_internal.h"):
                self.assertEqual((output / "include" / name).read_bytes(),
                                 (output / "runtime" / name).read_bytes())
            for directory in (BASE / "libraries").iterdir():
                target = output / "libraries" / directory.name
                self.assertEqual((target / "translated.o").read_bytes(), (directory / "translated.o").read_bytes())
                self.assertEqual((target / "sr_trampolines.c").read_bytes(), (directory / "sr_trampolines.c").read_bytes())
                self.assertTrue((target / "sr_marshal_calls.c").is_file())
                self.assertTrue((target / "sr_exports.c").is_file())
            assembly = (output / "libraries/libfmodex_so/sr_thunks.S").read_text()
            self.assertNotIn("SR_TRAP_THUNK sr_thunk_pthread_create\n", assembly)
            self.assertIn("SR_NATIVE_THUNK sr_thunk_pthread_create, 14", assembly)
            self.assertIn("SR_DIRECT_THUNK sr_thunk_sem_wait, sr_marshal_hostcall_sem_wait", assembly)
            gl_assembly = (output / "libraries/libMBExpMobile_so/sr_thunks.S").read_text()
            self.assertIn("sr_thunk_glBindBuffer:\n", gl_assembly)
            self.assertIn("    bl glBindBuffer\n", gl_assembly)
            from armport.sr_wide import _hostcall_body
            direct = (output / "libraries/libMBExpMobile_so/sr_thunks.c").read_text()
            for symbol in ("glBindBuffer", "glBufferData"):
                body = '\n'.join(_hostcall_body(direct, symbol))
                self.assertNotIn("sr_sync_errno", body)
                self.assertNotIn("sr_rt_capture_host_errno", body)
        self.assertEqual((BASE / "manifest.json").read_bytes(), before)

    def test_wrong_original_importer_rejects_before_product_publication(self):
        if not BASE.is_dir():
            self.skipTest("accepted native product fixture unavailable")
        with tempfile.TemporaryDirectory(prefix="sr-native-binding-") as tmp:
            work = Path(tmp); altered = work / "altered"
            shutil.copytree(THUNKS, altered, ignore=shutil.ignore_patterns("objects*", "linux-link", "*.o", "*.so"))
            source = altered / "libfmodex_so/sr_thunks.S"
            source.write_text(source.read_text() + "\n/* unrelated boundary change */\n")
            with self.assertRaisesRegex(InputError, "accepted importer differs"):
                integrate_native_product(BASE, altered, LEDGER, APK, work / "rejected")
            self.assertFalse((work / "rejected").exists())
