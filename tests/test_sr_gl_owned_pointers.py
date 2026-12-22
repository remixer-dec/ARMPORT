"""Owned GLES returns, mandatory lifecycle closure and independent providers."""
import copy
import os
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.sr_boundary import PROTOTYPES, Prototype, generate_prototype_proof
from armport.sr_gl_abi import GL_OWNED_POINTERS
from armport.sr_marshal import (_marshal_calls_c, build_marshal_plan,
                                validate_marshal_plan)
from armport.sr_thunkgen import marshal_overlay_assembly
from armport.sr_product import load_product_profile, render_product_version_script
from tests.sr_boundary_fixtures import import_ledger, patch_prototypes


class SrGlOwnedPointerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="sr-owned-gl-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.root = Path(cls.temporary.name)
        symbols = [*GL_OWNED_POINTERS, "glBufferData", "glBufferSubData", "glDeleteBuffers",
                   "eglCreateContext", "eglDestroyContext", "eglMakeCurrent", "eglTerminate"]
        cls.ledger = import_ledger(cls.root, symbols)
        cls.entries = [e for e in cls.ledger["entries"] if e["kind"] == "import"]
        cls.thunks = {"thunk_plan_id": "independent-fixture", "trampolines": [
            dict(image="libindependent.so", symbol=e["symbol"], guest_address=0x10000 + i * 16)
            for i, e in enumerate(cls.entries)]}

    def test_owned_returns_require_lifecycle_closure_and_checked_signatures(self):
        plan = build_marshal_plan(self.ledger, self.thunks)
        self.assertIn("gl_owned_pointers", plan)
        self.assertEqual({e["symbol"] for e in plan["operations"]},
                         {e["symbol"] for e in self.entries})
        source = _marshal_calls_c("independent", self.entries, gl_owned_pointers=True, gl_buffer_shadows=True)
        for symbol in GL_OWNED_POINTERS:
            self.assertIn(":got:" + symbol, source)
        self.assertIn("SR_MARSHAL_OP_GL_BUFFER_DATA_TRACKED", source)
        self.assertIn("SR_MARSHAL_OP_GL_DELETE_BUFFERS", source)
        for event in ("CREATE", "DESTROY", "CURRENT", "TERMINATE"):
            self.assertIn("SR_GL_CONTEXT_" + event, source)
        self.assertIn("SR_MARSHAL_OP_GL_BUFFER_SUB_DATA", source)
        self.assertEqual(plan["gl_buffer_shadows"], "tracked_cpu_uploads_v1")
        proof = generate_prototype_proof(self.ledger)
        self.assertIn("#include <GLES2/gl2.h>", proof)
        self.assertIn("#define GL_GLEXT_PROTOTYPES 1", proof)
        for symbol in GL_OWNED_POINTERS:
            self.assertIn("= &" + symbol + ";", proof)
        for entry in self.entries:
            if entry["symbol"] not in GL_OWNED_POINTERS:
                continue
            for field, value in (("prototype_header", "GLES3/gl3.h"),
                                 ("prototype", "guessed signature"),
                                 ("errno", "guest_errno"), ("boundary_class", "HLE_DIRECT"),
                                 ("return_class", "unknown")):
                with self.subTest(symbol=entry["symbol"], field=field):
                    changed = {**entry, field: value}
                    with self.assertRaisesRegex(InputError, "SR_D4_GL_OWNED"):
                        _marshal_calls_c("bad", [changed], gl_owned_pointers=True, gl_buffer_shadows=True)
            changed = copy.deepcopy(entry)
            changed["parameters"][0]["class"] = "f32_softfp"
            with self.assertRaisesRegex(InputError, "SR_D4_GL_OWNED"):
                _marshal_calls_c("bad", [changed])
        prototype = PROTOTYPES["glMapBufferOES"]
        with patch_prototypes({"glMapBufferOES": Prototype(
                prototype.header, "uint32_t", prototype.parameters)}):
            with self.assertRaisesRegex(InputError, "SR_D4_GL_OWNED"):
                build_marshal_plan(self.ledger, self.thunks)
        for symbol in ("glBufferData", "glBufferSubData", "glDeleteBuffers"):
            malformed = copy.deepcopy(self.ledger)
            next(e for e in malformed["entries"] if e["symbol"] == symbol)["errno"] = "guest_errno"
            with self.assertRaisesRegex(InputError, "buffer-lifetime ABI"):
                build_marshal_plan(malformed, self.thunks)
        from armport.io import stable_digest
        malformed = copy.deepcopy(plan)
        del malformed["gl_owned_pointers"]
        malformed["marshal_plan_id"] = stable_digest({k: v for k, v in malformed.items()
                                                      if k != "marshal_plan_id"})
        with self.assertRaisesRegex(InputError, "lifecycle closure"):
            validate_marshal_plan(malformed, ledger=self.ledger, thunk_plan=self.thunks)

    @unittest.skipUnless(platform.machine() == "aarch64", "native AArch64 execution")
    def test_native_storage_partial_writes_lifetimes_errors_and_actual_guest_pcs(self):
        # Optional artifact directory retains exact fixture inputs for review.
        with tempfile.TemporaryDirectory(prefix="sr-owned-execute-") as temporary:
            root = Path(os.environ.get("SR_GL_OWNED_EVIDENCE", temporary))
            root.mkdir(parents=True, exist_ok=True)
            calls = _marshal_calls_c("independent", self.entries, gl_owned_pointers=True, gl_buffer_shadows=True)
            (root / "calls.c").write_text(calls)
            (root / "bridge.S").write_text(marshal_overlay_assembly(
                self.entries, [e["symbol"] for e in self.entries]))
            command = ["gcc", "-std=c11", "-D_GNU_SOURCE", "-O2", "-Wall", "-Wextra",
                       '-DSR_GL_HIDDEN_EXTENSIONS="GL_HIDDEN_a,GL_HIDDEN_b"',
                       "-Werror", "-ffunction-sections", "-fdata-sections", "-pthread",
                       "-Inative/sr_runtime", "-Inative/sr_marshal", "-Inative/sr_hle",
                       str(root / "calls.c"), str(root / "bridge.S"),
                       "native/sr_marshal/sr_marshal_gl.c", "native/sr_marshal/sr_marshal_handle.c",
                       "native/sr_hle/sr_hle_core.c",
                       "native/sr_runtime/sr_window.c", "native/sr_thunk/tests/gles_scalar_invoke.S",
                       "native/sr_marshal/tests/gl_owned_pointer_tests.c",
                       "-Wl,--gc-sections", "-o", str(root / "gate")]
            compiled = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            executed = subprocess.run([str(root / "gate")], capture_output=True, text=True, timeout=30)
            (root / "native.log").write_text(executed.stdout + executed.stderr)
            self.assertEqual(executed.returncode, 0, executed.stderr)
            self.assertIn("decision=PASS", executed.stdout)
            print(executed.stdout.strip())

    def test_strings_alone_do_not_require_mapping_or_context_lifecycle_hooks(self):
        ledger = copy.deepcopy(self.ledger)
        ledger["entries"] = [e for e in ledger["entries"] if
                             e["symbol"] not in GL_OWNED_POINTERS or e["symbol"] == "glGetString"]
        plan = build_marshal_plan(ledger, self.thunks)
        self.assertIn("gl_owned_pointers", plan)
        selected = {e["symbol"] for e in plan["operations"]}
        self.assertNotIn("glBufferData", selected)
        self.assertNotIn("glDeleteBuffers", selected)
        self.assertNotIn("gl_buffer_shadows", plan)

    def test_legacy_snapshot_plan_keeps_its_original_cohort_and_import_routes(self):
        # A retained v1 plan must never silently start trusting uploads that
        # bypassed its original cohort. Validate its old identity and routes.
        from armport.io import stable_digest
        ledger = copy.deepcopy(self.ledger)
        ledger["entries"] = [e for e in ledger["entries"] if e["symbol"] != "glBufferSubData"]
        plan = build_marshal_plan(ledger, self.thunks)
        del plan["gl_buffer_shadows"]
        plan["marshal_plan_id"] = stable_digest({k: v for k, v in plan.items() if k != "marshal_plan_id"})
        frozen = copy.deepcopy(plan)
        validate_marshal_plan(plan, ledger=ledger, thunk_plan=self.thunks)
        self.assertEqual(plan, frozen)
        entries = [e for e in ledger["entries"] if e["kind"] == "import"]
        calls = _marshal_calls_c("legacy", entries, gl_owned_pointers=True)
        self.assertIn("SR_MARSHAL_OP_GL_BUFFER_DATA, target", calls)
        self.assertNotIn("SR_MARSHAL_OP_GL_BUFFER_DATA_TRACKED", calls)
        self.assertNotIn("SR_MARSHAL_OP_GL_BUFFER_SUB_DATA", calls)

    @unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK required")
    def test_frontend_public_egl10_adapter_and_actual_jni_registration(self):
        with tempfile.TemporaryDirectory(prefix="sr-frontend-egl-") as temporary:
            root = Path(os.environ.get("SR_GL_FRONTEND_EVIDENCE", temporary))
            root.mkdir(parents=True, exist_ok=True)
            java = Path(shutil.which("javac")).resolve().parent.parent
            profile = load_product_profile(Path("native/sr_module/products/dmtest.json"))
            version_map = render_product_version_script(profile, profile["runtime_owner"], native_exports=[
                "Java_org_armport_runtime_SrEgl_nativeEvent", "Java_SrEglFrontendTest_setCurrent"])
            (root / "exports.map").write_text(version_map)
            (root / "runtime.map").write_text("RUNTIME { global: sr_rt_*; Java_SrEglFrontendTest_setCurrent; local: *; };\n")
            flags = [
                "gcc", "-std=c11", "-D_GNU_SOURCE", "-O2", "-fPIC", "-shared",
                "-fvisibility=hidden", "-ffunction-sections", "-fdata-sections", "-Wall", "-Wextra", "-Werror",
                "-pthread", "-Inative/sr_runtime", "-Inative/sr_marshal", "-Inative/sr_hle",
                "-I"+str(java/"include"), "-I"+str(java/"include/linux")]
            compile_native = subprocess.run([*flags,
                "native/sr_marshal/sr_marshal_gl.c",
                "native/sr_marshal/tests/frontend/frontend_jni_provider.c",
                "-Wl,--gc-sections", "-Wl,-z,defs", "-Wl,--version-script="+str(root/"runtime.map"),
                "-Wl,-soname,libruntime.so", "-o", str(root/"libruntime.so")], capture_output=True, text=True)
            self.assertEqual(compile_native.returncode, 0, compile_native.stderr)
            # JNI stays in the frontend's original owner while the runtime can
            # move to a launcher provider. Link and execute this real DSO split.
            compile_jni = subprocess.run([*flags, "native/sr_marshal/frontend/sr_gl_frontend_jni.c",
                "-L"+str(root), "-lruntime", "-Wl,-rpath,$ORIGIN", "-Wl,-z,defs",
                "-Wl,--version-script="+str(root/"exports.map"), "-o", str(root/"libfrontend.so")],
                capture_output=True, text=True)
            self.assertEqual(compile_jni.returncode, 0, compile_jni.stderr)
            defined = {}
            for name in ("libruntime.so", "libfrontend.so"):
                with (root/name).open("rb") as stream:
                    defined[name] = {s.name for s in ELFFile(stream).get_section_by_name(".dynsym").iter_symbols()
                                     if s['st_shndx'] != 'SHN_UNDEF'}
            self.assertIn("sr_rt_gl_frontend_event", defined["libruntime.so"])
            self.assertNotIn("Java_org_armport_runtime_SrEgl_nativeEvent", defined["libruntime.so"])
            self.assertIn("Java_org_armport_runtime_SrEgl_nativeEvent", defined["libfrontend.so"])
            self.assertFalse(any(n.startswith("sr_rt_") for n in defined["libfrontend.so"]))
            sources = [Path("native/sr_marshal/frontend/org/armport/runtime/SrEgl.java"),
                       *sorted(Path("native/sr_marshal/tests/frontend").rglob("*.java"))]
            compile_java = subprocess.run(["javac", "--release", "8", "-Xlint:all", "-Werror", "-d",
                                           str(root), *map(str, sources)], capture_output=True, text=True)
            self.assertEqual(compile_java.returncode, 0, compile_java.stderr)
            executed = subprocess.run(["java", "-ea", "-cp", str(root), "SrEglFrontendTest",
                                       str((root/"libfrontend.so").resolve())],
                                      capture_output=True, text=True, timeout=30)
            (root/"frontend.log").write_text(executed.stdout+executed.stderr)
            self.assertEqual(executed.returncode, 0, executed.stderr)
            self.assertIn("decision=PASS", executed.stdout)
            print(executed.stdout.strip())


if __name__ == "__main__":
    unittest.main()
