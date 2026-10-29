"""Complete GLES2 uniform array family: construction, admission and execution."""
import copy
import platform
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from armport.errors import InputError
from armport.sr_boundary import PROTOTYPES, Prototype, generate_prototype_proof
from armport.sr_gl_abi import GL_UNIFORM_ARRAYS
from armport.sr_thunkgen import _assembly, _direct_c, _uniform_array_contract
from tests.sr_boundary_fixtures import import_ledger


UNIFORM_APIS = (
    "glUniform1fv", "glUniform2fv", "glUniform3fv", "glUniform4fv",
    "glUniform1iv", "glUniform2iv", "glUniform3iv", "glUniform4iv",
    "glUniformMatrix2fv", "glUniformMatrix3fv", "glUniformMatrix4fv",
)


class SrGlUniformBufferTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="sr-uniform-imports-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.ledger = import_ledger(Path(cls.temporary.name), UNIFORM_APIS)
        cls.entries = [e for e in cls.ledger["entries"] if e["kind"] == "import"]

    def test_complete_family_constructs_with_header_proofs_and_counted_reads(self):
        self.assertEqual(set(GL_UNIFORM_ARRAYS), set(UNIFORM_APIS))
        self.assertEqual({e["symbol"] for e in self.entries}, set(UNIFORM_APIS))
        proof = generate_prototype_proof(self.ledger)
        for entry in self.entries:
            self.assertIn(f"= &{entry['symbol']};", proof)
            contract = _uniform_array_contract(entry)
            self.assertIsNotNone(contract)
            source = _direct_c("fixture.so", [entry])
            if contract.matrix:
                self.assertIn('sr_host_import_0(uint32_t, uint32_t, uint8_t, void *)', source)
            self.assertIn(f"(uint32_t)arg_1, {contract.element_bytes}u,", source)
            self.assertNotIn(f"sr_guest_pointer_checked(f, guest_{contract.pointer_index}", source)
            self.assertIn("!sr_rt_window_readable(guest, (uint32_t)bytes)", source)
            fast = _direct_c("fixture.so", [entry], fast_validation=True)
            self.assertIn("!sr_fast_readable(f, guest, (uint32_t)bytes)", fast)

    def test_known_array_contract_near_misses_fail_before_emission(self):
        for entry in self.entries:
            for field, bad in (("prototype_header", "GLES3/gl3.h"),
                               ("boundary_class", "HLE_NATIVE"), ("errno", "guest_errno"),
                               ("return_class", "int32"), ("prototype", "guessed declaration")):
                with self.subTest(symbol=entry["symbol"], field=field):
                    with self.assertRaisesRegex(InputError, "SR_D2_UNIFORM_CONTRACT"):
                        _direct_c("fixture.so", [{**entry, field: bad}])
            changed = copy.deepcopy(entry)
            changed["parameters"][-1]["class"] = "gptr(inout,prototype_object)"
            with self.assertRaisesRegex(InputError, "SR_D2_UNIFORM_CONTRACT"):
                _direct_c("fixture.so", [changed])
        entry = next(e for e in self.entries if e["symbol"] == "glUniform3fv")
        near = Prototype("GLES2/gl2.h", "void", (("GLint", "p0"), ("GLsizei", "p1"),
                                                ("const GLdouble *", "p2")))
        with patch.dict(PROTOTYPES, {"glUniform3fv": near}):
            with self.assertRaisesRegex(InputError, "SR_D2_UNIFORM_CONTRACT"):
                _direct_c("fixture.so", [entry])
        self.assertIsNone(_uniform_array_contract({"symbol": "unregistered_extension_uniform"}))

    @unittest.skipUnless(platform.machine() == "aarch64", "native AArch64 execution")
    def test_native_providers_complete_spans_api_errors_and_permission_revocation(self):
        with tempfile.TemporaryDirectory(prefix="sr-uniform-execute-") as temporary:
            root = Path(temporary)
            for prefix, fast in (("base", False), ("fast", True)):
                source = _direct_c(prefix, self.entries, fast_validation=fast)
                source = source.replace("sr_hostcall_", f"sr_{prefix}_").replace(
                    "sr_thunk_importer_name", f"sr_{prefix}_importer_name")
                (root / f"{prefix}.c").write_text(source)
                bridge = _assembly(self.entries, stub_mode=False)
                bridge = bridge.replace("sr_thunk_", f"sr_{prefix}_bridge_").replace(
                    "sr_hostcall_", f"sr_{prefix}_")
                (root / f"{prefix}.S").write_text(bridge)
            fixture = Path("native/sr_thunk/tests")
            command = ["gcc", "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror",
                       "-ffunction-sections", "-fdata-sections", "-Inative/sr_runtime",
                       *(str(root / name) for name in ("base.c", "fast.c", "base.S", "fast.S")),
                       str(fixture / "gles_scalar_invoke.S"), str(fixture / "gles_uniform_buffers.c"),
                       "-Wl,--gc-sections", "-o", str(root / "gate")]
            compiled = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            executed = subprocess.run([str(root / "gate")], capture_output=True, text=True, timeout=30)
            self.assertEqual(executed.returncode, 0, executed.stderr)
            self.assertIn("uniform_apis=11 cases=414 rejected=160 validation=PASS", executed.stdout)


if __name__ == "__main__":
    unittest.main()
