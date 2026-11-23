"""Pixel packing construction and independent native write/ABI fixtures."""
import copy
import platform
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from armport.errors import InputError
from armport.sr_boundary import PROTOTYPES, Prototype, generate_prototype_proof
from armport.sr_thunkgen import _assembly, _direct_c, _pixel_readback_contract
from tests.sr_boundary_fixtures import import_ledger


class SrGlPixelReadbackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="sr-pixel-imports-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.ledger = import_ledger(Path(cls.temporary.name), ["glReadPixels"])
        cls.entries = [e for e in cls.ledger["entries"] if e["kind"] == "import"]

    def test_header_proof_and_write_contract_for_both_validation_paths(self):
        self.assertEqual(len(self.entries), 1)
        self.assertIn("= &glReadPixels;", generate_prototype_proof(self.ledger))
        for fast in (False, True):
            source = _direct_c("fixture.so", self.entries, fast_validation=fast)
            self.assertIn("sr_pixel_readback_write(f, guest_6", source)
            self.assertNotIn("sr_guest_pointer_checked(f, guest_6", source)
            self.assertIn("sr_fast_writable(f, " if fast else "sr_rt_window_writable(", source)
            self.assertNotIn("__asm__(\"glGetError\")", source)

    def test_signature_and_direction_near_misses_fail_before_emission(self):
        entry = self.entries[0]
        for field, value in (("prototype_header", "GLES3/gl3.h"), ("errno", "guest_errno"),
                             ("boundary_class", "HLE_NATIVE"), ("return_class", "int32"),
                             ("prototype", "guessed declaration")):
            with self.subTest(field=field), self.assertRaisesRegex(InputError, "SR_D2_PIXEL_CONTRACT"):
                _direct_c("fixture.so", [{**entry, field: value}])
        changed = copy.deepcopy(entry)
        changed["parameters"][-1]["class"] = "gptr(in,prototype_object)"
        with self.assertRaisesRegex(InputError, "SR_D2_PIXEL_CONTRACT"):
            _direct_c("fixture.so", [changed])
        near = Prototype("GLES2/gl2.h", "void", PROTOTYPES["glReadPixels"].parameters[:-1] +
                         (("const void *", "p6"),))
        with patch("armport.sr_thunkgen.PROTOTYPES", {**PROTOTYPES, "glReadPixels": near}):
            with self.assertRaisesRegex(InputError, "SR_D2_PIXEL_CONTRACT"):
                _direct_c("fixture.so", [entry])
        self.assertIsNone(_pixel_readback_contract({"symbol": "unknown_readback_extension"}))

    @unittest.skipUnless(platform.machine() == "aarch64", "native AArch64 execution")
    def test_native_pixel_writes_layouts_errors_permissions_and_guest_pcs(self):
        with tempfile.TemporaryDirectory(prefix="sr-pixel-execute-") as temporary:
            root = Path(temporary)
            for prefix, fast in (("base", False), ("fast", True)):
                source = _direct_c(prefix, self.entries, fast_validation=fast)
                source = source.replace("sr_hostcall_", f"sr_{prefix}_").replace(
                    "sr_thunk_importer_name", f"sr_{prefix}_importer_name")
                (root / f"{prefix}.c").write_text(source)
                bridge = _assembly(self.entries, stub_mode=False).replace(
                    "sr_thunk_", f"sr_{prefix}_bridge_").replace("sr_hostcall_", f"sr_{prefix}_")
                (root / f"{prefix}.S").write_text(bridge)
            fixture = Path("native/sr_thunk/tests")
            command = ["gcc", "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror",
                       "-ffunction-sections", "-fdata-sections", "-Inative/sr_runtime",
                       *(str(root / name) for name in ("base.c", "fast.c", "base.S", "fast.S")),
                       str(fixture / "gles_scalar_invoke.S"), str(fixture / "gles_pixel_readback.c"),
                       "-Wl,--gc-sections", "-o", str(root / "gate")]
            compiled = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            executed = subprocess.run([str(root / "gate")], capture_output=True, text=True, timeout=30)
            self.assertEqual(executed.returncode, 0, executed.stderr)
            self.assertIn("validation=PASS", executed.stdout)
            print(executed.stdout.strip())


if __name__ == "__main__":
    unittest.main()
