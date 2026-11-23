from __future__ import annotations

import platform
import shutil
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError, ToolchainError
from armport.sr_marshal import generate_marshal_kit
from armport.sr_thunkgen import ThunkDataInputs, generate_thunk_kit
from armport.sr_boundary import load_boundary_ledger
from armport.sr_wide import (audit_w0_android, check_w0_boundary,
                             run_sr_w0_linux_gate)
from armport.products.mbexp_wide_fixture import W0_ENTRIES


LEDGER = Path("armport-workspace/configs/sr-boundary-ledger-v1.json")
ANDROID = Path("armport-workspace/runs/sr-w0-wide-gl-20261001-v1/android-v2/"
               "android-d4-full-v3/libraries")


class SrWideGlBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not LEDGER.is_file():
            raise unittest.SkipTest("accepted SR-D1 ledger is unavailable")
        cls.temporary = tempfile.TemporaryDirectory(prefix="sr-w0-")
        root = Path(cls.temporary.name)
        generate_thunk_kit(load_boundary_ledger(LEDGER), root / "d2", stub_mode=False,
                           data_inputs=ThunkDataInputs(bytes(1536), bytes(1536)))
        generate_marshal_kit(LEDGER, root / "d2", root / "d4")
        cls.kit = root / "d4"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def mutant(self, old: str, new: str) -> Path:
        root = Path(tempfile.mkdtemp(prefix="sr-w0-mutant-", dir=self.temporary.name))
        shutil.copytree(self.kit, root / "kit")
        source = root / "kit/libMBExpMobile_so/sr_thunks.c"
        text = source.read_text()
        self.assertIn(old, text)
        source.write_text(text.replace(old, new, 1))
        return root / "kit"

    def test_census_upload_entries_are_direct_and_untouched_after_the_call(self) -> None:
        report = check_w0_boundary(self.kit)
        self.assertEqual(tuple(report["imported"]), W0_ENTRIES)
        self.assertEqual(report["not_imported"], ["glTexSubImage2D", "glBufferSubData"])
        self.assertEqual(report["post_call_pointer_uses"], 0)

    def test_post_call_pointer_validation_fails_closed(self) -> None:
        call = "  sr_host_import_39(arg_0, arg_1, arg_2, arg_3);\n"
        kit = self.mutant(call, call + "  if (arg_2 != 0) f->status = SR_TRAP_WINDOW_RANGE;\n")
        with self.assertRaisesRegex(InputError, "SR_W0_THUNK: glBufferData validates"):
            check_w0_boundary(kit)

    def test_missing_pointer_conversion_fails_closed(self) -> None:
        kit = self.mutant(
            "  if (f->status || !sr_pixel_upload(f, guest_8, (int32_t)arg_3, (int32_t)arg_4, arg_6, arg_7, &arg_8)) return;",
            "  arg_8 = (void *)(uintptr_t)guest_8;",
        )
        with self.assertRaisesRegex(InputError, "does not validate unpack rows"):
            check_w0_boundary(kit)

    @unittest.skipUnless(platform.machine() == "aarch64" and shutil.which("gcc"),
                         "the Linux-flavor gate runs on native AArch64 with gcc")
    def test_got_hook_substitutes_wide_assets_through_generated_thunks(self) -> None:
        output = Path(self.temporary.name) / "gate"
        try:
            report = run_sr_w0_linux_gate(self.kit, output)
        except ToolchainError as exc:
            self.fail(str(exc))
        self.assertEqual(report["decision"], "PASS")
        self.assertEqual((report["cases"], report["patched_slots"], report["relro_slots"],
                          report["substituted"]), (9, 3, 3, 3))
        self.assertTrue(report["wide_above_4gib"] and report["wide_outside_window"])
        self.assertTrue(report["mbexp_bind_now"] and report["mbexp_relro"])
        self.assertEqual(report["android_check"], "audit_w0_android")


class SrWideAndroidAuditTests(unittest.TestCase):
    @unittest.skipUnless((ANDROID / "libMBExpMobile.so").is_file() and shutil.which("objdump"),
                         "the accepted NDK r23 D4 build is unavailable")
    def test_ndk_build_calls_each_upload_through_mbexp_got(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-w0-android-") as temporary:
            report = audit_w0_android(ANDROID, Path(temporary) / "audit.json")
        self.assertEqual((report["jump_slots"], report["plt_calls_through_own_got"]), (3, 3))

    def test_missing_android_libraries_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-w0-android-") as temporary:
            with self.assertRaisesRegex(InputError, "SR_W0_ANDROID"):
                audit_w0_android(Path(temporary), Path(temporary) / "audit.json")


if __name__ == "__main__":
    unittest.main()
