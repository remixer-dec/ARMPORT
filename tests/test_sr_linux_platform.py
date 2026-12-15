from __future__ import annotations

import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.sr_linux_build import BUILD_SCRIPT, PLATFORM_SOURCES, audit_linux_elf
from armport.sr_product import (linux_host_libraries, load_product_profile,
                                render_android_product_config, render_linux_product_config)

NATIVE_GCC = platform.machine() == "aarch64" and shutil.which("gcc") is not None


class SrLinuxPlatformTests(unittest.TestCase):
    @unittest.skipUnless(NATIVE_GCC, "native ARM64 compiler required")
    def test_platform_backend_contracts(self) -> None:
        sources = ("sr_platform_ndk.c", "sr_platform_jni.c", "sr_platform_egl.c",
                   "sr_platform_diag.c", "sr_platform_libc.c", "tests/platform_linux_tests.c")
        with tempfile.TemporaryDirectory(prefix="sr-linux-platform-") as temporary:
            binary = Path(temporary) / "platform-tests"
            compiled = subprocess.run(
                ["gcc", "-std=c11", "-D_GNU_SOURCE", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-pthread", "-I", str(PLATFORM_SOURCES),
                 *(str(PLATFORM_SOURCES / source) for source in sources), "-o", str(binary)],
                capture_output=True, text=True)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            checked = subprocess.run([str(binary)], capture_output=True, text=True, timeout=60)
            self.assertEqual(checked.returncode, 0, checked.stderr[-2000:])
            self.assertIn("SR Linux platform contract gate PASS", checked.stdout)

    def test_linux_product_config_maps_host_libraries(self) -> None:
        profile = load_product_profile()
        config = render_linux_product_config(profile)
        self.assertIn("sr_link_owner libfmodex.so fmod libfmodex_so '' '-lm -ldl' 1 0 1", config)
        self.assertIn("'-lm -ldl -lEGL -lGLESv2' 0 1 0", config)
        self.assertNotIn("-landroid", config)
        self.assertNotIn("-llog", config)
        # The Android renderer is unchanged by the shared body.
        self.assertIn("'-lm -llog -ldl -landroid -lEGL -lGLESv2'", render_android_product_config(profile))
        with self.assertRaises(InputError):
            linux_host_libraries(["m", "OpenSLES"])

    def test_build_script_rejects_launcher_hosted_kits(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-linux-kit-") as temporary:
            root = Path(temporary)
            kit, staged = root / "kit", root / "platform"
            kit.mkdir()
            staged.mkdir()
            for name in ("native-integration.json", "manifest.json", "launcher-integration.json"):
                (kit / name).write_text("{}")
            for name in ("sr_platform.h", "exports.txt", "egl-wraps.txt",
                         "sr_translation_layout_gnu.ld"):
                (staged / name).write_text("")
            (root / "product.conf").write_text("")
            result = subprocess.run(["sh", str(BUILD_SCRIPT), str(kit), str(staged),
                                     str(root / "out"), str(root / "product.conf")],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("SR_LINUX_KIT_UNSUPPORTED: launcher-integration.json", result.stderr)
            self.assertFalse((root / "out").exists())

    @unittest.skipUnless(NATIVE_GCC, "native ARM64 compiler required")
    def test_elf_gate_floor_and_device_dependencies(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-linux-gate-") as temporary:
            root = Path(temporary)
            (root / "a.c").write_text('#include <stdio.h>\nint f(void){return puts("x");}\n')
            (root / "libdep.c").write_text("int g(void){return 1;}\n")
            subprocess.run(["gcc", "-shared", "-fPIC", str(root / "libdep.c"), "-o",
                            str(root / "libdep.so")], check=True)
            subprocess.run(["gcc", "-shared", "-fPIC", str(root / "a.c"), "-o", str(root / "liba.so")],
                           check=True)
            subprocess.run(["gcc", "-shared", "-fPIC", str(root / "a.c"), "-L", str(root),
                            "-Wl,--no-as-needed", "-ldep", "-o", str(root / "libb.so")], check=True)
            passing = audit_linux_elf(root / "liba.so", glibc_floor=(99, 99))
            self.assertEqual(passing["decision"], "PASS", passing)
            # puts@GLIBC_2.17 is the aarch64 baseline; a lower floor must reject it.
            floor = audit_linux_elf(root / "liba.so", glibc_floor=(2, 16))
            self.assertEqual(floor["reason_counts"], {"GLIBC_ABOVE_FLOOR": 1})
            unshipped = audit_linux_elf(root / "libb.so", glibc_floor=(99, 99))
            self.assertEqual(unshipped["reason_counts"], {"NEEDED_NOT_ON_DEVICE": 1})
            shipped = audit_linux_elf(root / "libb.so", shipped=["libdep.so"], glibc_floor=(99, 99))
            self.assertEqual(shipped["decision"], "PASS")


if __name__ == "__main__":
    unittest.main()
