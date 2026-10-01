from __future__ import annotations

import importlib.util
import io
import os
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from armport.errors import InputError
from armport.sr_product import render_android_product_config
from tests.test_sr_product import product


_TOOL = Path(__file__).resolve().parents[1] / "tools" / "sr_module_android_build.py"
_SPEC = importlib.util.spec_from_file_location("sr_module_android_build_tool", _TOOL)
if _SPEC is None or _SPEC.loader is None:  # pragma: no cover - import contract
    raise RuntimeError("cannot load SR-C5 remote-build tool")
_MODULE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MODULE)


class SrModuleAndroidBuildTests(unittest.TestCase):
    def test_retrieval_accepts_supplied_three_library_set_and_rejects_extra(self) -> None:
        payload = io.BytesIO()
        names = {"libclient.so", "libmiddle.so", "libengine.so"}
        with tarfile.open(fileobj=payload, mode="w") as archive:
            for name in sorted(names):
                entry = tarfile.TarInfo("libraries/" + name)
                entry.size = 3
                archive.addfile(entry, io.BytesIO(b"ELF"))
        class Remote:
            def run(self, script):
                return payload.getvalue()
        with tempfile.TemporaryDirectory(prefix="sr-remote-retrieve-") as temporary:
            root = Path(temporary)
            _MODULE._retrieve_build(Remote(), "/remote", root / "good", names)
            self.assertEqual({p.name for p in (root / "good/libraries").iterdir()}, names)
            with self.assertRaisesRegex(InputError, "library set differs"):
                _MODULE._retrieve_build(Remote(), "/remote", root / "bad", names - {"libmiddle.so"})

    def test_android_shell_consumes_profile_with_three_renamed_owners(self) -> None:
        # Command-recording tools exercise shell plumbing, not an NDK build.
        with tempfile.TemporaryDirectory(prefix="sr-android-shell-") as temporary:
            root = Path(temporary)
            ndk = root / "ndk"
            tools = ndk / "toolchains/llvm/prebuilt/linux-aarch64/bin"
            tools.mkdir(parents=True)
            (ndk / "source.properties").write_text("Pkg.Revision = 23.0.7599858\n")
            clang = tools / "aarch64-linux-android24-clang"
            clang.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$SR_TEST_COMMAND_LOG"\n'
                             'destination=\nprevious=\nfor argument do\n'
                             '  if [ "$previous" = -o ]; then destination=$argument; fi\n'
                             '  previous=$argument\ndone\n[ -n "$destination" ] || exit 2\n: > "$destination"\n')
            archiver = tools / "llvm-ar"
            archiver.write_text('#!/bin/sh\nshift\n: > "$1"\n')
            clang.chmod(0o755)
            archiver.chmod(0o755)
            kit = root / "kit with spaces"
            kit.mkdir()
            (kit / "product-build.conf").write_text(render_android_product_config(product()))
            log = root / "commands.txt"
            runner = Path("native/sr_module/build-android.sh").resolve()
            result = subprocess.run(["sh", str(runner), str(kit), str(ndk), str(root / "out")],
                                    env={**os.environ, "SR_TEST_COMMAND_LOG": str(log)}, capture_output=True, text=True, check=True)
            self.assertIn("libraries=3", result.stdout)
            self.assertEqual({p.name for p in (root / "out/libraries").iterdir()},
                             {v["name"] for v in product()["libraries"]})
            links = [v for v in log.read_text().splitlines() if "-shared " in v]
            self.assertEqual(len(links), 3)
            self.assertIn("-l:libmiddle.so", links[-1])
            self.assertIn("-l:libengine.so", links[-1])
            self.assertIn("sr_client_text_end", links[-1])
            self.assertNotIn("libMBExpMobile", log.read_text())

    def test_audit_progress_occupies_final_ten_percent(self) -> None:
        class Reporter:
            def __init__(self) -> None:
                self.events: list[dict[str, object]] = []

            def report(self, event: dict[str, object]) -> None:
                self.events.append(event)

        reporter = Reporter()
        for value in (-10.0, 50.0, 110.0):
            _MODULE._report_audit_progress(reporter, {
                "stage": "sr-c5-android-audit",
                "progress": value,
            })
        self.assertEqual(
            [event["total_progress_all_tasks"] for event in reporter.events],
            [90.0, 95.0, 100.0],
        )

    def test_incomplete_link_kit_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-c5-remote-") as temporary:
            with self.assertRaisesRegex(InputError, "link kit is incomplete"):
                _MODULE._link_kit_tar(Path(temporary))

    def test_complete_link_kit_is_packaged_with_relative_names(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-c5-remote-") as temporary:
            kit = Path(temporary)
            (kit / "libraries").mkdir()
            (kit / "runtime").mkdir()
            (kit / "build-android.sh").write_text("#!/bin/sh\n", encoding="utf-8")
            (kit / "manifest.json").write_text("{}\n", encoding="utf-8")
            (kit / "libraries" / "translated.o").write_bytes(b"object")
            payload = _MODULE._link_kit_tar(kit)
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r") as archive:
            names = set(archive.getnames())
        self.assertIn("build-android.sh", names)
        self.assertIn("manifest.json", names)
        self.assertIn("libraries/translated.o", names)
        self.assertTrue(all(not name.startswith("/") for name in names))

    def test_missing_ssh_key_fails_before_remote_access(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-c5-remote-") as temporary:
            key = Path(temporary) / "missing-key"
            with self.assertRaisesRegex(InputError, "SSH key is unavailable"):
                _MODULE.Remote("worker.invalid", 2222, key)

    def test_remote_link_failure_reports_error_after_ssh_banner(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-c5-remote-") as temporary:
            key = Path(temporary) / "key"
            key.touch()
            remote = _MODULE.Remote("worker.invalid", 2222, key)
            completed = subprocess.CompletedProcess(
                [], 1, stdout=b"", stderr=(
                    b" Welcome. This is a temporary dropbear server.\n"
                    b" See /workspace/android-mod-starter/BUILD_.md for commands.\n"
                    b"clang: warning: unrelated warning\n"
                    b"ld.lld: error: undefined symbol: acos\n"
                ),
            )
            with patch.object(_MODULE.subprocess, "run", return_value=completed):
                with self.assertRaisesRegex(InputError, "ld.lld: error: undefined symbol: acos"):
                    remote.run("link")

    def test_remote_non_link_failure_keeps_meaningful_transport_diagnostic(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-c5-remote-") as temporary:
            key = Path(temporary) / "key"
            key.touch()
            remote = _MODULE.Remote("worker.invalid", 2222, key)
            completed = subprocess.CompletedProcess(
                [], 255, stdout=b"", stderr=b"ssh: connection refused\n",
            )
            with patch.object(_MODULE.subprocess, "run", return_value=completed):
                with self.assertRaisesRegex(InputError, "ssh: connection refused"):
                    remote.run("link")


if __name__ == "__main__":
    unittest.main()
