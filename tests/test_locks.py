from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from armport.errors import InputError
from armport.locks import acquire_lock, validate_lock_directory


def lock_root():
    # Like the default ARMPORT_LOCK_DIR: TMPDIR may be a shared mount where
    # advisory locks do not conflict.
    return tempfile.TemporaryDirectory(prefix="armport-lock-tests-", dir="/dev/shm")


class LockTests(unittest.TestCase):
    def test_shared_lock_directory_excludes_another_process(self) -> None:
        probe = """
import sys
from pathlib import Path
from armport.locks import acquire_lock

try:
    with acquire_lock(Path(sys.argv[1]), blocking=False):
        print("acquired")
except BlockingIOError:
    print("contended")
"""
        with lock_root() as temporary:
            root = Path(temporary)
            target = root / "artifact"
            pythonpath = str(Path(__file__).resolve().parents[1] / "src")
            with patch.dict(os.environ, {"ARMPORT_LOCK_DIR": str(root / "locks")}):
                def child():
                    return subprocess.run(
                        [sys.executable, "-c", probe, str(target)], check=True,
                        capture_output=True, text=True, timeout=10,
                        env={**os.environ, "PYTHONPATH": pythonpath},
                    ).stdout.strip()

                with acquire_lock(target):
                    self.assertEqual(child(), "contended")
                self.assertEqual(child(), "acquired")

    def test_forked_child_does_not_keep_a_released_lock(self) -> None:
        with lock_root() as temporary:
            root = Path(temporary)
            target = root / "artifact"
            with patch.dict(os.environ, {"ARMPORT_LOCK_DIR": str(root / "locks")}):
                read, write = os.pipe()
                ready_read, ready_write = os.pipe()
                with acquire_lock(target):
                    child = os.fork()
                    if child == 0:
                        os.close(write)
                        os.write(ready_write, b"1")
                        os.read(read, 1)
                        os._exit(0)
                    os.read(ready_read, 1)
                for descriptor in (read, ready_read, ready_write):
                    os.close(descriptor)
                try:
                    with acquire_lock(target, blocking=False):
                        pass
                finally:
                    os.close(write)
                    os.waitpid(child, 0)

    def test_directory_self_check_rejects_non_conflicting_flock(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            with patch("armport.locks.fcntl.flock"):
                with self.assertRaisesRegex(InputError, "exclusive locks do not conflict"):
                    validate_lock_directory(directory)
