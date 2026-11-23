"""Filesystem fixtures shared by SR tests under unittest and pytest."""

import os
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from armport.errors import InputError
from armport.locks import validate_lock_directory


def ample_disk(_path):
    return SimpleNamespace(free=32 * 1024**3)


def isolate_locks(test):
    for parent in (Path("/dev/shm"), Path(tempfile.gettempdir())):
        try:
            directory = tempfile.TemporaryDirectory(
                prefix="sr-tests-locks-", dir=parent
            )
        except OSError:
            continue
        try:
            validate_lock_directory(Path(directory.name))
        except InputError:
            directory.cleanup()
            continue
        test.addCleanup(directory.cleanup)
        test.enterContext(patch.dict(os.environ, {"ARMPORT_LOCK_DIR": directory.name}))
        return
    test.skipTest("SR tests require a filesystem with working advisory locks")
