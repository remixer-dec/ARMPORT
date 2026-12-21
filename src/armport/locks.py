"""Host-local advisory locks for artifacts on mounts without working flock."""

from __future__ import annotations

import fcntl
import hashlib
import os
import tempfile
import weakref
from functools import lru_cache
from pathlib import Path
from typing import BinaryIO, TextIO

from .errors import InputError

# flock belongs to the open file description, which a fork shares: a child
# forked while a handle is open (a pool replacing a worker from its own
# thread) would keep the lock after the parent releases it.
_OPEN_HANDLES: weakref.WeakSet = weakref.WeakSet()


def _close_inherited_handles() -> None:
    for handle in list(_OPEN_HANDLES):
        handle.close()


os.register_at_fork(after_in_child=_close_inherited_handles)


@lru_cache
def validate_lock_directory(directory: Path) -> None:
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=directory) as first, open(first.name, "rb+") as second:
            fcntl.flock(first, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                fcntl.flock(second, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return
    except OSError as error:
        raise InputError(f"ARMPORT_LOCK_DIR: cannot use {directory}: {error.strerror}") from error
    raise InputError(f"ARMPORT_LOCK_DIR: exclusive locks do not conflict in {directory}")


def lock_file(path: Path, *, directory: Path | None = None) -> Path:
    directory = (directory or Path(os.environ.get("ARMPORT_LOCK_DIR", "/dev/shm/armport-locks"))).resolve()
    validate_lock_directory(directory)
    # The digest preserves distinct keys for arbitrarily long absolute paths.
    key = hashlib.sha256(os.fsencode(path.resolve())).hexdigest()
    return directory / f"{key}.lock"


def acquire_lock(
    path: Path, *, blocking: bool = True, binary: bool = False, shared: bool = False
) -> BinaryIO | TextIO:
    handle = open(lock_file(path), "a+b" if binary else "a+", opener=_lock_opener)
    _OPEN_HANDLES.add(handle)
    try:
        mode = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
        fcntl.flock(handle, mode | (0 if blocking else fcntl.LOCK_NB))
        return handle
    except BaseException:
        handle.close()
        raise


def _lock_opener(path: str, flags: int) -> int:
    return os.open(path, flags | os.O_NOFOLLOW, 0o600)


def process_start(pid: object) -> int | None:
    """Read Linux process identity in clock ticks, excluding dead processes."""
    if type(pid) is not int or pid <= 0:
        return None
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        return None if fields[0] == "Z" else int(fields[19])
    except (OSError, IndexError, ValueError):
        return None
