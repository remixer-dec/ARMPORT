"""What a pool's worker processes do before their first task."""

from __future__ import annotations

import ctypes
import os
import signal

_PR_SET_PDEATHSIG = 1


def exit_with_parent() -> None:
    """Have Linux end this worker as soon as the process that started it is gone.

    A killed run otherwise leaves its workers behind, each holding its memory
    and finishing work that nobody collects.

    Not for ``multiprocessing.Pool``: it starts replacement workers from a
    thread, and the end of that thread already counts as the parent's death.
    """

    ctypes.CDLL(None, use_errno=True).prctl(_PR_SET_PDEATHSIG, signal.SIGKILL)
    if os.getppid() == 1:
        os._exit(1)
