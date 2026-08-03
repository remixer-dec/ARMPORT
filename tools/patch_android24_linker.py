#!/usr/bin/env python3
"""Apply the bounded API-24 Bionic/QEMU personality sandbox workaround."""

from __future__ import annotations

import argparse
import os
import tempfile
from pathlib import Path

# API-24 Bionic aborts if personality(-1) is denied. The container seccomp
# policy denies that host syscall, so branch to the existing success epilogue.
PATCH_OFFSET = 0x3B2CA
EXPECTED = bytes.fromhex("1ad0")
REPLACEMENT = bytes.fromhex("07e0")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    arguments = parser.parse_args()

    image = bytearray(arguments.source.read_bytes())
    actual = bytes(image[PATCH_OFFSET : PATCH_OFFSET + len(EXPECTED)])
    if actual != EXPECTED:
        raise SystemExit(
            f"unexpected linker bytes at {PATCH_OFFSET:#x}: {actual.hex()}"
        )
    image[PATCH_OFFSET : PATCH_OFFSET + len(REPLACEMENT)] = REPLACEMENT
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{arguments.output.name}.",
        suffix=".partial",
        dir=arguments.output.parent,
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(image)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, arguments.source.stat().st_mode)
        os.replace(temporary, arguments.output)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
