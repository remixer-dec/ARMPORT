#!/usr/bin/env python3
"""Build and run the SR-A6 host exclusive-pattern stress gate."""

from __future__ import annotations

import argparse
import subprocess
import tempfile
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--operations", type=int, default=100_000_000)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--compiler", default="gcc")
    args = parser.parse_args()
    if args.operations < 100_000_000:
        parser.error("--operations must be at least 100000000 for the SR-A6 gate")
    if args.threads <= 0 or args.operations % (2 * args.threads):
        parser.error("operations must divide evenly across CAS and lock workers")
    root = Path(__file__).resolve().parents[1]
    source = root / "native/sr_exclusive_stress/sr_exclusive_stress.c"
    with tempfile.TemporaryDirectory(prefix="sr-a6-exclusive-") as temporary:
        executable = Path(temporary) / "stress"
        subprocess.run(
            [args.compiler, "-O3", "-std=c11", "-Wall", "-Wextra", "-Werror",
             "-pthread", str(source), "-o", str(executable)],
            check=True,
        )
        completed = subprocess.run(
            [str(executable), str(args.operations), str(args.threads)], check=False,
            text=True, capture_output=True,
        )
    print(completed.stdout.strip() or "sr-a6-exclusive-stress=FAIL no-output")
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
