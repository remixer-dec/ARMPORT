#!/usr/bin/env python3
"""Build and run the F0/D-A microbenchmarks (native/sr_bench), informational only.

Runs on this AArch64 host by default. ``--compiler`` selects another
compiler, e.g. the NDK's aarch64-linux-android24-clang for a phone binary
(``--build-only``). The kernels time the NZCV rebuild with and without FlagM,
NEON float runs with per-op and per-run FPCR toggles, and the old and new
dispatch hit paths. Results are never qualification evidence.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / 'native' / 'sr_bench'


def build(output: Path, compiler: str = 'gcc') -> Path:
    subprocess.run([compiler, '-O2', '-o', str(output), str(ROOT / 'sr_microbench.c'),
                    str(ROOT / 'sr_microbench.S')], check=True)
    return output


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', default='gcc')
    parser.add_argument('--build-only', type=Path, help='write the binary here and stop')
    args = parser.parse_args(argv)
    if args.build_only:
        build(args.build_only, args.compiler)
        return 0
    with tempfile.TemporaryDirectory() as temporary:
        binary = build(Path(temporary) / 'sr_microbench', args.compiler)
        return subprocess.run([str(binary)], check=False).returncode


if __name__ == '__main__':
    sys.exit(main())
