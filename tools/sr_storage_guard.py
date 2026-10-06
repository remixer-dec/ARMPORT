#!/usr/bin/env python3
"""Run a campaign with bounded disk headroom; preserve interrupted artifacts."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import signal
import subprocess
import time

from armport.io import write_json


MIB = 1024 * 1024


def storage_ready(free: int, reserve: int, budget: int = 0) -> bool:
    return free >= reserve + budget


def stop_group(process: subprocess.Popen) -> None:
    """Stop all local writers, not just the campaign's parent process."""
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass
    # A terminated parent may have surviving assembler/compiler children.
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


def run_guarded(command: list[str], *, path: Path, output: Path,
                reserve_mib: int, budget_mib: int) -> int:
    if not command or reserve_mib <= 0 or budget_mib < 0:
        raise ValueError("command, positive reserve, and nonnegative budget required")
    path = path.resolve(strict=True)
    if output.exists():
        raise ValueError("storage-guard namespace already exists")
    # Diagnostics and task temporaries must reside on the guarded filesystem.
    if output.parent.resolve(strict=True).stat().st_dev != path.stat().st_dev:
        raise ValueError("storage-guard output is on another filesystem")
    free = shutil.disk_usage(path).free
    reserve, budget = reserve_mib * MIB, budget_mib * MIB
    if not storage_ready(free, reserve, budget):
        print(f"sr-storage=REFUSED free_mib={free // MIB} "
              f"reserve_mib={reserve_mib} budget_mib={budget_mib}", flush=True)
        return 75
    output.mkdir()
    temporary = output / "temporary"
    temporary.mkdir()
    environment = dict(os.environ, TMPDIR=str(temporary.resolve()))
    started = time.monotonic()
    minimum_free = free
    reason, result = "COMPLETE", 1
    process = None
    previous_sigterm = signal.getsignal(signal.SIGTERM)

    def interrupted(signum, frame):
        raise InterruptedError("storage guard interrupted")

    signal.signal(signal.SIGTERM, interrupted)
    try:
        process = subprocess.Popen(command, env=environment, start_new_session=True)
        while True:
            free = shutil.disk_usage(path).free
            minimum_free = min(minimum_free, free)
            if not storage_ready(free, reserve):
                reason, result = "STORAGE_RESERVE", 75
                stop_group(process)
                break
            result = process.poll()
            if result is not None:
                reason = "COMPLETE" if result == 0 else "CHILD_FAILED"
                break
            time.sleep(1)
    except BaseException:
        reason, result = "INTERRUPTED", 130
        if process is not None:
            stop_group(process)
        raise
    finally:
        signal.signal(signal.SIGTERM, previous_sigterm)
        # Small reserved-space diagnostic only; caches/partial outputs stay intact.
        write_json(output / "storage-summary.json", {
            "reason": reason, "exit_code": result,
            "minimum_free_mib": minimum_free // MIB,
            "reserve_mib": reserve_mib, "budget_mib": budget_mib,
            "elapsed_seconds": round(time.monotonic() - started, 3),
        })
        print(f"sr-storage={reason} minimum_free_mib={minimum_free // MIB} "
              f"reserve_mib={reserve_mib} exit={result}", flush=True)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--path", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--reserve-mib", type=int, default=512)
    parser.add_argument("--budget-mib", type=int, required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    return run_guarded(command, path=args.path, output=args.output,
                       reserve_mib=args.reserve_mib, budget_mib=args.budget_mib)


if __name__ == "__main__":
    raise SystemExit(main())
