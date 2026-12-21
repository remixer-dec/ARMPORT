#!/usr/bin/env python3
"""Run the unittest suite without printing one line per passing test."""

from __future__ import annotations

import argparse
import contextlib
import os
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = PROJECT_ROOT / "src"
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))


def main(arguments: list[str] | None = None) -> int:
    # The container's /tmp is small; keep test scratch in the workspace.
    if "TMPDIR" not in os.environ:
        temporary = PROJECT_ROOT / "armport-workspace" / "tmp"
        temporary.mkdir(parents=True, exist_ok=True)
        os.environ["TMPDIR"] = str(temporary)
        tempfile.tempdir = None
    parser = argparse.ArgumentParser(description="Run unit tests with a compact summary")
    parser.add_argument("--start-directory", default="tests")
    parser.add_argument("--pattern", default="test*.py")
    args = parser.parse_args(arguments)

    start = Path(args.start_directory)
    if not start.is_absolute():
        start = PROJECT_ROOT / start
    suite = unittest.defaultTestLoader.discover(
        str(start), pattern=args.pattern, top_level_dir=str(PROJECT_ROOT)
    )
    result = unittest.TestResult()
    # A real file: process-pool workers need a stream with a descriptor.
    with (tempfile.TemporaryFile("w+") as captured, contextlib.redirect_stdout(captured),
          contextlib.redirect_stderr(captured)):
        suite.run(result)

    failed = [test for test, _ in (*result.failures, *result.errors)]
    failed.extend(result.unexpectedSuccesses)
    passed = (
        result.testsRun
        - len(failed)
        - len(result.skipped)
        - len(result.expectedFailures)
    )
    print(f"{passed}/{result.testsRun} passed")
    if failed:
        print("Failed tests:")
        for test in failed:
            print(f"- {test.id()}")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
