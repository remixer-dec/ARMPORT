#!/usr/bin/env python3
"""Run the census-wide SR decode consensus gate (decoder vs objdump vs Capstone)."""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

import capstone

from armport.errors import InputError, ToolchainError
from armport.progress_reporting import ProgressReporter
from armport.sr_decode_gate import run_decode_gate
from armport.sr_decode_gnu import OBJDUMP
from armport.sr_static_stage_cache import StaticStageCache


def _tool_inputs():
    executable = shutil.which(OBJDUMP)
    if executable is None:
        raise ToolchainError(f"SR_DECODE_GNU_MISSING: {OBJDUMP}")
    capstone_root = Path(capstone.__file__).resolve().parent
    capstone_library = Path(capstone._cs._name)
    if not capstone_library.is_absolute():
        # System Capstone often loads via a soname rather than an absolute path.
        for line in Path("/proc/self/maps").read_text().splitlines():
            fields = line.split(maxsplit=5)
            if len(fields) == 6 and fields[5].startswith("/"):
                path = Path(fields[5])
                if path.name == capstone_library.name or path.name.startswith(capstone_library.name + "."):
                    capstone_library = path
                    break
    if not capstone_library.is_absolute() or not capstone_library.is_file():
        raise InputError("SR_DECODE_GATE: cannot bind the loaded Capstone library")
    return {"objdump": Path(executable).resolve(), "capstone/native": capstone_library.resolve(),
            **{f"capstone/{path.relative_to(capstone_root)}": path
               for path in capstone_root.rglob("*.py")}}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--census", type=Path, action="append", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--cache-root", type=Path)
    args = parser.parse_args()
    reporter = ProgressReporter(script_name="sr-decode-gate")
    reporter.report(stage="decode-gate", phase="Compare census encodings with objdump", progress=0)
    try:
        cache, summary = None, None
        if args.cache_root is not None:
            cache = StaticStageCache(
                stage="decode-gate", parameters={"censuses": [path.name for path in args.census]},
                inputs={**_tool_inputs(), **{f"census/{i}": path
                                             for i, path in enumerate(args.census)}},
                script=Path(__file__).resolve(), cache_root=args.cache_root,
                files=("decode-consensus.jsonl.gz", "decode-consensus-summary.json"),
                summary="decode-consensus-summary.json", decision="PASS",
            )
            summary = cache.restore(args.output_dir)
        hit = summary is not None
        if not hit:
            summary = run_decode_gate(
                args.census, args.output_dir,
                progress=lambda completed, total: reporter.report_work(
                    phase="Check consensus across decoders and templates", completed=completed,
                    total=total, unit="instances", stage="decode-gate"),
            )
        if cache is not None:
            publication = None if hit else cache.publish(args.output_dir)
            cache.report(reporter, hit=hit, publication=publication)
    except (InputError, ToolchainError, OSError) as failure:
        print(f"sr-decode-gate=FAIL reason={failure}", file=sys.stderr)
        return 2
    counts = summary["status_counts"]
    print(
        f"sr-decode-gate={summary['decision']} instances={summary['instances']} "
        f"distinct={summary['distinct_encodings']} "
        + " ".join(f"{key}={value}" for key, value in counts.items())
    )
    return 0 if summary["decision"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
