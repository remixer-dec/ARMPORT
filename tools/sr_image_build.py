#!/usr/bin/env python3
"""Plan or build SR-C2 fixed-address guest images and boundary objects."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from armport.progress_reporting import ProgressReporter
from armport.sr_image import (
    SrGuestImageSpec,
    run_sr_image,
)


DEFAULT_PROGRESS_SERVER = "http://192.168.64.1:8765"


def _image(value: str) -> SrGuestImageSpec:
    parts = value.split(":", 2)
    if len(parts) != 3:
        raise argparse.ArgumentTypeError("expected NAME:SOURCE:BASE")
    try:
        base = int(parts[2], 0)
    except ValueError as failure:
        raise argparse.ArgumentTypeError("image base is invalid") from failure
    return SrGuestImageSpec(parts[0], Path(parts[1]), base)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", action="append", type=_image, required=True)
    parser.add_argument("--boundary-ledger", type=Path)
    parser.add_argument("-o", "--output-dir", type=Path, required=True)
    parser.add_argument(
        "--progress-server", default=os.environ.get("LOG_SERVER", DEFAULT_PROGRESS_SERVER),
    )
    parser.add_argument(
        "--remote-progress", action=argparse.BooleanOptionalAction, default=True,
    )
    args = parser.parse_args()
    if args.output_dir.exists() and any(args.output_dir.iterdir()):
        raise SystemExit(f"output namespace is not empty: {args.output_dir}")
    args.output_dir.mkdir(parents=True, exist_ok=True)
    reporter = ProgressReporter(
        script_name="sr-image-build", server=args.progress_server,
    ) if args.remote_progress else None

    result = run_sr_image(
        args.image,
        args.output_dir,
        boundary_ledger=args.boundary_ledger,
        progress_callback=None if reporter is None else reporter.report,
    )
    if not result["prelinked"]:
        plan = result["plan"]
        print(
            f"sr-c2={result['decision']} images={plan['images']} "
            f"relocations={plan['relocations']} "
            f"required_symbols={plan['required_boundary_symbols']}"
        )
        return 0
    built = result["build"]
    print(
        f"sr-c2={result['decision']} images={len(built['images'])} "
        f"boundary_objects={built['boundary_objects']['objects']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
