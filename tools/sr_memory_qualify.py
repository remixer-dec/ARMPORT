#!/usr/bin/env python3
"""Run the predeclared SR-A6 memory/system canary or campaign."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from armport.progress_reporting import ProgressReporter
from armport.sr_qualify_mem import run_memory_qualification


DEFAULT_PROGRESS_SERVER = "http://192.168.64.1:8765"


def _image(value: str) -> tuple[str, Path]:
    library, separator, path = value.partition("=")
    if not separator or not library or not path:
        raise argparse.ArgumentTypeError("image must be LIBRARY=PATH")
    return library, Path(path)


def _link_base(value: str) -> tuple[str, int]:
    library, separator, address = value.partition("=")
    if not separator or not library or not address:
        raise argparse.ArgumentTypeError("link base must be LIBRARY=ADDRESS")
    return library, int(address, 0)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--auth-token-env", default="ARMPORT_TOKEN")
    parser.add_argument("--census", type=Path, action="append", required=True)
    parser.add_argument("--baseline-census", type=Path, action="append",
                        help="retain qualification IDs and seeds from an accepted census")
    parser.add_argument("--image", type=_image, action="append", required=True)
    parser.add_argument(
        "--link-base", type=_link_base, action="append", default=[], metavar="LIB=ADDR",
        help="host-side relocation of a census library's link addresses, e.g. libUnrealEngine3.so=0x10000000",
    )
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--phase", choices=("canary", "campaign"), required=True)
    parser.add_argument(
        "--cache-read-policy", choices=("reuse", "fresh", "cache-only"), default="reuse",
    )
    parser.add_argument("--range-optimizer", dest="range_optimizer", choices=("v1", "v2"))
    parser.add_argument("--peephole", dest='range_optimizer', choices=('v1', 'v2'), help=argparse.SUPPRESS)
    parser.add_argument(
        "--workers", type=int,
        help="concurrent isolated oracle children (default: advertised maximum)",
    )
    parser.add_argument(
        "--progress-server", default=os.environ.get("LOG_SERVER", DEFAULT_PROGRESS_SERVER),
        help="best-effort remote progress base URL",
    )
    args = parser.parse_args()
    token = os.environ.get(args.auth_token_env)
    if not token:
        parser.error(f"missing {args.auth_token_env}")
    images = dict(args.image)
    if len(images) != len(args.image):
        parser.error("duplicate --image library")
    reporter = ProgressReporter(script_name="sr-memory-qualify", server=args.progress_server)
    report = run_memory_qualification(
        endpoint=args.endpoint, token=token, censuses=args.census, images=images,
        cache_dir=args.cache, output_dir=args.output_dir, phase=args.phase,
        cache_read_policy=args.cache_read_policy, range_optimizer_version=args.range_optimizer,
        progress_callback=reporter.report,
        workers=args.workers,
        link_address_bias=dict(args.link_base),
        baseline_censuses=args.baseline_census,
    )
    exact = report["exact_pc"]
    range_optimizer = report.get("peephole")
    b4 = (
        f" b4_exact={range_optimizer['rewritten']['exact_pcs']}/"
        f"{range_optimizer['exact_pc_denominator']}"
        if range_optimizer is not None else ""
    )
    print(
        f"sr-a6-{args.phase}={report['decision']} "
        f"exact_pc={exact['accepted_numerator']}/{report['planned_exact_pc']} "
        f"instances={report['instances']}/{report['planned_instances']} "
        f"shards={report['executed_shards']}/{report['planned_shards']} "
        f"hle_exact_pc={report['hle_native_exact_pc']} "
        f"cache_hits={report['cache']['hits']} mismatches={report['mismatch_records']}"
        f"{b4}"
    )
    return 0 if report["decision"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
