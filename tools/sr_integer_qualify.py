#!/usr/bin/env python3
"""Run the predeclared SR-A5 integer canary or full qualification campaign."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from armport.progress_reporting import ProgressReporter
from armport.sr_qualify_int import run_integer_qualification


DEFAULT_PROGRESS_SERVER = "http://192.168.172.208:8765"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--auth-token-env", default="ARMPORT_TOKEN")
    parser.add_argument("--census", type=Path, action="append", required=True)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--phase", choices=("canary", "campaign"), required=True)
    parser.add_argument(
        "--cache-read-policy",
        choices=("reuse", "fresh"),
        default="reuse",
        help="reuse identity-valid records or require fresh device execution",
    )
    parser.add_argument(
        "--progress-server",
        default=os.environ.get("LOG_SERVER", DEFAULT_PROGRESS_SERVER),
        help="best-effort remote progress base URL",
    )
    args = parser.parse_args()
    token = os.environ.get(args.auth_token_env)
    if not token:
        parser.error(f"missing {args.auth_token_env}")
    reporter = ProgressReporter(
        script_name="sr-integer-qualify",
        server=args.progress_server,
    )
    report = run_integer_qualification(
        endpoint=args.endpoint,
        token=token,
        censuses=args.census,
        cache_dir=args.cache,
        output_dir=args.output_dir,
        phase=args.phase,
        cache_read_policy=args.cache_read_policy,
        progress_callback=reporter.report,
    )
    exact = report["exact_pc"]
    print(
        f"sr-a5-{args.phase}={report['decision']} "
        f"exact_pc={exact['accepted_numerator']}/{report['planned_exact_pc']} "
        f"instances={report['instances']}/{report['planned_instances']} "
        f"shards={report['executed_shards']}/{report['planned_shards']} "
        f"cache_hits={report['cache']['hits']} mismatches={report['mismatch_records']}"
    )
    return 0 if report["decision"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
