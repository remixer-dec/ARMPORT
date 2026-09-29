#!/usr/bin/env python3
"""Run the SR-A4 qualification orchestrator over the frozen SR-A3 pilot."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from armport.sr_qualify import run_sr_a4_pilot


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--auth-token-env", default="ARMPORT_TOKEN")
    parser.add_argument("--census", type=Path, required=True)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    token = os.environ.get(args.auth_token_env)
    if not token:
        parser.error(f"missing {args.auth_token_env}")

    report = run_sr_a4_pilot(
        endpoint=args.endpoint,
        token=token,
        census=args.census,
        cache_dir=args.cache,
        output_dir=args.output_dir,
    )
    exact = report["exact_pc"]
    print(
        f"sr-a4-pilot={report['decision']} forms={report['forms']} "
        f"instances={report['instances']} exact_pc={exact['accepted_numerator']}/"
        f"{exact['accepted_denominator']} traps={report['status_counts'].get('trap', 0)} "
        f"deterministic={str(report['deterministic_ledger_replay']).lower()} "
        f"cache_hits={report['cache']['hits']}"
    )
    return 0 if report["decision"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
