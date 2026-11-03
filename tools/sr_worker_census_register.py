#!/usr/bin/env python3
"""Admit every survey census on the qualifying worker before A5-A8 run.

Workers since 2026-11-02 register accepted census classes at runtime, so a new
library needs no APK rebuild. Censuses bound by the installed APK (the
cache-identity products) are only checked. An older worker fails here, naming
the binding it lacks, instead of failing inside a campaign.
"""
from __future__ import annotations

import argparse
import os
import time
from pathlib import Path

from armport.errors import InputError
from armport.io import read_jsonl, write_json
from armport.sr_qualify import SrOracleHttpClient, census_bindings_for
from armport.sr_qualify_int import INTEGER_BINDINGS


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--auth-token-env", default="ARMPORT_TOKEN")
    parser.add_argument("--census", type=Path, action="append", required=True)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("-o", "--output", type=Path, required=True)
    parser.add_argument("--wait-seconds", type=int, default=24 * 3600,
                        help="poll a worker without runtime registration this long for its upgrade")
    args = parser.parse_args()
    token = os.environ.get(args.auth_token_env)
    if not token:
        parser.error(f"missing {args.auth_token_env}")
    bindings = census_bindings_for(args.census, INTEGER_BINDINGS)
    rows, failure = [], None
    for census in args.census:
        library = _census_library(census)
        binding = bindings[library]
        deadline = time.monotonic() + args.wait_seconds
        while True:
            try:
                client = SrOracleHttpClient(args.endpoint, token, args.cache, census_binding=binding)
                admitted = binding.to_record() in client.capabilities.get("census_bindings", [])
            except InputError as error:
                admitted, failure = False, str(error)
                # HTTP 404 on the registration route: the installed worker predates it.
                if "census-bindings failed with HTTP 404" in failure and time.monotonic() < deadline:
                    print(f"waiting for worker upgrade: {library} needs runtime census registration; "
                          "install the worker APK built on the remote builder "
                          "(/workspace/armport-android-remote-worker/src/app/build/outputs/apk/debug/app-debug.apk)",
                          flush=True)
                    time.sleep(60)
                    continue
                # A worker restarting (install, reboot) drops connections briefly.
                if "transport failed" in failure and time.monotonic() < deadline:
                    print(f"worker unreachable, retrying: {failure}", flush=True)
                    time.sleep(15)
                    continue
            break
        rows.append({"library": library, "census_identity": binding.census_identity,
                     "accepted_pc_count": binding.accepted_pc_count, "admitted": admitted})
        print(f"census-binding library={library} pcs={binding.accepted_pc_count} "
              f"admitted={'yes' if admitted else 'NO'}", flush=True)
        if not admitted:
            break
    decision = "PASS" if len(rows) == len(args.census) and all(r["admitted"] for r in rows) else "FAIL"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    write_json(args.output, {"schema": "sr_worker_census_bindings_v1", "decision": decision,
                             "bindings": rows, "failure": failure})
    print(f"sr-worker-census decision={decision} admitted={sum(r['admitted'] for r in rows)}/{len(args.census)}")
    return 0 if decision == "PASS" else 1


def _census_library(census: Path) -> str:
    first = next(read_jsonl(census), None)
    if not isinstance(first, dict) or not isinstance(first.get("library"), str):
        raise InputError(f"SR_WORKER_CENSUS: census names no library: {census}")
    return first["library"]


if __name__ == "__main__":
    raise SystemExit(main())
