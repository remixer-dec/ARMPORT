#!/usr/bin/env python3
"""SR-C4 synthetic gate: fetch the device reference log and compare it.

  reference  GET /v1/sr-eh-reference once (a fresh native ARM32 run of the
             packaged fixture) and store the record
  compare    bind the reference to the audited fixture/fmodex digests and
             compare it with the linux-flavor translated run, record by record
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import urllib.request
from pathlib import Path

from armport.sr_c4_synthetic import compare_logs


def _reference(args: argparse.Namespace) -> int:
    token = os.environ.get(args.auth_token_env)
    if not token:
        print(f"missing bearer token in ${args.auth_token_env}", file=sys.stderr)
        return 2
    if args.output.exists():
        print(f"output exists: {args.output}", file=sys.stderr)
        return 2
    request = urllib.request.Request(
        args.endpoint.rstrip("/") + "/v1/sr-eh-reference",
        headers={"Authorization": f"Bearer {token}"}, method="GET",
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        body = response.read()
    record = json.loads(body)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(body)
    print(f"sr-c4-reference status={record.get('status')} "
          f"records={len(record.get('log_hex', '')) // 24} return={record.get('return_value')}")
    return 0 if record.get("status") == "OK" else 1


def _compare(args: argparse.Namespace) -> int:
    reference = json.loads(args.reference.read_text(encoding="utf-8"))
    translated = json.loads(args.translated.read_text(encoding="utf-8"))
    report = compare_logs(
        reference, translated,
        fixture_sha256=hashlib.sha256(args.fixture.read_bytes()).hexdigest(),
        fmodex_sha256=hashlib.sha256(args.fmodex.read_bytes()).hexdigest(),
    )
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"sr-c4-synthetic={report['decision']} records={report['records']} "
          f"failed={','.join(report['failed_checks']) or 'none'}")
    return 0 if report["decision"] == "PASS" else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    reference = commands.add_parser("reference")
    reference.add_argument("--endpoint", required=True)
    reference.add_argument("--auth-token-env", default="ARMPORT_TOKEN")
    reference.add_argument("-o", "--output", type=Path, required=True)
    compare = commands.add_parser("compare")
    compare.add_argument("--reference", type=Path, required=True)
    compare.add_argument("--translated", type=Path, required=True)
    compare.add_argument("--fixture", type=Path, required=True)
    compare.add_argument("--fmodex", type=Path, required=True)
    compare.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args()
    return _reference(args) if args.command == "reference" else _compare(args)


if __name__ == "__main__":
    raise SystemExit(main())
