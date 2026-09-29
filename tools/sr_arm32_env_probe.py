#!/usr/bin/env python3
"""Collect SR-0.1 evidence from the authenticated ARM32 worker probe."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from armport.io import write_json
from armport.sr_env import validate_arm32_evidence


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--auth-token-env", default="ARMPORT_TOKEN")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    parsed = urlsplit(args.endpoint)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.netloc
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        parser.error("--endpoint must be an explicit HTTP(S) URL without credentials")
    token = os.environ.get(args.auth_token_env)
    if not token:
        parser.error(f"authentication token environment is missing: {args.auth_token_env}")
    request = Request(
        args.endpoint.rstrip("/") + "/v1/sr-environment",
        headers={"Accept": "application/json", "Authorization": f"Bearer {token}"},
        method="GET",
    )
    try:
        with urlopen(request, timeout=15) as response:
            payload = response.read(16 * 1024 + 1)
    except (HTTPError, URLError, TimeoutError, OSError) as error:
        raise RuntimeError("ARM32 worker environment probe is unavailable") from error
    if len(payload) > 16 * 1024:
        raise RuntimeError("ARM32 worker environment probe response is oversized")
    try:
        report = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RuntimeError("ARM32 worker environment probe response is invalid") from error
    if not isinstance(report, dict):
        raise RuntimeError("ARM32 worker environment probe response is not an object")

    validate_arm32_evidence(report)
    write_json(args.output, report)
    range_record = report["device_reproducible_range"]
    samples = ",".join(
        f"0x{item['start']:x}:{item['errno']}"
        for item in range_record["unmappable_region_samples"]
    ) or "none"
    print(
        f"sr-arm32 status={report['status']} cpu={report['cpu_part']} "
        f"fpscr=recorded range={range_record['status']} "
        f"mode={range_record['mapping_mode']} "
        f"checked={range_record['regions_checked']} "
        f"unmappable={range_record['unmappable_region_count']} "
        f"reservation_errno={range_record['reservation_errno']} "
        f"samples={samples}"
    )
    return 0 if report["status"] == "ready" else 1


if __name__ == "__main__":
    raise SystemExit(main())
