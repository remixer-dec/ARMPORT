#!/usr/bin/env python3
"""Run the SR-C2 comparison against Android's real ARM32 loader."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

from armport.errors import InputError
from armport.sr_loader import (
    SR_LOADER_IMAGE_NAMES,
    SrLoaderHttpClient,
    compare_loader_result,
    encode_loader_request,
    expected_loader_output_bytes,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--auth-token-env", default="ARMPORT_TOKEN")
    parser.add_argument("--product-dir", type=Path, required=True)
    parser.add_argument("--prelinked-dir", type=Path, required=True)
    parser.add_argument("-o", "--output-dir", type=Path, required=True)
    args = parser.parse_args()
    output = args.output_dir.resolve()
    if output.exists() and any(output.iterdir()):
        raise SystemExit(f"output namespace is not empty: {output}")
    images = {
        name: (args.product_dir / name).resolve()
        for name in SR_LOADER_IMAGE_NAMES
    }
    try:
        expected_output_bytes = expected_loader_output_bytes(args.prelinked_dir.resolve())
        batch = encode_loader_request(images)
        result = SrLoaderHttpClient(
            args.endpoint, os.environ.get(args.auth_token_env, ""),
        ).execute(batch, run_label="sr-c2-loader-gate")
        report = compare_loader_result(
            result, product_images=images, prelinked_dir=args.prelinked_dir.resolve(),
        )
    except (InputError, OSError) as failure:
        print(f"sr-c2-loader=FAIL reason={failure}", file=sys.stderr)
        return 2
    report["request_artifact_identity"] = hashlib.sha256(batch).hexdigest()
    report["result_artifact_identity"] = hashlib.sha256(result.raw).hexdigest()
    report["expected_output_bytes"] = expected_output_bytes
    output.mkdir(parents=True, exist_ok=True)
    (output / "sr-c2-loader-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8",
    )
    images_summary = " ".join(
        f"{item['library']}={item['relocations']}:{item['constructor_writes']}"
        for item in report["images"]
    )
    print(
        f"sr-c2-loader={report['decision']} relocations={report.get('relocations', 0)} "
        f"constructor_writes={report.get('constructor_writes', 0)} {images_summary} "
        f"reasons={','.join(report['reasons']) or 'none'}"
    )
    return 0 if report["decision"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
