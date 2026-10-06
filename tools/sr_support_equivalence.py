#!/usr/bin/env python3
"""Run the SR-C1 device-equivalence gate for a built guest support image.

Every exported shim is executed natively on the reference ARM32 device next to
the same-named symbol of the device's own libc.so, over deterministic seeded
trials generated on the device (a32_support_equivalence_v1).  Jobs use one
blocking wait each; job status is never polled.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from armport.errors import InputError
from armport.io import read_json
from armport.progress_reporting import ProgressReporter
from armport.sr_support import (
    SR_SUPPORT_FAMILY_NAMES,
    SR_SUPPORT_MIN_TRIALS,
    FAMILY_STACK_CHECK,
    SrSupportHttpClient,
    derive_support_requirements,
    encode_support_batch,
    equivalence_family_plan,
    locate_support_image_table,
    merge_support_results,
    support_equivalence_report,
    support_exports,
)


DEFAULT_SEED = 0x5352_4331_0000_0001  # "SRC1"
DEFAULT_PROGRESS_SERVER = "http://192.168.64.1:8765"


def _image(value: str) -> tuple[str, Path]:
    name, separator, path = value.partition(":")
    if not separator or not name or not path:
        raise argparse.ArgumentTypeError("expected NAME:PATH")
    return name, Path(path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--auth-token-env", default="ARMPORT_TOKEN")
    parser.add_argument("--boundary-ledger", type=Path, required=True)
    parser.add_argument("--image", action="append", type=_image, required=True,
                        metavar="NAME:PATH", help="product guest image named as in the ledger")
    parser.add_argument("--build-report", type=Path, required=True,
                        help="sr-c1-build-report.json of the image under test")
    parser.add_argument("--support-image", type=Path, required=True)
    parser.add_argument("-o", "--output-dir", type=Path, required=True)
    parser.add_argument("--cache", type=Path,
                        default=Path("armport-workspace/cache/sr-support-equivalence"))
    parser.add_argument("--cache-read-policy", choices=("reuse", "fresh"), default="fresh")
    parser.add_argument("--seed", type=lambda value: int(value, 0), default=DEFAULT_SEED)
    parser.add_argument("--trials", type=int, default=100_000)
    parser.add_argument("--stack-check-trials", type=int,
                        default=SR_SUPPORT_MIN_TRIALS[FAMILY_STACK_CHECK])
    parser.add_argument("--workers", type=int, default=1,
                        help="concurrent device jobs, bounded by the advertised limit")
    parser.add_argument("--progress-server",
                        default=os.environ.get("LOG_SERVER", DEFAULT_PROGRESS_SERVER))
    parser.add_argument("--remote-progress", action=argparse.BooleanOptionalAction, default=True)
    args = parser.parse_args()

    output = args.output_dir.resolve()
    if output.exists() and any(output.iterdir()):
        raise SystemExit(f"output namespace is not empty: {output}")
    token = os.environ.get(args.auth_token_env, "")
    reporter = ProgressReporter(script_name="sr-support-equivalence",
                                server=args.progress_server) if args.remote_progress else None

    def progress(phase: str, completed: int, total: int) -> None:
        if reporter is None:
            return
        value = 100.0 * completed / max(total, 1)
        try:
            reporter.report({"stage": "sr-c1-equivalence", "phase": phase, "progress": value,
                             "total_progress_all_tasks": value, "completed": completed,
                             "total": total, "cpus_active": 1, "cpus_total": 1})
        except Exception:
            pass

    try:
        ledger = read_json(args.boundary_ledger)
        requirements = derive_support_requirements(ledger, dict(args.image))
        build = read_json(args.build_report)
        image = args.support_image.read_bytes()
        image_sha256 = hashlib.sha256(image).hexdigest()
        if build.get("decision") != "PASS" or build.get("audit", {}).get("image_sha256") != image_sha256:
            raise InputError("SR_SUPPORT_EQUIVALENCE: the image is not the audited PASS build")
        if build.get("required_symbols") != list(requirements.symbols):
            raise InputError("SR_SUPPORT_EQUIVALENCE: build requirements differ from the ledger")
        exports = support_exports(args.support_image, requirements)
        table_rva, _ = locate_support_image_table(args.support_image)
        shards = equivalence_family_plan(
            requirements, seed=args.seed, trials=args.trials,
            stack_check_trials=args.stack_check_trials,
        )
        client = SrSupportHttpClient(args.endpoint, token, args.cache,
                                     cache_read_policy=args.cache_read_policy)
        limit = int(client.capabilities["limits"].get("max_concurrency", 1))
        workers = max(1, min(args.workers, limit, len(shards)))
        batches = [
            encode_support_batch(image, table_rva=table_rva, exports=exports, families=shard)
            for shard in shards
        ]
        labels = [
            f"sr-c1-{SR_SUPPORT_FAMILY_NAMES[shard[0].family]}-{index:04d}"
            for index, shard in enumerate(shards)
        ]
        progress("device", 0, len(batches))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(client.execute, batch, run_label=label)
                       for batch, label in zip(batches, labels)]
            outcomes = []
            for index, future in enumerate(futures, 1):
                outcomes.append(future.result())
                progress("device", index, len(futures))
        merged = merge_support_results([result for result, _, _ in outcomes])
        report = support_equivalence_report(
            merged, requirements=requirements, image_sha256=image_sha256,
            families=[request for shard in shards for request in shard],
        )
    except InputError as failure:
        print(f"sr-c1-equivalence=FAIL reason={failure}", file=sys.stderr)
        return 2
    report["seed"] = f"0x{args.seed:016x}"
    report["jobs"] = len(outcomes)
    report["cache_hits"] = sum(1 for _, hit, _ in outcomes if hit)
    output.mkdir(parents=True, exist_ok=True)
    (output / "sr-c1-equivalence-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8",
    )
    families = " ".join(
        f"{item['family']}={item['trials_run']}/{item['trials']}:{item['mismatches']}"
        for item in report["families"]
    )
    print(
        f"sr-c1-equivalence={report['decision']} jobs={report['jobs']} "
        f"cache_hits={report['cache_hits']} {families} "
        f"reasons={','.join(report['reasons']) or 'none'}"
    )
    return 0 if report["decision"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
