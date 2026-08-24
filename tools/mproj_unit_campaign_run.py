#!/usr/bin/env python3
"""Run, gate, replay, merge, and verify one admitted unit cohort."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from armport.io import read_json, read_jsonl, sha256_file, stable_digest, write_json
from armport.mproj_bridge import MprojCacheError
from armport.mproj_emulator import unicorn_backend_manifest
from armport.mproj_unit_campaign import MPROJ_UNIT_CAMPAIGN_VERSION
from armport.mproj_verification_ir import (
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
    mproj_verification_unit_manifest,
    measure_mproj_verification_unit_exact_pc_gate,
)


ARTIFACTS = (
    "executions.jsonl.gz",
    "errors.jsonl",
    "witnesses.jsonl",
    "mutation-proofs.jsonl",
    "evidence.jsonl",
    "report.json",
)
MERGED_ARTIFACTS = tuple(name for name in ARTIFACTS if name != "executions.jsonl.gz")


def _valid_report(
    path: Path,
    *,
    units: Path | None = None,
    backend_id: str | None = None,
) -> bool:
    if not path.is_file():
        return False
    report = read_json(path)
    report_id = report.get("report_id")
    if report_id is None:
        return False
    body = {key: value for key, value in report.items() if key != "report_id"}
    if (
        report_id != stable_digest(body)
        or report.get("campaign_version") != MPROJ_UNIT_CAMPAIGN_VERSION
        or (backend_id is not None and report.get("backend_id") != backend_id)
    ):
        return False
    if units is not None:
        manifest = mproj_verification_unit_manifest(
            MprojVerificationUnit.from_record(record)
            for record in read_jsonl(units)
        )
        if report.get("unit_manifest_id") != manifest["manifest_id"]:
            return False
    return True


def _complete_shard(path: Path, *, units: Path, backend_id: str) -> bool:
    return all((path / name).is_file() for name in ARTIFACTS) and _valid_report(
        path / "report.json", units=units, backend_id=backend_id
    )


def _files_equal(first: Path, second: Path) -> bool:
    if first.stat().st_size != second.stat().st_size:
        return False
    with first.open("rb") as left, second.open("rb") as right:
        while True:
            left_chunk = left.read(1024 * 1024)
            right_chunk = right.read(1024 * 1024)
            if left_chunk != right_chunk:
                return False
            if not left_chunk:
                return True


def _exact_pc_gate(
    *,
    units: Path,
    evidence: Path,
) -> dict[str, int | float]:
    return measure_mproj_verification_unit_exact_pc_gate(
        units=(
            MprojVerificationUnit.from_record(record)
            for record in read_jsonl(units)
        ),
        evidence=(
            MprojVerificationUnitEvidence.from_record(record)
            for record in read_jsonl(evidence)
        ),
    )


def _run_command(command: list[str], *, log: Path, stderr: Path) -> None:
    environment = dict(os.environ)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    with log.open("wb") as stdout_handle, stderr.open("wb") as stderr_handle:
        completed = subprocess.run(
            command,
            env=environment,
            stdout=stdout_handle,
            stderr=stderr_handle,
            check=False,
        )
    if completed.returncode:
        raise MprojCacheError(
            f"MPROJ_UNIT_CAMPAIGN_RUN: worker exited with status {completed.returncode}"
        )


def _execute_shard(
    *,
    tools_root: Path,
    source: Path,
    cache: Path,
    runtime: Path,
    materialized: Path,
    phase_root: Path,
    shard_index: int,
    reverse: bool,
    backend_id: str,
) -> tuple[int, bool]:
    shard_name = f"shard-{shard_index:02d}"
    output = phase_root / shard_name
    shard_input = materialized / shard_name
    shard_units = shard_input / "units.jsonl.gz"
    if _complete_shard(output, units=shard_units, backend_id=backend_id):
        return shard_index, True
    output.mkdir(parents=True, exist_ok=True)
    command = [
        sys.executable,
        str(tools_root / "mproj_unit_execute.py"),
        str(source),
        str(cache),
        str(shard_units),
        str(shard_input / "anchors.jsonl.gz"),
        "--runtime",
        str(runtime),
        "--executions",
        str(output / "executions.jsonl.gz"),
        "--errors",
        str(output / "errors.jsonl"),
        "--witnesses",
        str(output / "witnesses.jsonl"),
        "--mutation-proofs",
        str(output / "mutation-proofs.jsonl"),
        "--evidence",
        str(output / "evidence.jsonl"),
        "--report",
        str(output / "report.json"),
    ]
    if reverse:
        command.append("--reverse")
    _run_command(
        command,
        log=output / "runner.log",
        stderr=output / "runner.stderr",
    )
    if not _complete_shard(output, units=shard_units, backend_id=backend_id):
        raise MprojCacheError(
            f"MPROJ_UNIT_CAMPAIGN_RUN: {shard_name} did not publish complete artifacts"
        )
    return shard_index, False


def _run_phase(
    *,
    phase: str,
    shard_indices: list[int],
    workers: int,
    arguments: dict[str, Any],
) -> None:
    phase_root = arguments["output"] / phase
    worker_arguments = {
        key: value for key, value in arguments.items() if key != "output"
    }
    if workers == 1:
        for index in shard_indices:
            _, resumed = _execute_shard(
                **worker_arguments,
                phase_root=phase_root,
                shard_index=index,
                reverse=phase == "reverse",
            )
            label = "resumed" if resumed else "completed"
            print(f"{phase} shard {index}: {label}", flush=True)
        return
    with ThreadPoolExecutor(max_workers=workers) as executor:
        pending = {
            executor.submit(
                _execute_shard,
                **worker_arguments,
                phase_root=phase_root,
                shard_index=index,
                reverse=phase == "reverse",
            ): index
            for index in shard_indices
        }
        for future in as_completed(pending):
            index, resumed = future.result()
            label = "resumed" if resumed else "completed"
            print(f"{phase} shard {index}: {label}", flush=True)


def _merge_phase(
    *,
    tools_root: Path,
    source: Path,
    cache: Path,
    runtime: Path,
    units: Path,
    phase_root: Path,
    shard_count: int,
) -> Path:
    merged = phase_root / "merged"
    merged.mkdir(parents=True, exist_ok=True)
    command = [
        sys.executable,
        str(tools_root / "mproj_unit_campaign_merge.py"),
        str(source),
        str(cache),
        str(units),
        "--runtime",
        str(runtime),
    ]
    for index in range(shard_count):
        shard = phase_root / f"shard-{index:02d}"
        command.extend(("--witnesses", str(shard / "witnesses.jsonl")))
        command.extend(
            ("--mutation-proofs", str(shard / "mutation-proofs.jsonl"))
        )
        command.extend(("--execution-errors", str(shard / "errors.jsonl")))
    command.extend(
        (
            "--evidence",
            str(merged / "evidence.jsonl"),
            "--merged-witnesses",
            str(merged / "witnesses.jsonl"),
            "--merged-mutation-proofs",
            str(merged / "mutation-proofs.jsonl"),
            "--merged-execution-errors",
            str(merged / "errors.jsonl"),
            "--report",
            str(merged / "report.json"),
        )
    )
    _run_command(command, log=merged / "runner.log", stderr=merged / "runner.stderr")
    return merged


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("cache", type=Path)
    parser.add_argument("units", type=Path, help="statically admitted cohort")
    parser.add_argument("anchors", type=Path)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--shard-count", type=int, required=True)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--minimum-forward-percent", type=float, default=97.0)
    parser.add_argument("--prior-accepted-units", type=Path)
    parser.add_argument("--prior-accepted-evidence", type=Path)
    parser.add_argument("--accept-output", type=Path)
    parser.add_argument("--library")
    parser.add_argument("--library-key")
    parser.add_argument("--denominator", type=int)
    parser.add_argument(
        "--other-library",
        nargs=3,
        action="append",
        default=[],
        metavar=("KEY", "EXACT", "DENOMINATOR"),
    )
    args = parser.parse_args()
    if args.shard_count <= 0 or args.workers <= 0:
        parser.error("shard count and workers must be positive")
    if not 0 < args.minimum_forward_percent <= 100:
        parser.error("minimum forward percent must be in (0, 100]")
    acceptance_values = (
        args.prior_accepted_units,
        args.prior_accepted_evidence,
        args.accept_output,
        args.library,
        args.library_key,
        args.denominator,
    )
    if any(value is not None for value in acceptance_values) and not all(
        value is not None for value in acceptance_values
    ):
        parser.error("acceptance options must be supplied together")

    tools_root = Path(__file__).resolve().parent
    args.output.mkdir(parents=True, exist_ok=True)
    materialized = args.output / "inputs"
    materialized_manifest = materialized / "manifest.json"
    if not materialized_manifest.is_file():
        _run_command(
            [
                sys.executable,
                str(tools_root / "mproj_unit_shard_materialize.py"),
                str(args.units),
                str(args.anchors),
                "--shard-count",
                str(args.shard_count),
                "--output",
                str(materialized),
            ],
            log=args.output / "materialize.log",
            stderr=args.output / "materialize.stderr",
        )
    manifest = read_json(materialized_manifest)
    manifest_body = {
        key: value for key, value in manifest.items() if key != "manifest_id"
    }
    if (
        manifest.get("manifest_id") != stable_digest(manifest_body)
        or manifest.get("source_units_sha256") != sha256_file(args.units)
        or manifest.get("source_anchors_sha256") != sha256_file(args.anchors)
        or int(manifest.get("shard_count", 0)) != args.shard_count
    ):
        raise MprojCacheError(
            "MPROJ_UNIT_CAMPAIGN_RUN: materialized inputs are stale"
        )

    common = {
        "tools_root": tools_root,
        "source": args.source,
        "cache": args.cache,
        "runtime": args.runtime,
        "materialized": materialized,
        "output": args.output,
        "backend_id": str(unicorn_backend_manifest()["backend_id"]),
    }
    _run_phase(
        phase="forward",
        shard_indices=list(range(args.shard_count)),
        workers=args.workers,
        arguments=common,
    )
    forward_root = args.output / "forward"
    forward_merged = _merge_phase(
        tools_root=tools_root,
        source=args.source,
        cache=args.cache,
        runtime=args.runtime,
        units=args.units,
        phase_root=forward_root,
        shard_count=args.shard_count,
    )
    gate = _exact_pc_gate(
        units=args.units,
        evidence=forward_merged / "evidence.jsonl",
    )
    print(
        "forward exact-PC gate: "
        f"{gate['promoted_exact_pcs']}/{gate['exact_pcs']} "
        f"({gate['forward_percent']:.6f}%)",
        flush=True,
    )
    if float(gate["forward_percent"]) < args.minimum_forward_percent:
        raise MprojCacheError("MPROJ_UNIT_CAMPAIGN_RUN: forward gate failed")

    _run_phase(
        phase="reverse",
        shard_indices=list(reversed(range(args.shard_count))),
        workers=args.workers,
        arguments=common,
    )
    reverse_root = args.output / "reverse"
    for index in range(args.shard_count):
        forward = forward_root / f"shard-{index:02d}"
        reverse = reverse_root / f"shard-{index:02d}"
        for name in ARTIFACTS:
            if not _files_equal(forward / name, reverse / name):
                raise MprojCacheError(
                    f"MPROJ_UNIT_CAMPAIGN_RUN: reverse differs at shard {index} {name}"
                )

    reverse_merged = _merge_phase(
        tools_root=tools_root,
        source=args.source,
        cache=args.cache,
        runtime=args.runtime,
        units=args.units,
        phase_root=reverse_root,
        shard_count=args.shard_count,
    )
    for name in MERGED_ARTIFACTS:
        if not _files_equal(forward_merged / name, reverse_merged / name):
            raise MprojCacheError(
                f"MPROJ_UNIT_CAMPAIGN_RUN: merged reverse differs at {name}"
            )

    state = {
        "schema_version": 1,
        "status": "passed",
        "shard_count": args.shard_count,
        "workers": args.workers,
        "minimum_forward_percent": args.minimum_forward_percent,
        **gate,
        "reverse_artifacts_byte_identical": True,
        "merged_artifacts_byte_identical": True,
    }
    write_json(args.output / "campaign-state.json", state)
    print("reverse and merged artifacts: byte-identical", flush=True)
    if args.accept_output is not None:
        acceptance_command = [
            sys.executable,
            str(tools_root / "mproj_unit_campaign_accept.py"),
            str(args.prior_accepted_units),
            str(args.prior_accepted_evidence),
            str(args.units),
            str(forward_merged / "evidence.jsonl"),
            "--campaign-state",
            str(args.output / "campaign-state.json"),
            "--library",
            str(args.library),
            "--library-key",
            str(args.library_key),
            "--denominator",
            str(args.denominator),
            "--output",
            str(args.accept_output),
        ]
        for key, exact, denominator in args.other_library:
            acceptance_command.extend(
                ("--other-library", key, exact, denominator)
            )
        _run_command(
            acceptance_command,
            log=args.output / "accept.log",
            stderr=args.output / "accept.stderr",
        )
        print(f"accepted ledger: {args.accept_output}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
