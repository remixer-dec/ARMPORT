#!/usr/bin/env python3
"""Validate retained Mproj campaign artifacts and every stable identity."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from armport.io import (
    IndexedJsonl,
    read_json,
    read_jsonl,
    sha256_file,
    stable_digest,
    write_json,
)
from armport.mproj_bridge import MprojCacheError


STREAMS = {
    "cases": "campaign_case_id",
    "observations": "evidence_id",
    "results": "campaign_result_id",
    "promotions": "promotion_id",
}


def _identity(record: dict[str, Any], field: str, path: Path) -> None:
    body = {key: value for key, value in record.items() if key != field}
    if record.get(field) != stable_digest(body):
        raise MprojCacheError(f"MPROJ_CAMPAIGN_VALIDATE: invalid {field} in {path}")


def _validate_directory(path: Path) -> dict[str, Any]:
    if not path.is_dir():
        raise MprojCacheError(f"MPROJ_CAMPAIGN_VALIDATE: missing directory {path}")
    parsed_json = 0
    parsed_jsonl = 0
    for item in sorted(path.glob("*.json")):
        read_json(item)
        parsed_json += 1
    for item in sorted(path.glob("*.jsonl")):
        tuple(read_jsonl(item))
        parsed_jsonl += 1

    report_path = path / "campaign-report.json"
    manifest_path = path / "artifact-manifest.json"
    completed_path = path / "completed-shard.json"
    report = read_json(report_path)
    manifest = read_json(manifest_path)
    completed = read_json(completed_path)
    _identity(report, "report_id", report_path)
    _identity(manifest, "artifact_manifest_id", manifest_path)
    _identity(completed, "completed_shard_id", completed_path)
    if (
        manifest.get("campaign_id") != report.get("campaign_id")
        or manifest.get("campaign_report_id") != report.get("report_id")
        or completed.get("campaign_id") != report.get("campaign_id")
        or completed.get("artifact_manifest_id")
        != manifest.get("artifact_manifest_id")
        or completed.get("artifact_manifest_sha256") != sha256_file(manifest_path)
        or completed.get("report_sha256") != sha256_file(report_path)
    ):
        raise MprojCacheError(
            f"MPROJ_CAMPAIGN_VALIDATE: cross-artifact identity mismatch in {path}"
        )

    record_count = 0
    for name, record_key in STREAMS.items():
        jsonl_path = path / f"{name}.jsonl"
        index_path = path / f"{name}.index.json"
        indexed = IndexedJsonl.open(
            jsonl_path,
            index_path=index_path,
            record_key=record_key,
            verify_content=True,
        )
        records = [indexed[ordinal] for ordinal in range(len(indexed))]
        for record in records:
            _identity(record, record_key, jsonl_path)
            if record.get("campaign_id") != report.get("campaign_id"):
                raise MprojCacheError(
                    f"MPROJ_CAMPAIGN_VALIDATE: stale {name} campaign in {path}"
                )
        declared = (manifest.get("artifacts") or {}).get(name) or {}
        if (
            declared.get("index_id") != indexed.index_id
            or declared.get("sha256") != sha256_file(jsonl_path)
            or int(declared.get("records", -1)) != len(records)
        ):
            raise MprojCacheError(
                f"MPROJ_CAMPAIGN_VALIDATE: manifest mismatch for {name} in {path}"
            )
        record_count += len(records)

    if "progress.json" in (manifest.get("artifacts") or {}):
        raise MprojCacheError(
            f"MPROJ_CAMPAIGN_VALIDATE: progress entered evidence manifest in {path}"
        )
    return {
        "path": str(path),
        "campaign_id": report["campaign_id"],
        "report_id": report["report_id"],
        "json_documents": parsed_json,
        "jsonl_documents": parsed_jsonl,
        "indexed_records": record_count,
    }


def _validate_merged_directory(path: Path) -> dict[str, Any]:
    report_path = path / "campaign-report.json"
    manifest_path = path / "artifact-manifest.json"
    jsonl_path = path / "promotions.jsonl"
    index_path = path / "promotions.index.json"
    report = read_json(report_path)
    manifest = read_json(manifest_path)
    _identity(report, "report_id", report_path)
    _identity(manifest, "artifact_manifest_id", manifest_path)
    indexed = IndexedJsonl.open(
        jsonl_path,
        index_path=index_path,
        record_key="promotion_id",
        verify_content=True,
    )
    records = [indexed[ordinal] for ordinal in range(len(indexed))]
    for record in records:
        _identity(record, "promotion_id", jsonl_path)
        if record.get("campaign_id") != report.get("campaign_id"):
            raise MprojCacheError(
                f"MPROJ_CAMPAIGN_VALIDATE: stale merged promotion in {path}"
            )
    if (
        manifest.get("campaign_id") != report.get("campaign_id")
        or manifest.get("campaign_report_id") != report.get("report_id")
        or manifest.get("promotions_index_id") != indexed.index_id
        or manifest.get("promotions_sha256") != sha256_file(jsonl_path)
        or int(manifest.get("promotions", -1)) != len(records)
        or report.get("promotion_ids_digest")
        != stable_digest([record["promotion_id"] for record in records])
    ):
        raise MprojCacheError(
            f"MPROJ_CAMPAIGN_VALIDATE: merged artifact mismatch in {path}"
        )
    return {
        "path": str(path),
        "campaign_id": report["campaign_id"],
        "report_id": report["report_id"],
        "json_documents": 3,
        "jsonl_documents": 1,
        "indexed_records": len(records),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("campaign", type=Path, nargs="+")
    parser.add_argument("--merged", type=Path, action="append", default=[])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    campaigns = [_validate_directory(path) for path in args.campaign]
    campaigns.extend(_validate_merged_directory(path) for path in args.merged)
    body = {
        "schema_version": 1,
        "status": "passed",
        "campaigns": campaigns,
        "campaign_directories": len(campaigns),
        "json_documents": sum(item["json_documents"] for item in campaigns),
        "jsonl_documents": sum(item["jsonl_documents"] for item in campaigns),
        "indexed_records": sum(item["indexed_records"] for item in campaigns),
    }
    write_json(args.output, {**body, "validation_id": stable_digest(body)})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
