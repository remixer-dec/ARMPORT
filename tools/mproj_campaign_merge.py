#!/usr/bin/env python3
"""Merge disjoint, identity-validated Mproj E3 promotion shards."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from armport.io import read_json, read_jsonl, stable_digest, write_indexed_jsonl, write_json
from armport.mproj_campaign import merge_mproj_differential_campaigns


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("shard", type=Path, nargs="+")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()

    shards = tuple(
        (
            read_json(path / "campaign-report.json"),
            read_jsonl(path / "promotions.jsonl"),
        )
        for path in args.shard
    )
    campaign = merge_mproj_differential_campaigns(shards)
    output = args.output_dir
    output.mkdir(parents=True, exist_ok=True)
    index = write_indexed_jsonl(
        output / "promotions.jsonl",
        campaign.promotions,
        index_path=output / "promotions.index.json",
        record_key="promotion_id",
    )
    write_json(output / "campaign-report.json", campaign.report)
    manifest_body = {
        "schema_version": 1,
        "campaign_id": campaign.report["campaign_id"],
        "campaign_report_id": campaign.report["report_id"],
        "shard_campaign_ids": campaign.report["shard_campaign_ids"],
        "promotions_index_id": index["index_id"],
        "promotions_sha256": index["source"]["sha256"],
        "promotions": len(campaign.promotions),
    }
    write_json(
        output / "artifact-manifest.json",
        {**manifest_body, "artifact_manifest_id": stable_digest(manifest_body)},
    )
    print(
        json.dumps(
            {
                "campaign_id": campaign.report["campaign_id"],
                "shards": campaign.report["shard_campaigns"],
                "selected_fragment_records": campaign.report[
                    "selected_fragment_records"
                ],
                "e3_fragment_records": campaign.report["e3_fragment_records"],
                "promotion_reason_counts": campaign.report[
                    "promotion_reason_counts"
                ],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
