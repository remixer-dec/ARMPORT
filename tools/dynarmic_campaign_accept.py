#!/usr/bin/env python3
"""Accept a validated Dynarmic campaign into a new ledger artifact."""

from __future__ import annotations

import argparse
from pathlib import Path

from armport.dynarmic_campaign import (
    DynarmicCampaignResult,
    accept_dynarmic_campaign,
    validate_dynarmic_campaign_state,
)
from armport.io import read_json, write_json


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--backend", choices=("dynarmic_a32",), default="dynarmic_a32")
    parser.add_argument("--campaign-state", type=Path, required=True)
    parser.add_argument("--campaign-result", type=Path, required=True)
    parser.add_argument("--expect-state-identity", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = DynarmicCampaignResult.from_record(read_json(args.campaign_result))
    state = read_json(args.campaign_state)
    validate_dynarmic_campaign_state(state, result)
    if state["state_identity"] != args.expect_state_identity:
        parser.error("expected campaign state identity differs")
    if args.output.exists():
        parser.error("output namespace already exists")
    accepted = accept_dynarmic_campaign(
        result, expected_state_identity=args.expect_state_identity
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    write_json(args.output, accepted.as_record())
    print(f"accepted {len(accepted.source_instruction_keys)} exact source keys; backend=dynarmic_a32")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
