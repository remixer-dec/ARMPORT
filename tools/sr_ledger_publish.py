#!/usr/bin/env python3
"""SR-F1 publication with fresh local structural revalidation (no device run)."""

from __future__ import annotations

import argparse
from pathlib import Path

from armport.io import read_json
from armport.sr_ledger import publish_sr_ledger, read_ledger_libraries
from armport.sr_ledger_d import DCampaign


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path, help="a9 plus libraries: name/source/packets/census/image_base/ownership/structural/emitted")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    config = read_json(args.config)
    base = args.config.resolve().parent

    def path(value: str) -> Path:
        return (base / value).resolve()

    libraries = read_ledger_libraries(args.config)
    declared = config.get("d_campaign")
    campaign = DCampaign(**{field: path(declared[field]) for field in ("plan", "run", "replay")}) if declared else None
    report = publish_sr_ledger(a9=path(config["a9"]), libraries=libraries, output=args.output, d_campaign=campaign)
    for name, summary in sorted(report["libraries"].items()):
        print(f"sr-f1=PASS library={name} accepted={summary['accepted_exact_pcs']}/"
              f"{summary['denominator_exact_pcs']} "
              + " ".join(f"{tier}={value}" for tier, value in summary["tiers"].items()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
