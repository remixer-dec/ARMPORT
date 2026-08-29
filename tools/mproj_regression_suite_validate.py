#!/usr/bin/env python3
"""Validate a Mproj accepted-ledger regression suite."""

from __future__ import annotations

import argparse
from pathlib import Path

from armport.mproj_regression_corpus import validate_mproj_regression_suite


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    suite = validate_mproj_regression_suite(args.manifest)
    print(
        f"regression suite valid: {len(suite.cohorts)} cohorts, "
        f"{suite.units} units, {suite.anchors} cohort anchors, "
        f"{suite.exact_pcs} exact PCs; gate 100%"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
