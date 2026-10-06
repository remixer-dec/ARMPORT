#!/usr/bin/env python3
"""Read-only byte determinism gate for two fresh SR-F1 publications."""

import argparse
from pathlib import Path

from armport.sr_ledger import compare_sr_publications


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    args = parser.parse_args()
    report = compare_sr_publications(args.first, args.second)
    print(f"sr-f1-determinism={report['decision']} libraries={report['libraries']} "
          f"exact_pcs={report['accepted_exact_pcs']}/{report['denominator_exact_pcs']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
