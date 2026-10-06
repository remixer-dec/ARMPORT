#!/usr/bin/env python3
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from armport.sr_hle import run_sr_hle_linux_gate


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the SR-D3 Linux HLE gate")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = run_sr_hle_linux_gate(args.output)
    print(f"decision={report['decision']} cases={report['cases']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
