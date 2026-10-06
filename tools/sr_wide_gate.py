#!/usr/bin/env python3
"""Run the SR-W0 wide-GL-boundary checks against a D4 kit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from armport.errors import ArmportError
from armport.sr_wide import audit_w0_android, check_w0_boundary, run_sr_w0_linux_gate
from armport.sr_product import load_product_profile


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check")
    check.add_argument("--kit", type=Path, required=True)
    gate = commands.add_parser("linux-gate")
    gate.add_argument("--kit", type=Path, required=True)
    gate.add_argument("--output", type=Path, required=True)
    gate.add_argument("--compiler", type=Path)
    android = commands.add_parser("android-audit")
    android.add_argument("--libraries", type=Path, required=True)
    android.add_argument("--report", type=Path, required=True)
    android.add_argument("--plan", type=Path, help="validated import census for any product")
    android.add_argument("--product-profile", type=Path, help="optional expected product/GL scope")
    args = parser.parse_args()
    try:
        if args.command == "check":
            result = check_w0_boundary(args.kit)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0
        if args.command == "android-audit":
            result = audit_w0_android(args.libraries, args.report, plan_path=args.plan,
                                     product=load_product_profile(args.product_profile) if args.product_profile else None)
            print(f"decision={result['decision']} jump_slots={result['jump_slots']} "
                  f"plt_calls={result['plt_calls_through_own_got']}")
            return 0
        result = run_sr_w0_linux_gate(args.kit, args.output, compiler=args.compiler)
        print(f"decision={result['decision']} cases={result['cases']} "
              f"patched_slots={result['patched_slots']} substituted={result['substituted']} "
              f"android_check={result['android_check']}")
        return 0
    except (ArmportError, OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
