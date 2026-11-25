#!/usr/bin/env python3
"""Build the SR-D4 plan or run its Linux family gate."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from armport.errors import ArmportError
from armport.sr_product import load_product_profile
from armport.sr_marshal import (
    compile_marshal_kit,
    generate_marshal_kit,
    generate_marshal_plan,
    run_sr_marshal_linux_gate,
    run_sr_marshal_linux_link_gate,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("plan")
    plan.add_argument("--ledger", type=Path, required=True)
    plan.add_argument("--thunk-plan", type=Path, required=True)
    plan.add_argument("--output", type=Path, required=True)
    kit = commands.add_parser("kit")
    kit.add_argument("--ledger", type=Path, required=True)
    kit.add_argument("--thunk-kit", type=Path, required=True)
    kit.add_argument("--output", type=Path, required=True)
    compile_command = commands.add_parser("compile")
    compile_command.add_argument("--kit", type=Path, required=True)
    link = commands.add_parser("link-gate")
    link.add_argument("--kit", type=Path, required=True)
    link.add_argument("--output", type=Path, required=True)
    link.add_argument("--product-profile", type=Path)
    gate = commands.add_parser("linux-gate")
    gate.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "plan":
            result = generate_marshal_plan(args.ledger, args.thunk_plan, args.output)
            summary = result["summary"]
            print(f"decision=GENERATED symbols={summary['symbols']} "
                  f"slots={summary['per_importer_slots']} "
                  f"families={summary['layout_families']} "
                  f"handles={summary['handle_families']}")
        elif args.command == "kit":
            result = generate_marshal_kit(args.ledger, args.thunk_kit, args.output)
            summary = result["summary"]
            print(f"decision=GENERATED symbols={summary['symbols']} "
                  f"slots={summary['per_importer_slots']} "
                  f"families={summary['layout_families']} "
                  f"handles={summary['handle_families']}")
        elif args.command == "compile":
            result = compile_marshal_kit(args.kit)
            print(f"decision={result['decision']} sources={result['sources']}")
        elif args.command == "link-gate":
            product = load_product_profile(args.product_profile) if args.product_profile else None
            result = run_sr_marshal_linux_link_gate(args.kit, args.output, product=product)
            print(f"decision={result['decision']} slots={result['marshal_slots']} "
                  f"host_plt={result['observed_host_plt']}")
        else:
            result = run_sr_marshal_linux_gate(args.output)
            print(f"decision={result['decision']} cases={result['cases']}")
        return 0
    except (ArmportError, OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
