#!/usr/bin/env python3
"""Build and validate the SR-D5 APK export/reverse-entry kit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from armport.errors import ArmportError
from armport.io import write_json
from armport.sr_boundary import load_boundary_ledger
from armport.sr_exports import (
    build_export_plan,
    compile_export_kit,
    generate_export_kit,
    run_export_linux_gate,
)
from armport.sr_marshal import load_marshal_plan
from armport.sr_thunkgen import load_thunk_plan


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("plan")
    plan.add_argument("--apk", type=Path, required=True)
    plan.add_argument("--ledger", type=Path, required=True)
    plan.add_argument("--d4-kit", type=Path, required=True)
    plan.add_argument("--output", type=Path, required=True)
    kit = commands.add_parser("kit")
    kit.add_argument("--apk", type=Path, required=True)
    kit.add_argument("--ledger", type=Path, required=True)
    kit.add_argument("--d4-kit", type=Path, required=True)
    kit.add_argument("--output", type=Path, required=True)
    compile_command = commands.add_parser("compile")
    compile_command.add_argument("--kit", type=Path, required=True)
    gate = commands.add_parser("linux-gate")
    gate.add_argument("--kit", type=Path, required=True)
    gate.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "plan":
            ledger = load_boundary_ledger(args.ledger)
            marshal = load_marshal_plan(args.d4_kit / "marshal-plan.json")
            thunk = load_thunk_plan(args.d4_kit / "thunk-plan.json")
            result = build_export_plan(args.apk, ledger, marshal, thunk)
            write_json(args.output, result)
        elif args.command == "kit":
            result = generate_export_kit(
                args.apk, args.ledger, args.d4_kit, args.output
            )
        elif args.command == "compile":
            result = compile_export_kit(args.kit)
        else:
            result = run_export_linux_gate(args.kit, args.output)
        summary = result.get("summary", result)
        print(
            f"decision={result.get('decision', 'GENERATED')} "
            f"exports={summary.get('exported_entries', summary.get('exports_entered', summary.get('exports', 0)))} "
            f"jni={summary.get('jni_trampolines', 0)}"
        )
        return 0
    except (ArmportError, OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
