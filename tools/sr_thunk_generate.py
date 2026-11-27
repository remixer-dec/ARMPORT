#!/usr/bin/env python3
"""Generate and verify an SR-D2 thunk kit with compact diagnostics."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from armport.errors import ArmportError
from armport.io import write_json
from armport.sr_product import load_product_profile
from armport.sr_thunkgen import (
    audit_linux_linkage,
    audit_prebuilt_linkage,
    compile_thunk_kit,
    generate_thunk_kit_from_paths,
    run_linux_thunk_gate,
)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    commands = result.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build")
    build.add_argument("--ledger", type=Path, required=True)
    build.add_argument("--output", type=Path, required=True)
    build.add_argument("--stub-mode", action="store_true")
    build.add_argument("--ctype-data", type=Path)
    build.add_argument("--tolower-data", type=Path)
    build.add_argument("--product-profile", type=Path,
                       help="link owned images' imports through their owner library")
    check = commands.add_parser("check")
    check.add_argument("--output", type=Path, required=True)
    check.add_argument("--compiler", type=Path)
    check.add_argument("--target", default="linux-aarch64")
    check.add_argument("--execute-linux-gate", action="store_true")
    check.add_argument("--audit-linux-link", action="store_true")
    audit = commands.add_parser("audit-prebuilt")
    audit.add_argument("--plan", type=Path, required=True)
    audit.add_argument("--libraries", type=Path, required=True)
    audit.add_argument("--report", type=Path, required=True)
    audit.add_argument("--target", default="android-aarch64-api24")
    audit.add_argument(
        "--prove-native-boundary", action="store_true",
        help="prove native thunk control flow separately from bundled host-runtime imports",
    )
    return result


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.command == "audit-prebuilt":
            audit = audit_prebuilt_linkage(
                args.plan, args.libraries, args.report, target=args.target,
                prove_native_boundary=args.prove_native_boundary,
            )
            print(f"sr-d2 link_audit={audit['decision']} libraries={audit['libraries']} "
                  f"plt={audit['observed_direct_plt']}/{audit['expected_direct_plt']} "
                  f"native_violations={audit['native_runtime_plt_violations']} "
                  f"hidden_exports={audit['hidden_thunk_export_violations']}")
            if args.prove_native_boundary:
                print(f"native_proved={audit['native_thunks_proved']} "
                      f"native_traps={audit['native_trap_thunks']} "
                      f"native_dispatch={audit['native_dispatch_thunks']} "
                      f"bundled_host_overlaps={audit['bundled_host_plt_overlaps']}")
            return 0
        if args.command == "build":
            plan = generate_thunk_kit_from_paths(
                args.ledger, args.output, stub_mode=args.stub_mode,
                ctype_path=args.ctype_data, tolower_path=args.tolower_data,
                owners=None if args.product_profile is None else {
                    item["name"]: item["owner"]
                    for item in load_product_profile(args.product_profile)["images"]
                },
            )
            summary = plan["summary"]
            write_json(args.output / "gate.json", {"decision": "PASS"})
            print(
                f"sr-d2 generate=PASS mode={'stub' if args.stub_mode else 'full'} "
                f"libraries={summary['libraries']} slots={summary['per_importer_trampolines']} "
                f"direct={summary['direct_plt_thunks']} splits={summary['shared_symbol_splits']}"
            )
            return 0
        compiled = compile_thunk_kit(args.output, compiler=args.compiler, target=args.target)
        details = [f"compile={compiled['decision']}", f"sources={compiled['sources']}"]
        if args.execute_linux_gate:
            gate = run_linux_thunk_gate(args.output, compiler=args.compiler)
            details.extend((f"linux_gate={gate['decision']}", f"cases={gate['cases']}"))
        if args.audit_linux_link:
            audit = audit_linux_linkage(args.output, compiler=args.compiler)
            details.extend((f"link_audit={audit['decision']}",
                            f"plt={audit['observed_direct_plt']}/{audit['expected_direct_plt']}"))
        print("sr-d2 " + " ".join(details))
        return 0
    except (ArmportError, OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
