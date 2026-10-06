#!/usr/bin/env python3
"""Offline SR-E2 admission tools. No emulator, ADB, or device writes."""
from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

from armport.errors import ArmportError
from armport.io import read_json, write_json
from armport.sr_replay import build_replay_plan
from armport.sr_trace import EVENT_NAMES, TraceError


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    context = commands.add_parser("context", help="validate actual native PC/backtraces bound to complete E1")
    context.add_argument("--raw", type=Path, required=True)
    context.add_argument("--plan", type=Path, required=True)
    context.add_argument("--trace", type=Path, required=True)
    context.add_argument("--output", type=Path, required=True)
    generate = commands.add_parser("generate", help="generate an immutable diagnostic thunk overlay")
    generate.add_argument("--plan", type=Path, required=True)
    generate.add_argument("--thunk-kit", type=Path, required=True)
    generate.add_argument("--output-dir", type=Path, required=True)
    generate.add_argument("--trace-ledger", type=Path, help="original trace ledger for a semantic compatibility proof")
    generate.add_argument("--thunk-ledger", type=Path, help="original thunk ledger for that proof")
    compile_cmd = commands.add_parser("compile", help="native compile gate for every diagnostic overlay source")
    compile_cmd.add_argument("--overlay", type=Path, required=True)
    compile_cmd.add_argument("--output-dir", type=Path, required=True)
    integrate = commands.add_parser("integrate-product", help="fresh diagnostic product link kit")
    integrate.add_argument("--link-kit", type=Path, required=True)
    integrate.add_argument("--overlay", type=Path, required=True)
    integrate.add_argument("--output-dir", type=Path, required=True)
    integrate.add_argument("--product-profile", type=Path)
    synthetic = commands.add_parser("synthetic-gate", help="native template fault and scalar replay gate")
    synthetic.add_argument("--output-dir", type=Path, required=True)
    admission = commands.add_parser("replay-plan", help="admit reference imports for complete replay")
    admission.add_argument("--plan", type=Path, required=True)
    admission.add_argument("--reference", type=Path, required=True)
    selected = admission.add_mutually_exclusive_group(required=True)
    selected.add_argument("--symbol", action="append")
    selected.add_argument("--reference-gate", type=Path)
    admission.add_argument("--scenario", choices=("M1", "M2", "M3", "M4"), default="M1")
    admission.add_argument("--output", type=Path, required=True)
    native_reference = commands.add_parser("prepare-reference", help="prepare immutable native cursor rows, NOT replay admission")
    native_reference.add_argument("--plan", type=Path, required=True)
    native_reference.add_argument("--reference", type=Path, required=True)
    native_reference.add_argument("--payloads", type=Path, required=True)
    native_reference.add_argument("--symbol", action="append", required=True)
    native_reference.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(arguments)
    try:
        if args.command == "context":
            from armport.sr_replay_context import materialize_context
            from armport.sr_trace import load_trace_plan
            result = materialize_context(args.raw, load_trace_plan(args.plan), args.trace, args.output)
            print(f"sr-e2-context decision={result['decision']} calls={result['calls']} "
                  f"truncated_backtraces={result['truncated_backtraces']}")
            return 0
        if args.command == "prepare-reference":
            from armport.sr_replay_reference import prepare_native_reference
            result = prepare_native_reference(args.plan, args.reference, args.payloads, args.symbol, args.output_dir)
            print(f"sr-e2-reference decision={result['decision']} rows={result['rows']} threads={result['threads']} "
                  f"cohort={len(result['selected_imports'])} unobserved={len(result['unobserved_imports'])} "
                  f"post_buffers={result['post_buffers']} post_bytes={result['post_bytes']} replay=NOT_RUN")
            return 0
        if args.command == "integrate-product":
            from armport.sr_product import load_product_profile
            from armport.sr_trace_overlay import integrate_product_trace

            result = integrate_product_trace(args.link_kit, args.overlay, args.output_dir,
                                             product=load_product_profile(args.product_profile) if args.product_profile else None)
            print(f"sr-e2-product decision={result['decision']} importers={result['importers']} "
                  f"instrumented={result['instrumented']} backend=HOST_REQUIRED game_replay=NOT_RUN")
            return 0
        if args.command == "compile":
            from armport.sr_trace_overlay import compile_trace_overlay

            result = compile_trace_overlay(args.overlay, args.output_dir)
            print(f"sr-e2-compile decision={result['decision']} sources={result['sources']} objects={result['objects']} product_link=NOT_RUN")
            return 0
        if args.command == "generate":
            from armport.sr_trace_overlay import generate_trace_overlay

            result = generate_trace_overlay(args.plan, args.thunk_kit, args.output_dir,
                                            trace_ledger=args.trace_ledger, thunk_ledger=args.thunk_ledger)
            counts = result["summary"]
            print(f"sr-e2-overlay decision=GENERATED binding={result['ledger_binding']} " +
                  " ".join(f"{k}={v}" for k, v in counts.items()))
            return 0
        if args.command == "synthetic-gate":
            from armport.sr_e2_gate import run_synthetic_gate

            result = run_synthetic_gate(args.output_dir)
            print(f"sr-e2-synthetic decision={result['decision']} vectors={result['vectors']} "
                  f"detected_sites={result['detected_instruction_sites']}/{result['injected_instruction_sites']} "
                  f"baseline_records={result['baseline_records']} replay_records={result['replay_records']} m1=PENDING_DEVICE")
            return 0
        symbols = args.symbol
        excluded_events = []
        if args.reference_gate:
            gate = read_json(args.reference_gate)
            if gate.get("schema") != "armport-sr-e1-reference-gate" or gate.get("decision") != "PASS":
                raise TraceError("SR_E2_REFERENCE_GATE: a passed E1 gate is required")
            names = gate["nondeterminism_set"][args.scenario]["imports"]
            excluded_events = sorted(set(names).intersection(EVENT_NAMES.values()))
            symbols = sorted(set(names) - set(excluded_events))
        result = build_replay_plan(args.plan, args.reference, symbols)
        # Lifecycle/mark events are trace structure, not guest import returns.
        write_json(args.output, result)
        reasons = Counter(result["unsupported"].values())
        print(f"sr-e2-replay-admission decision={result['decision']} imports={len(symbols)} "
              f"unsupported={len(result['unsupported'])} structural_events={len(excluded_events)} "
              "reasons=" + (",".join(f"{k}:{v}" for k, v in sorted(reasons.items())) or "none"))
        return 0 if result["decision"] == "READY" else 2
    except (ArmportError, OSError, ValueError, KeyError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
