#!/usr/bin/env python3
"""Build and gate SR-E1 ARM32 reference traces without downloading tools."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from armport.io import write_json
from armport.sr_trace import (
    TraceError,
    inspect_trace,
    load_trace_plan,
    reference_gate,
    run_adb_capture,
    validate_scenarios,
    write_trace_kit,
    write_replay_capture_kit,
)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    commands = result.add_subparsers(dest="command", required=True)
    generate = commands.add_parser("generate", help="generate C/assembly from the SR-D1 ledger")
    generate.add_argument("--ledger", type=Path, required=True)
    generate.add_argument("--image-root", type=Path, required=True,
                          help="directory containing the exact libMBExpMobile.so and libfmodex.so")
    generate.add_argument("--output-dir", type=Path, required=True)
    replay_kit = commands.add_parser("replay-capture-kit", help="fresh complete-call/post-byte capture policy")
    replay_kit.add_argument("--base-plan", type=Path, required=True)
    cohort = replay_kit.add_mutually_exclusive_group(required=True)
    cohort.add_argument("--symbol", action="append")
    cohort.add_argument("--reference-gate", type=Path)
    replay_kit.add_argument("--scenario", choices=("M1", "M2", "M3", "M4"), default="M1")
    replay_kit.add_argument("--output-dir", type=Path, required=True)
    gl_kit = commands.add_parser("gl-diagnostic-kit", help="opt-in original GL argument/status sidecar; E1/E2 unchanged")
    gl_kit.add_argument("--base-dir", type=Path, required=True)
    gl_kit.add_argument("--image-root", type=Path, required=True)
    gl_kit.add_argument("--output-dir", type=Path, required=True)
    gl_inspect = commands.add_parser("gl-inspect", help="strictly inspect separate diagnostic bytes")
    gl_inspect.add_argument("--plan", type=Path, required=True)
    gl_inspect.add_argument("capture", type=Path)
    gl_inspect.add_argument("--output", type=Path, required=True)
    gl_resources = commands.add_parser("gl-resources", help="reconstruct ARM32 alpha framebuffer resource evidence")
    gl_resources.add_argument("--plan", type=Path, required=True)
    gl_resources.add_argument("capture", type=Path)
    gl_resources.add_argument("--output-dir", type=Path, required=True)
    gl_resources.add_argument("--summary-only", action="store_true", help="retain binary oracle and resource report without duplicating all calls")
    payloads = commands.add_parser("payloads", help="validate finalized native bytes and bind to a trace")
    payloads.add_argument("--raw", type=Path, required=True)
    payloads.add_argument("--plan", type=Path, required=True)
    payloads.add_argument("--trace", type=Path, required=True)
    payloads.add_argument("--output", type=Path, required=True)
    inspect = commands.add_parser("inspect", help="inspect one binary reference trace")
    inspect.add_argument("--plan", type=Path, required=True)
    inspect.add_argument("trace", type=Path)
    capture = commands.add_parser("capture", help="run one M1-M4 set through an explicit adb")
    capture.add_argument("--adb", required=True)
    capture.add_argument("--apk", type=Path, required=True)
    capture.add_argument("--scenarios", type=Path, required=True)
    capture.add_argument("--output-dir", type=Path, required=True)
    capture.add_argument("--no-install", action="store_true")
    capture.add_argument("--serial", help="ADB device serial when the host has more than one device")
    validate = commands.add_parser("validate", help="validate a scripted M1-M4 route without touching a device")
    validate.add_argument("scenarios", type=Path)
    gate = commands.add_parser("gate", help="gate two complete M1-M4 capture roots")
    gate.add_argument("--plan", type=Path, required=True)
    gate.add_argument("--run", type=Path, action="append", required=True)
    gate.add_argument("--output", type=Path, required=True)
    gate.add_argument("--scenario", action="append", choices=("M1", "M2", "M3", "M4", "M5"),
                      help="predeclared scenario set; default retains legacy M1-M4 gate")
    return result


def main() -> int:
    args = parser().parse_args()
    try:
        if args.command == "gl-diagnostic-kit":
            from armport.sr_gl_reference import write_gl_diagnostic_kit
            result = write_gl_diagnostic_kit(args.base_dir,
                {name: args.image_root / name for name in ("libMBExpMobile.so", "libfmodex.so")}, args.output_dir)
            print(f"sr-gl-kit=PASS calls=12 post_queries=7 extra_relocations={result['expected_extra_relocations']} E1_E2=unchanged")
        elif args.command == "gl-resources":
            from armport.sr_gl_reference import analyze_gl_resources
            result = analyze_gl_resources(args.capture, load_trace_plan(args.plan), args.output_dir, retain_calls=not args.summary_only)
            print(f"sr-gl-resources={result['decision']} calls={result['calls']} candidates={result['resource_candidates']} attached={result['attached_candidates']} reasons=" +
                  ','.join(result['reason_counts']) + " classification=REFERENCE_ONLY promotion=NONE")
            return 0 if result['decision'] == 'PASS' else 2
        elif args.command == "gl-inspect":
            from armport.sr_gl_reference import inspect_gl_diagnostic
            result = inspect_gl_diagnostic(args.capture, load_trace_plan(args.plan))
            write_json(args.output, result)
            print(f"sr-gl-inspect=PASS calls={result['calls']} threads={result['threads']} classification=NOT_RUN")
        elif args.command == "payloads":
            from armport.sr_replay_payloads import materialize_payloads
            result = materialize_payloads(args.raw, load_trace_plan(args.plan), args.trace, args.output)
            print(f"sr-e2-payloads=PASS buffers={result['buffers']} bytes={result['bytes']}")
        elif args.command == "replay-capture-kit":
            from armport.io import read_json
            from armport.sr_trace import EVENT_NAMES
            names = args.symbol
            if args.reference_gate:
                gate = read_json(args.reference_gate)
                if gate.get("schema") != "armport-sr-e1-reference-gate" or gate.get("decision") != "PASS":
                    raise TraceError("SR_E2_REFERENCE_GATE: accepted reference gate required")
                names = sorted(set(gate["nondeterminism_set"][args.scenario]["imports"]) - set(EVENT_NAMES.values()))
            result = write_replay_capture_kit(args.base_plan, names, args.output_dir)
            print(f"sr-e2-capture-kit=GENERATED complete_imports={len(names)} post_bytes=enabled "
                  "device_capture=NOT_RUN object_replay=NOT_CLAIMED")
        elif args.command == "generate":
            images = {name: args.image_root / name for name in ("libMBExpMobile.so", "libfmodex.so")}
            report = write_trace_kit(args.ledger, images, args.output_dir)
            summary = report["summary"]
            print(f"sr-e1-generate=PASS imports={summary['imports']} memberships={summary['image_memberships']} relocations={summary['relocation_slots']} unreferenced={summary['unreferenced_image_memberships']} buffer_rules={summary['buffer_rules']} always={summary['always_imports']} sampled={summary['sampled_imports']} sample_limit={summary['sample_limit']}")
        elif args.command == "inspect":
            report = inspect_trace(args.trace, load_trace_plan(args.plan))
            print("sr-e1-trace=PASS " + " ".join(f"{key}={value}" for key, value in report.items() if key not in {"events"}))
        elif args.command == "capture":
            report = run_adb_capture(adb=args.adb, apk=args.apk, scenarios_path=args.scenarios,
                                     output_dir=args.output_dir, install=not args.no_install,
                                     serial=args.serial)
            print("sr-e1-capture=PASS " + " ".join(f"{name.lower()}_bytes={item['bytes']}" for name, item in sorted(report.items())))
        elif args.command == "validate":
            report = validate_scenarios(args.scenarios)
            waits = ",".join(f"{name}:{seconds:g}s" for name, seconds in sorted(report["wait_seconds"].items()))
            actions = ",".join(f"{name}:{count}" for name, count in sorted(report["action_counts"].items()))
            print(f"sr-e1-scenarios=PASS actions={actions} waits={waits} resolution={report['coordinate_space']['width']}x{report['coordinate_space']['height']}")
        else:
            report = reference_gate(args.plan, args.run, **(
                {"required_scenarios": args.scenario} if args.scenario else {}))
            write_json(args.output, report)
            reasons = report["reason_counts"] or {"none": 0}
            print(f"sr-e1-gate={report['decision']} scenarios={len(report['scenarios'])} reasons=" + ",".join(f"{key}:{value}" for key, value in reasons.items()))
            return 0 if report["decision"] == "PASS" else 2
    except (TraceError, OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
