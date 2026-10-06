#!/usr/bin/env python3
"""Build/check data-independent native SR-E2 diagnostics (no APK or game data).

The kit can be compiled with the provisioned Android NDK compiler remotely.
Device transport is separate: run the same predeclared cases and retrieve every
trace/status into a fresh capture directory before invoking analyze.
"""
from __future__ import annotations
import argparse
import base64
import binascii
import subprocess
from pathlib import Path
from armport.io import write_json
from armport.sr_e2_native import (CASES, analyze_native_fixture, compile_native_fixture,
                                  ingest_device_capture, native_fixture_status,
                                  prepare_native_fixture, render_device_runner)
from armport.sr_trace import TraceError

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare")
    prepare.add_argument("--output-dir", type=Path, required=True)
    compile_cmd = commands.add_parser("compile")
    compile_cmd.add_argument("--kit", type=Path, required=True)
    compile_cmd.add_argument("--compiler", default="gcc")
    compile_cmd.add_argument("--linker", help="explicit compiler linker selection; use lld for the NDK")
    run = commands.add_parser("local-run")
    run.add_argument("--kit", type=Path, required=True)
    run.add_argument("--capture", type=Path, required=True)
    analyze = commands.add_parser("analyze")
    analyze.add_argument("--kit", type=Path, required=True)
    analyze.add_argument("--capture", type=Path, required=True)
    status = commands.add_parser("status", help="read-only inspection of the first failed/unrun case")
    status.add_argument("--capture", type=Path, required=True)
    runner = commands.add_parser("device-runner", help="emit the predeclared fail-stop Android script")
    runner.add_argument("--output", type=Path, required=True)
    device = commands.add_parser("ingest-device", help="retrieve a shell-only MCP capture archive safely")
    device.add_argument("--archive-base64", required=True)
    device.add_argument("--capture", type=Path, required=True)
    ingest = commands.add_parser("ingest", help="exclusive binary artifact retrieval through shell-only MCP")
    ingest.add_argument("--output", type=Path, required=True)
    ingest.add_argument("--base64", required=True)
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            result = prepare_native_fixture(args.output_dir)
            print(f"sr-e2-native decision=PREPARED records={result['records']} threads={result['threads']} vectors={result['vectors']}")
        elif args.command == "compile":
            compile_native_fixture(args.kit, args.compiler, args.linker)
            print("sr-e2-native decision=COMPILED binaries=2")
        elif args.command == "device-runner":
            with args.output.open("x") as stream:
                stream.write(render_device_runner())
            print("sr-e2-native decision=RUNNER_GENERATED cases=6")
        elif args.command == "ingest-device":
            if len(args.archive_base64)>3*1024*1024:
                raise TraceError("SR_E2_NATIVE_TRANSFER: encoded capture too large")
            report = ingest_device_capture(base64.b64decode(args.archive_base64, validate=True), args.capture)
            print("sr-e2-native " + " ".join(f"{key}={value}" for key, value in report.items()))
            return 0 if report["decision"] == "PROCESSES_COMPLETE" else 2
        elif args.command == "ingest":
            if len(args.base64)>1024*1024:
                raise TraceError("SR_E2_NATIVE_TRANSFER: fixture payload too large")
            data = base64.b64decode(args.base64, validate=True)
            with args.output.open("xb") as stream:
                stream.write(data)
            print(f"sr-e2-native decision=RETRIEVED bytes={len(data)}")
        elif args.command == "status":
            report = native_fixture_status(args.capture)
            print("sr-e2-native " + " ".join(f"{key}={value}" for key, value in report.items()))
            return 2 if report["decision"] == "STOP" else 0
        else:
            if args.command == "local-run":
                if args.capture.exists():
                    raise TraceError("SR_E2_NATIVE_OUTPUT: fresh capture required")
                args.capture.mkdir(parents=True)
                for name, binary, mode in CASES:
                    result = subprocess.run([str(args.kit.resolve() / f"native-e2-{binary}"), mode,
                                             str(args.capture.resolve() / f"{name}.trace")], capture_output=True, text=True)
                    write_json(args.capture / f"{name}-status.json", {
                        "returncode": result.returncode, "stdout": result.stdout, "stderr": result.stderr})
                    expected = 0 if name in {"record", "replay", "fault-record"} else 2
                    if result.returncode != expected:
                        write_json(args.capture / "failure.json", native_fixture_status(args.capture))
                        raise TraceError(f"SR_E2_NATIVE_GATE: {name}: unexpected process outcome: {result.stderr[:500]}")
            report = analyze_native_fixture(args.kit, args.capture)
            print(f"sr-e2-native decision={report['decision']} records={report['records']} replay_records={report['replay_records']} "
                  f"threads={report['threads']} vectors={report['vectors']} negative_controls={report['negative_controls']} m1=NOT_RUN")
        return 0
    except (TraceError, OSError, ValueError, binascii.Error) as exc:
        print(str(exc))
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
