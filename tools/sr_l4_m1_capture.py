#!/usr/bin/env python3
"""Run one timed, record-only M1 capture through ADB MCP.

The route creates a fresh app-owned recorder session, starts the resolved game
activity once, waits a fixed monotonic window without device polls, freezes the
recorder, and retains its three native artifacts before returning.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import shlex
import sys
import time

from armport.progress_reporting import ProgressReporter
if __package__:
    from .sr_adb_mcp_pull import AdbMcp
else:
    from sr_adb_mcp_pull import AdbMcp


PACKAGE = "com.taleworlds.mbwarband"
MAX_FILE = 64 * 1024 * 1024
CHUNK = 1024 * 1024
SESSION_RE = re.compile(r"[A-Za-z0-9_-]{16,78}\Z")


def write_json(path: Path, value: dict) -> None:
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write("\n")
        stream.flush()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--session", required=True)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--control-binary", required=True, type=Path)
    parser.add_argument("--seconds", type=float, default=10.0)
    parser.add_argument("--first-load-minimum-seconds", type=float, default=40.0)
    parser.add_argument("--package", default=PACKAGE)
    parser.add_argument("--config", type=Path, default=Path("/root/.codex_2/config.toml"))
    args = parser.parse_args()
    if (not SESSION_RE.fullmatch(args.session) or args.package != PACKAGE or
            not 0 < args.seconds <= 60 or not args.seconds.is_integer() or
            args.first_load_minimum_seconds < args.seconds or args.first_load_minimum_seconds > 600):
        parser.error("invalid M1 session, package, or bounded timing")
    if args.output_dir.exists():
        parser.error("fresh output directory required")
    if not args.control_binary.is_file() or args.control_binary.stat().st_size > 256 * 1024:
        parser.error("bounded Android control binary required")

    output = args.output_dir
    output.mkdir(parents=True, exist_ok=False)
    reporter = ProgressReporter(script_name="sr-live-l4-m1")
    client = AdbMcp(args.config)
    root = f"/data/user/0/{args.package}/files/sr-e2-record"
    session_dir = f"{root}/{args.session}"
    device_control = f"/data/local/tmp/armport-l4/sr-record-control-{args.session}"
    device_retention = f"/data/local/tmp/armport-l4/{args.session}"
    retained = {
        "calls.trace": output / "M1.trace",
        "outputs.payload": output / "M1.payloads.raw",
        "calls.context": output / "M1.context.raw",
    }
    stage = "preflight"
    started = None
    freeze_response = "NOT_SENT"
    capture_status = "NOT_READ"
    activity = None
    errors: list[str] = []
    timing: dict = {}

    def shell(command: str) -> str:
        return client.shell(command).strip()

    def as_root(command: str) -> str:
        return shell("su -c " + shlex.quote(command))

    def has_marker(response: str, marker: str) -> bool:
        lines = [line.strip() for line in response.splitlines() if line.strip()]
        return bool(lines) and lines[-1] == marker

    def pull(remote: str, destination: Path) -> tuple[int, str]:
        encoded_size = as_root(f"stat -c %s {shlex.quote(remote)}")
        if not encoded_size.isdigit():
            raise RuntimeError("M1_ARTIFACT_MISSING_OR_SIZE_INVALID")
        size = int(encoded_size)
        if not 0 < size <= MAX_FILE:
            raise RuntimeError("M1_ARTIFACT_SIZE_OUT_OF_BOUNDS")
        identity = hashlib.sha256()
        with destination.open("xb") as stream:
            offset = 0
            while offset < size:
                amount = min(CHUNK, size - offset)
                chunk = client.pull_chunk(remote, offset, amount)
                stream.write(chunk)
                identity.update(chunk)
                offset += len(chunk)
            stream.flush()
            import os
            os.fsync(stream.fileno())
        if destination.stat().st_size != size:
            raise RuntimeError("M1_ARTIFACT_RETENTION_LENGTH_MISMATCH")
        return size, identity.hexdigest()

    try:
        reporter.report(stage="L4 M1 runtime", phase="prepare fresh app-owned recorder session", progress=80,
                        cpus_active=1, cpus_total=1)
        if shell(f"pidof {args.package} || true"):
            raise RuntimeError("M1_APP_PROCESS_ALREADY_RUNNING")
        owner = as_root(f"stat -c %u:%g /data/user/0/{args.package}")
        if not re.fullmatch(r"[0-9]+:[0-9]+", owner):
            raise RuntimeError("M1_APP_UID_UNAVAILABLE")
        control_bytes = args.control_binary.read_bytes()
        control = base64.b64encode(control_bytes).decode("ascii")
        parts = []
        for index, offset in enumerate(range(0, len(control), 3000)):
            part = f"{device_control}.part{index}"
            chunk = control[offset:offset + 3000]
            part_cmd = ("set -eu; mkdir -p /data/local/tmp/armport-l4; test ! -e " +
                        shlex.quote(part) + "; printf '%s' " + shlex.quote(chunk) +
                        " | base64 -d > " + shlex.quote(part) +
                        "; test \"$(stat -c %s " + shlex.quote(part) +
                        ")\" -gt 0; echo M1_CONTROL_CHUNK_READY")
            if not has_marker(as_root(part_cmd), "M1_CONTROL_CHUNK_READY"):
                raise RuntimeError("M1_CONTROL_CHUNK_STAGE_FAILED")
            parts.append(part)
        assemble = ("set -eu; test ! -e " + shlex.quote(device_control) + "; cat " +
                    " ".join(shlex.quote(part) for part in parts) + " > " +
                    shlex.quote(device_control) + "; test \"$(stat -c %s " +
                    shlex.quote(device_control) + f")\" -eq {len(control_bytes)}; chmod 755 " +
                    shlex.quote(device_control) + "; restorecon " + shlex.quote(device_control) +
                    "; test -x " + shlex.quote(device_control) + "; rm -f " +
                    " ".join(shlex.quote(part) for part in parts) + "; echo M1_CONTROL_READY")
        if not has_marker(as_root(assemble), "M1_CONTROL_READY"):
            raise RuntimeError("M1_CONTROL_STAGE_FAILED")

        uid, gid = owner.split(":")
        prepare = (
            "set -eu; root=" + shlex.quote(root) +
            "; session=" + shlex.quote(args.session) +
            "; test ! -e \"$root/request\"; mkdir -p \"$root\"; "
            "mkdir \"$root/$session\"; "
            "printf '%s\\n' \"$session\" > \"$root/request\"; "
            "chown " + uid + ":" + gid + " \"$root/$session\" \"$root/request\"; "
            "chmod 700 \"$root/$session\"; chmod 600 \"$root/request\"; "
            "restorecon \"$root/$session\" \"$root/request\"; "
            "test \"$(cat \"$root/request\")\" = \"$session\"; echo M1_SESSION_READY"
        )
        if not has_marker(as_root(prepare), "M1_SESSION_READY"):
            raise RuntimeError("M1_SESSION_PREPARATION_FAILED")

        stage = "activity-resolution"
        resolved = shell(f"cmd package resolve-activity --brief {shlex.quote(args.package)}")
        candidates = [line.strip() for line in resolved.splitlines() if "/" in line.strip()]
        if len(candidates) != 1:
            raise RuntimeError("M1_LAUNCH_ACTIVITY_AMBIGUOUS")
        activity = candidates[0]
        if not activity.startswith(args.package + "/"):
            raise RuntimeError("M1_LAUNCH_ACTIVITY_PACKAGE_MISMATCH")

        stage = "timed-capture"
        reporter.report(stage="L4 M1 runtime", phase="single cold launch; fixed 10-second record window",
                        progress=84, cpus_active=1, cpus_total=1)
        launch_output = shell(f"am start -W -n {shlex.quote(activity)}")
        if "Status: ok" not in launch_output:
            raise RuntimeError("M1_ACTIVITY_LAUNCH_FAILED")
        started = time.monotonic()
        deadline = started + args.seconds
        time.sleep(max(0.0, deadline - time.monotonic()))
        dispatched = time.monotonic()
        timing = {
            "window_seconds": args.seconds,
            "elapsed_to_freeze_dispatch_seconds": round(dispatched - started, 6),
            "freeze_dispatch_lateness_seconds": round(max(0.0, dispatched - deadline), 6),
            "device_polling_during_window": False,
            "user_input_during_window": False,
        }
        freeze_response = as_root(f"{shlex.quote(device_control)} {shlex.quote(args.session)} FREEZE")
        capture_status = as_root(f"{shlex.quote(device_control)} {shlex.quote(args.session)} STATUS")
        if freeze_response != "OK FROZEN" or capture_status != "OK FROZEN":
            errors.append("M1_FREEZE_OR_STATUS_FAILED")

        stage = "retention"
        reporter.report(stage="L4 M1 runtime", phase="freeze acknowledged; retaining native trace, payload, context",
                        progress=91, cpus_active=1, cpus_total=1)
        copy_command = (
            "set -eu; dest=" + shlex.quote(device_retention) +
            "; mkdir \"$dest\"; " +
            "for name in calls.trace outputs.payload calls.context; do "
            "cp " + shlex.quote(session_dir) + "/\"$name\" \"$dest/$name\"; "
            "chown 2000:2000 \"$dest/$name\"; chmod 644 \"$dest/$name\"; "
            "done; restorecon -R \"$dest\"; echo M1_RETENTION_READY"
        )
        if not has_marker(as_root(copy_command), "M1_RETENTION_READY"):
            errors.append("M1_DEVICE_RETENTION_STAGE_FAILED")
        remote_hashes = {}
        if not errors or "M1_DEVICE_RETENTION_STAGE_FAILED" not in errors:
            raw_hashes = as_root("cd " + shlex.quote(device_retention) +
                                 " && sha256sum calls.trace outputs.payload calls.context")
            for line in raw_hashes.splitlines():
                fields = line.split()
                if len(fields) == 2 and re.fullmatch(r"[0-9a-f]{64}", fields[0]):
                    remote_hashes[fields[1].lstrip("*")] = fields[0]
        sizes = {}
        local_hashes = {}
        for name, destination in retained.items():
            try:
                sizes[name], local_hashes[name] = pull(f"{device_retention}/{name}", destination)
            except Exception as error:
                errors.append(f"{name}:{type(error).__name__}")
        if len(sizes) == len(retained) and all(remote_hashes.get(name) == local_hashes.get(name) for name in retained):
            as_root(f"rm -rf {shlex.quote(device_retention)}")
        elif len(sizes) == len(retained):
            errors.append("M1_DEVICE_HOST_ARTIFACT_IDENTITY_MISMATCH")

        elapsed = time.monotonic() - started
        if elapsed < args.first_load_minimum_seconds:
            time.sleep(args.first_load_minimum_seconds - elapsed)
        timing["first_load_minimum_seconds"] = args.first_load_minimum_seconds
        timing["elapsed_after_first_launch_seconds"] = round(time.monotonic() - started, 6)
        timing["initial_load_wait_satisfied"] = timing["elapsed_after_first_launch_seconds"] >= args.first_load_minimum_seconds
        alive = bool(as_root(f"pidof {args.package} || true"))
        if not alive:
            errors.append("M1_PROCESS_NOT_ALIVE_AFTER_CAPTURE")
        if freeze_response == "OK FROZEN":
            as_root(f"rm -f {shlex.quote(device_control)}")

        # One identity binds the complete retained capture bundle.
        bundle = hashlib.sha256()
        for name, destination in retained.items():
            if destination.exists():
                bundle.update(name.encode("ascii") + b"\0")
                with destination.open("rb") as stream:
                    for block in iter(lambda: stream.read(1024 * 1024), b""):
                        bundle.update(block)
        complete = len(sizes) == len(retained) and not errors and timing.get("freeze_dispatch_lateness_seconds", 1) <= 0.1
        report = {
            "schema": "armport_sr_l4_m1_device_capture_v1",
            "decision": "CAPTURED" if complete else "STOP",
            "session": args.session,
            "package": args.package,
            "activity": activity,
            "seconds": args.seconds,
            "freeze": freeze_response,
            "status_after_freeze": capture_status,
            "process_alive_after_retention": alive,
            "retained_bytes": sizes,
            "retained_artifact_hashes": local_hashes,
            "artifact_bundle_sha256": bundle.hexdigest(),
            "timing": timing,
            "errors": errors,
            "promotion": "NONE",
        }
        write_json(output / "capture.json", report)
        reporter.report(stage="L4 M1 runtime", phase="capture retained; trace comparison pending" if complete else "STOP capture gate",
                        progress=94 if complete else 0, cpus_active=0 if not complete else 1, cpus_total=1)
        print(f"sr-l4-m1-capture={report['decision']} session={args.session} "
              f"window={args.seconds:.0f}s retained={len(sizes)}/3 first_load_wait="
              f"{int(timing['initial_load_wait_satisfied'])} promotion=NONE")
        return 0 if complete else 2
    except Exception as error:
        errors.append(type(error).__name__ + ":" + str(error)[:240])
        if started is None:
            try:
                as_root("rm -f " + shlex.quote(device_control) + " " + shlex.quote(device_control + ".part*") )
            except Exception:
                pass
        report = {
            "schema": "armport_sr_l4_m1_device_capture_v1",
            "decision": "STOP",
            "stage": stage,
            "session": args.session,
            "package": args.package,
            "activity": activity,
            "freeze": freeze_response,
            "status_after_freeze": capture_status,
            "retained_files": [path.name for path in retained.values() if path.exists()],
            "timing": timing,
            "errors": errors,
            "promotion": "NONE",
        }
        if started is not None:
            report["elapsed_since_launch_seconds"] = round(time.monotonic() - started, 6)
        write_json(output / "capture.json", report)
        reporter.report(stage="L4 M1 runtime", phase="STOP " + errors[-1][:160], progress=0,
                        cpus_active=0, cpus_total=1)
        print(f"sr-l4-m1-capture=STOP stage={stage} retained={len(report['retained_files'])}/3 promotion=NONE")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
