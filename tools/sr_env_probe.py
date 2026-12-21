#!/usr/bin/env python3
"""Probe and freeze the FASTPATH SR-0.1 environment inventory."""

from __future__ import annotations

import argparse
from pathlib import Path

from armport.io import env_setting, write_json
from armport.sr_env import (
    build_sr_environment_report,
    load_external_evidence,
    probe_remote_build_over_ssh,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("sr-env.json"))
    parser.add_argument("--remote-host")
    parser.add_argument("--remote-port", type=int, default=2222)
    parser.add_argument("--remote-identity-file", type=Path)
    parser.add_argument("--remote-ndk-root", default=env_setting("ARMPORT_WORKER_NDK_ROOT"),
                        help="default: ARMPORT_WORKER_NDK_ROOT")
    parser.add_argument("--remote-sdk-root", default=env_setting("ARMPORT_WORKER_SDK_ROOT") or "",
                        help="default: ARMPORT_WORKER_SDK_ROOT, else the builder's "
                             "ANDROID_SDK_ROOT/ANDROID_HOME or /opt/android-sdk")
    parser.add_argument("--remote-report", type=Path)
    parser.add_argument("--genymotion-report", type=Path)
    parser.add_argument("--arm32-report", type=Path)
    args = parser.parse_args()
    if args.remote_host and args.remote_report:
        parser.error("--remote-host and --remote-report are mutually exclusive")
    if args.remote_host and not args.remote_ndk_root:
        parser.error("--remote-host needs --remote-ndk-root or ARMPORT_WORKER_NDK_ROOT")

    remote = None
    if args.remote_report:
        remote = load_external_evidence(args.remote_report)
    elif args.remote_host:
        remote = probe_remote_build_over_ssh(
            host=args.remote_host,
            port=args.remote_port,
            identity_file=args.remote_identity_file,
            ndk_root=args.remote_ndk_root,
            sdk_root=args.remote_sdk_root,
        )
    genymotion = (
        load_external_evidence(args.genymotion_report)
        if args.genymotion_report
        else None
    )
    arm32 = (
        load_external_evidence(args.arm32_report) if args.arm32_report else None
    )
    report = build_sr_environment_report(
        remote_evidence=remote,
        genymotion_evidence=genymotion,
        arm32_evidence=arm32,
    )
    write_json(args.output, report)
    statuses = report["environments"]
    print(
        f"sr-env decision={report['gate']['decision']} "
        f"container={statuses['container']['status']} "
        f"remote={statuses['remote_build']['status']} "
        f"genymotion={statuses['genymotion']['status']} "
        f"arm32={statuses['arm32_device']['status']} "
        f"gaps={len(report['gate']['environment_gaps'])}"
    )
    return 1 if report["status"] == "failed" else 0


if __name__ == "__main__":
    raise SystemExit(main())
