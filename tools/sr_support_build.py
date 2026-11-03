#!/usr/bin/env python3
"""Build and audit the SR-C1 guest support image on the offline NDK r23 builder.

The export set is derived from the SR-D1 boundary ledger and proved against
the product ELFs; the image is built in fresh remote directories (twice by
default, for byte-identity), fetched, and audited here.  Nothing is
downloaded and no existing remote directory is reused.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from armport.errors import InputError
from armport.io import read_json
from armport.progress_reporting import ProgressReporter
from armport.sr_support import (
    SR_SUPPORT_SONAME,
    derive_support_requirements,
    support_build_report,
    write_support_plan,
)


ROOT = Path(__file__).resolve().parents[1]
SOURCES = ROOT / "native" / "sr_guest_support"
SOURCE_FILES = (
    "shims.c", "aeabi_mem.S", "link_stubs.S", "sr_guest_support_abi.h", "build.sh",
)
DEFAULT_PROGRESS_SERVER = "http://192.168.64.1:8765"


def _image(value: str) -> tuple[str, Path]:
    name, separator, path = value.partition(":")
    if not separator or not name or not path:
        raise argparse.ArgumentTypeError("expected NAME:PATH")
    return name, Path(path)


class Remote:
    def __init__(self, host: str, port: int, key: Path):
        if not key.is_file():
            raise InputError(f"SR_SUPPORT_REMOTE: SSH key is unavailable: {key}")
        self.command = ["ssh", "-i", str(key), "-p", str(port), "-o", "BatchMode=yes", host]

    def run(self, script: str, *, stdin: bytes | None = None) -> bytes:
        completed = subprocess.run(
            [*self.command, script], input=stdin, capture_output=True, check=False,
        )
        if completed.returncode:
            detail = next(
                (line for line in completed.stderr.decode("utf-8", "replace").splitlines()
                 if line.strip() and "dropbear" not in line and "Welcome" not in line
                 and "BUILD_" not in line),
                "remote command failed",
            )
            raise InputError(f"SR_SUPPORT_REMOTE: {detail.strip()[:240]}")
        return completed.stdout


def _source_tar(plan_dir: Path) -> bytes:
    with tempfile.TemporaryFile() as buffer:
        with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for name in SOURCE_FILES:
                archive.add(SOURCES / name, arcname=name)
            archive.add(plan_dir / "required-symbols.txt", arcname="required-symbols.txt")
        buffer.seek(0)
        return buffer.read()


def _remote_build(remote: Remote, remote_dir: str, plan_dir: Path, destination: Path) -> None:
    quoted = shlex.quote(remote_dir)
    remote.run(f"test ! -e {quoted} && mkdir -p {quoted} && tar -C {quoted} -xf -",
               stdin=_source_tar(plan_dir))
    # Compiler temporaries stay on the build volume; the builder's root overlay can be full.
    temporary = shlex.quote(remote_dir + ".tmp")
    remote.run(f"mkdir -p {temporary} && cd {quoted} && TMPDIR={temporary} "
               f"bash ./build.sh . ./required-symbols.txt ./out; status=$?; rmdir {temporary} 2>/dev/null; exit $status")
    payload = remote.run(f"tar -C {quoted}/out -cf - .")
    destination.mkdir(parents=True)
    with tempfile.TemporaryFile() as buffer:
        buffer.write(payload)
        buffer.seek(0)
        with tarfile.open(fileobj=buffer, mode="r") as archive:
            archive.extractall(destination, filter="data")
    if not (destination / SR_SUPPORT_SONAME).is_file():
        raise InputError("SR_SUPPORT_REMOTE: build did not return the support image")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--boundary-ledger", type=Path, required=True)
    parser.add_argument("--image", action="append", type=_image, required=True,
                        metavar="NAME:PATH", help="product guest image named as in the ledger")
    parser.add_argument("-o", "--output-dir", type=Path, required=True)
    parser.add_argument("--remote-host", default=os.environ.get("ARMPORT_WORKER_HOST"))
    parser.add_argument("--remote-port", type=int, default=int(os.environ.get("ARMPORT_WORKER_PORT", "2222")))
    parser.add_argument("--ssh-key", type=Path, default=Path(os.environ.get(
        "ARMPORT_WORKER_SSH_KEY", str(Path.home() / ".ssh" / "id_dropbear"))))
    parser.add_argument("--remote-root", default="/workspace/armport-sr-guest-support")
    parser.add_argument("--builds", type=int, default=2, choices=(1, 2),
                        help="independent remote builds; two prove byte identity")
    parser.add_argument("--progress-server",
                        default=os.environ.get("LOG_SERVER", DEFAULT_PROGRESS_SERVER))
    parser.add_argument("--remote-progress", action=argparse.BooleanOptionalAction, default=True)
    args = parser.parse_args()

    output = args.output_dir.resolve()
    if output.exists() and any(output.iterdir()):
        raise SystemExit(f"output namespace is not empty: {output}")
    reporter = ProgressReporter(script_name="sr-support-build", server=args.progress_server) \
        if args.remote_progress else None

    def progress(phase: str, value: float) -> None:
        if reporter is None:
            return
        try:
            reporter.report({"stage": "sr-c1-support-build", "phase": phase,
                             "progress": value, "total_progress_all_tasks": value,
                             "cpus_active": 1, "cpus_total": 1})
        except Exception:
            pass

    try:
        ledger = read_json(args.boundary_ledger)
        requirements = derive_support_requirements(ledger, dict(args.image))
        output.mkdir(parents=True, exist_ok=True)
        write_support_plan(requirements, output / "plan")
        progress("plan", 10.0)
        remote = Remote(args.remote_host, args.remote_port, args.ssh_key)
        builds = []
        for index in range(1, args.builds + 1):
            destination = output / f"build-{index}"
            _remote_build(remote, f"{args.remote_root}/{output.parent.name}/{output.name}-build{index}",
                          output / "plan", destination)
            builds.append(destination)
            progress("remote-build", 10.0 + 70.0 * index / args.builds)
        report = support_build_report(
            builds[0], requirements, ledger=ledger,
            determinism_peer=builds[1] if len(builds) > 1 else None,
        )
    except InputError as failure:
        print(f"sr-c1-build=FAIL reason={failure}", file=sys.stderr)
        return 2
    (output / "sr-c1-build-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8",
    )
    progress("complete", 100.0)
    diff = report["provider_diff"]
    audit = report["audit"]
    print(
        f"sr-c1-build={report['decision']} required={diff['required']} "
        f"providers={diff['provider_counts']} audit={audit['decision']} "
        f"failed_checks={','.join(audit['failed_checks']) or 'none'} "
        f"span={audit['measured_span']} determinism={report['determinism']['decision']}"
    )
    return 0 if report["decision"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
