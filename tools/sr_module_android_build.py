#!/usr/bin/env python3
"""Build and audit an SR-C5 link kit on the offline remote NDK r23 host.

The local AArch64 assembly step produces a self-contained link kit.  This
runner transfers that immutable boundary to a fresh remote directory, invokes
the kit's Android build script against the provisioned NDK, retrieves only the
build result, and applies the local SR-C5 ELF audit.  Existing remote and local
output namespaces are never reused.
"""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from armport.errors import InputError
from armport.progress_reporting import ProgressReporter
from armport.sr_module import audit_product_link
from armport.sr_guest_symbols import write_named_library
from armport.io import read_json
from armport.sr_product import load_product_profile, profile_from_manifest, render_android_product_config


DEFAULT_PROGRESS_SERVER = "http://192.168.64.1:8765"


def _report_audit_progress(
    reporter: ProgressReporter | None,
    event: Mapping[str, Any],
) -> None:
    if reporter is None:
        return
    value = dict(event)
    local = min(100.0, max(0.0, float(value.get("progress", 0.0))))
    value["total_progress_all_tasks"] = 90.0 + local * 0.1
    reporter.report(value)


class Remote:
    def __init__(self, host: str, port: int, key: Path):
        if not key.is_file():
            raise InputError(f"SR_C5_REMOTE: SSH key is unavailable: {key}")
        self.command = [
            "ssh", "-i", str(key), "-p", str(port), "-o", "BatchMode=yes", host,
        ]

    def run(self, script: str, *, stdin: bytes | None = None) -> bytes:
        completed = subprocess.run(
            [*self.command, script], input=stdin, capture_output=True, check=False,
        )
        if completed.returncode:
            lines = [
                line.strip()
                for line in completed.stderr.decode("utf-8", "replace").splitlines()
                if line.strip()
                and "dropbear" not in line
                and "Welcome" not in line
                and not line.strip().startswith("See /workspace/")
            ]
            detail = next(
                (line for line in lines if "error:" in line),
                lines[0] if lines else "remote command failed",
            )
            raise InputError(f"SR_C5_REMOTE: {detail[:240]}")
        return completed.stdout


def _link_kit_tar(link_kit: Path, scratch: Path | None = None) -> bytes:
    required = (
        link_kit / "build-android.sh",
        link_kit / "manifest.json",
        link_kit / "libraries",
        link_kit / "runtime",
    )
    if any(not path.exists() for path in required):
        raise InputError("SR_C5_REMOTE: link kit is incomplete")
    with tempfile.TemporaryFile(dir=scratch) as buffer:
        with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for path in sorted(link_kit.rglob("*")):
                archive.add(path, arcname=path.relative_to(link_kit), recursive=False)
        buffer.seek(0)
        return buffer.read()


def _retrieve_build(remote: Remote, remote_dir: str, destination: Path,
                    expected_libraries: set[str]) -> None:
    payload = remote.run(f"tar -C {shlex.quote(remote_dir)}/out -cf - .")
    destination.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryFile(dir=destination.parent) as buffer:
        buffer.write(payload)
        buffer.seek(0)
        with tarfile.open(fileobj=buffer, mode="r") as archive:
            archive.extractall(destination, filter="data")
    libraries = destination / "libraries"
    if {path.name for path in libraries.glob("*.so")} != expected_libraries:
        raise InputError("SR_C5_REMOTE: returned library set differs from product profile")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--link-kit", type=Path, required=True)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--product-profile", type=Path, help="product data for legacy kits without an embedded profile")
    parser.add_argument(
        "--build-script", type=Path,
        help="run a separate Android build script without changing the immutable link kit",
    )
    parser.add_argument("-o", "--output-dir", type=Path, required=True)
    parser.add_argument(
        "--remote-host",
        default=os.environ.get("ARMPORT_WORKER_HOST"),
    )
    parser.add_argument(
        "--remote-port",
        type=int,
        default=int(os.environ.get("ARMPORT_WORKER_PORT", "2222")),
    )
    parser.add_argument(
        "--ssh-key",
        type=Path,
        default=Path(os.environ.get(
            "ARMPORT_WORKER_SSH_KEY", str(Path.home() / ".ssh" / "id_dropbear"),
        )),
    )
    parser.add_argument("--remote-root", default="/workspace/armport-sr-c5")
    parser.add_argument("--ndk-root", default="/workspace/android-ndk-r23")
    parser.add_argument(
        "--progress-server",
        default=os.environ.get("LOG_SERVER", DEFAULT_PROGRESS_SERVER),
    )
    parser.add_argument(
        "--remote-progress", action=argparse.BooleanOptionalAction, default=True,
    )
    parser.add_argument(
        "--guest-symbols", action="append", default=[], metavar="NAME=SOURCE:BASE",
        help="opt-in: after the audit, write named-libraries/NAME whose .symtab carries the "
             "ARM32 source function names (libraries/ keeps sr_f_ names)",
    )
    args = parser.parse_args()

    link_kit = args.link_kit.resolve()
    manifest = (
        args.manifest.resolve() if args.manifest is not None
        else link_kit / "manifest.json"
    )
    output = args.output_dir.resolve()
    if output.exists():
        raise SystemExit(f"output namespace already exists: {output}")
    reporter = ProgressReporter(
        script_name="sr-c5-android-build", server=args.progress_server,
    ) if args.remote_progress else None

    def progress(phase: str, value: float) -> None:
        if reporter is not None:
            reporter.report({
                "stage": "sr-c5-android",
                "phase": phase,
                "progress": value,
                "total_progress_all_tasks": value,
                "cpus_active": 1,
                "cpus_total": 1,
            })

    try:
        build_script = args.build_script.resolve() if args.build_script else None
        if build_script is not None and not build_script.is_file():
            raise InputError("SR_C5_REMOTE: build script is unavailable")
        manifest_data = read_json(manifest)
        product = profile_from_manifest(
            manifest_data, load_product_profile(args.product_profile) if args.product_profile else None,
        )
        progress("package", 0.0)
        output.parent.mkdir(parents=True, exist_ok=True)
        payload = _link_kit_tar(link_kit, output.parent)
        remote = Remote(args.remote_host, args.remote_port, args.ssh_key)
        remote_dir = f"{args.remote_root.rstrip('/')}/{output.parent.name}-{output.name}"
        quoted = shlex.quote(remote_dir)
        remote.run(
            f"test ! -e {quoted} && mkdir -p {quoted} && tar -C {quoted} -xf -",
            stdin=payload,
        )
        runner = "./build-android.sh"
        runner_arguments = ""
        if build_script is not None:
            runner = "./android-build-runner.sh"
            remote.run(
                f"cd {quoted} && test ! -e {runner} && "
                f"dd of={runner} status=none && chmod 755 {runner}",
                stdin=build_script.read_bytes(),
            )
            remote.run(
                f"cd {quoted} && test ! -e ./android-product.conf && dd of=./android-product.conf status=none",
                stdin=render_android_product_config(product, legacy_layout="product" not in manifest_data).encode("utf-8"),
            )
            runner_arguments = " ./android-product.conf"
        progress("transfer", 25.0)
        remote.run(
            f"cd {quoted} && mkdir -p compiler-temp && TMPDIR={quoted}/compiler-temp {runner} . "
            f"{shlex.quote(args.ndk_root)} ./out{runner_arguments} "
            ">build.stdout.log 2>build.stderr.log; "
            "result=$?; "
            f"test ! -d {quoted}/out || cp {quoted}/{runner} {quoted}/out/build-script.sh; "
            f"test ! -f {quoted}/android-product.conf || test ! -d {quoted}/out || "
            f"cp {quoted}/android-product.conf {quoted}/out/product-build.conf; "
            f"cat {quoted}/build.stderr.log >&2; exit $result"
        )
        progress("remote-link", 75.0)
        _retrieve_build(remote, remote_dir, output, {v["name"] for v in product["libraries"]})
        progress("retrieve", 90.0)
        report = audit_product_link(
            output / "libraries",
            manifest,
            output / "audit",
            product=product,
            progress_callback=lambda event: _report_audit_progress(reporter, event),
        )
        if report["decision"] == "PASS" and args.guest_symbols:
            named = output / "named-libraries"
            named.mkdir()
            for item in args.guest_symbols:
                name, _, rest = item.partition("=")
                source, _, base = rest.rpartition(":")
                if not (output / "libraries" / name).is_file() or not source or not base:
                    raise InputError(f"SR_GUEST_SYMBOLS: invalid or unbuilt library: {item}")
                counts = write_named_library(output / "libraries" / name, Path(source),
                                             named / name, int(base, 0))
                print(f"guest-symbols={name} function_starts={counts['function_starts']} "
                      f"inner_entries={counts['inner_entries']} hinted={counts['hinted']} "
                      f"unnamed={counts['unnamed']}")
    except (InputError, OSError) as failure:
        print(f"sr-c5-android=FAIL reason={failure}", file=sys.stderr)
        return 2
    progress("complete" if report["decision"] == "PASS" else "audit-failed", 100.0)
    print(
        f"sr-c5-android={report['decision']} libraries={report['libraries']} "
        f"load_segments={report['load_segments']} "
        f"translated_exports={report['translated_exports']} "
        f"runtime_exports={report['runtime_exports']} "
        f"product_edges={report['product_interlibrary_edges']} "
        f"violations={sum(report['reason_counts'].values())}"
    )
    return 0 if report["decision"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
