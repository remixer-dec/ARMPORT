#!/usr/bin/env python3
"""Package a built SR product into its original APK on the remote builder.

The original APK keeps every entry byte-for-byte; only signatures change and
the product's ARM64 libraries are added. The signed APK is published into the
builder's handoff directory without overwrite. It is never copied back: the
result names its builder path for installation.
"""
from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from armport.errors import InputError
from armport.io import read_json, write_json
from armport.progress_reporting import ProgressReporter

HANDOFF = "/workspace/armport-android-remote-worker/src/app/build/outputs/apk/debug"


def _remote(ssh: list[str], command: str, data: bytes | None = None) -> str:
    result = subprocess.run([*ssh, command], input=data, capture_output=True, check=False)
    if result.returncode:
        lines = [line for line in result.stderr.decode("utf-8", "replace").splitlines()
                 if line.strip() and "dropbear" not in line]
        raise InputError("SR_PACKAGE_REMOTE: " + (lines[-1] if lines else "remote command failed")[:300])
    return result.stdout.decode("utf-8", "replace")


def main() -> int:
    repo = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True,
                        help="sr_module_android_build output (libraries/ and audit)")
    parser.add_argument("--manifest", type=Path, required=True, help="native product manifest.json")
    parser.add_argument("--apk", type=Path, required=True, help="original APK")
    parser.add_argument("--build-id", help="APK name; defaults to the (unique) run directory name")
    parser.add_argument("--name", default="", help="APK name prefix, e.g. the product")
    parser.add_argument("-o", "--output", type=Path, required=True, help="new local result directory")
    parser.add_argument("--remote-host", default=os.environ.get("ARMPORT_WORKER_HOST"))
    parser.add_argument("--remote-port", type=int, default=int(os.environ.get("ARMPORT_WORKER_PORT", "2222")))
    parser.add_argument("--ssh-key", type=Path, default=Path(os.environ.get(
        "ARMPORT_WORKER_SSH_KEY", str(Path.home() / ".ssh" / "id_dropbear"))))
    parser.add_argument("--remote-root", default="/workspace/armport-sr-c5")
    parser.add_argument("--progress-server", default=os.environ.get("LOG_SERVER", "http://192.168.64.1:8765"))
    args = parser.parse_args()
    reporter = ProgressReporter(script_name="sr-product-package", server=args.progress_server)

    def progress(phase: str, value: float) -> None:
        reporter.report({"stage": "sr-product-package", "phase": phase, "progress": value,
                         "total_progress_all_tasks": value, "cpus_active": 1, "cpus_total": 1})

    args.build_id = (args.name + "-" if args.name else "") + (
        args.build_id or args.output.resolve().parent.name)
    try:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", args.build_id):
            raise InputError("SR_PACKAGE: unsafe build id")
        if args.output.exists():
            raise InputError(f"SR_PACKAGE: output namespace exists: {args.output}")
        if not args.remote_host:
            raise InputError("SR_PACKAGE: remote host is required")
        summary = args.build / "audit" / "audit-summary.tsv"
        if not summary.is_file() or "decision\tPASS" not in summary.read_text().splitlines():
            raise InputError("SR_PACKAGE: Android link audit did not pass")
        manifest = read_json(args.manifest)
        names = sorted(manifest["libraries"])
        libraries = args.build / "libraries"
        if sorted(path.name for path in libraries.glob("*.so")) != names:
            raise InputError("SR_PACKAGE: built library set differs from the product")
        # Opt-in guest-symbol copies (same loaded bytes) replace the sr_f_-named originals.
        named = args.build / "named-libraries"
        sources = {name: (named / name if (named / name).is_file() else libraries / name)
                   for name in names}
        ssh = ["ssh", "-i", str(args.ssh_key), "-p", str(args.remote_port), "-o", "BatchMode=yes",
               args.remote_host]
        remote_dir = f"{args.remote_root.rstrip('/')}/package-{args.build_id}"
        apk_name = f"{args.build_id}.apk"
        published = f"{HANDOFF}/{apk_name}"
        progress("upload", 0.0)
        # The root overlay is small; stage beside the output on the workspace.
        with tempfile.TemporaryFile(dir=args.output.resolve().parent) as buffer:
            with tarfile.open(fileobj=buffer, mode="w") as archive:
                archive.add(args.apk, arcname="original.apk")
                for name in names:
                    archive.add(sources[name], arcname=f"libraries/{name}")
                for name in ("package-android.sh", "SrApkPackage.java"):
                    archive.add(repo / "native/sr_module" / name, arcname=f"tools/{name}")
            buffer.seek(0)
            quoted = shlex.quote(remote_dir)
            _remote(ssh, f"test ! -e {quoted} && test ! -e {shlex.quote(published)} && "
                         f"mkdir -p {quoted} && tar -C {quoted} -xf -", buffer.read())
        progress("package", 40.0)
        line = _remote(ssh, f"cd {quoted} && bash tools/package-android.sh original.apk libraries work "
                            f"{shlex.quote(published)} {shlex.quote(' '.join(names))}").strip().splitlines()[-1]
        progress("complete", 100.0)
    except (InputError, OSError, KeyError) as failure:
        print(f"sr-product-package=FAIL reason={failure}", file=sys.stderr)
        return 2
    args.output.mkdir(parents=True)
    write_json(args.output / "package.json", {
        "schema": "armport_sr_product_package_v1", "decision": "PASS", "build_id": args.build_id,
        "libraries": names, "guest_symbols": sorted(name for name, path in sources.items()
                                                    if path.parent == named),
        "original_apk": args.apk.name, "builder_apk": published,
        "remote_work": remote_dir, "installation": "NOT_RUN", "detail": line})
    print(f"sr-product-package=PASS libraries={len(names)} builder_apk={published}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
