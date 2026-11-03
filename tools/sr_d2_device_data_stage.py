#!/usr/bin/env python3
"""Build the SR-D2 libc data probe remotely, then capture the device tables.

One pipeline stage: the probe is rebuilt from native/sr_thunk on the NDK
builder (fresh namespace, temporaries on the build volume), and the ARM32
worker reports `_ctype_` and `_tolower_tab_` through it. Both tables belong to
the device, not to a game, so every product can reuse a capture.
"""
from __future__ import annotations

import argparse
import io
import os
import shlex
import subprocess
import sys
import tarfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tools"))
from sr_d2_device_data import capture  # noqa: E402

SOURCES = ("sr_thunk/build-device-data-probe.sh", "sr_thunk/device_data_probe.c",
           "sr_guest_support/support_oracle_abi.h", "sr_guest_support/sr_guest_support_abi.h")
REMOTE_ROOT = "/workspace/armport-sr-d2-probe"
NDK = "/workspace/android-ndk-r23"


def build_probe(host: str, port: int, key: Path, name: str, destination: Path) -> None:
    ssh = ["ssh", "-i", str(key), "-p", str(port), "-o", "BatchMode=yes", host]
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for source in SOURCES:
            archive.add(REPO / "native" / source, arcname=source)
    remote = shlex.quote(f"{REMOTE_ROOT}/{name}")

    def run(script: str, data: bytes | None = None) -> bytes:
        result = subprocess.run([*ssh, script], input=data, capture_output=True, check=False)
        if result.returncode:
            lines = [line for line in result.stderr.decode("utf-8", "replace").splitlines() if line.strip()]
            raise SystemExit(f"SR_D2_PROBE_REMOTE: {(lines[-1] if lines else 'remote command failed')[:240]}")
        return result.stdout
    run(f"test ! -e {remote} && mkdir -p {remote}/.tmp && tar -C {remote} -xf -", buffer.getvalue())
    run(f"cd {remote} && TMPDIR={remote}/.tmp sh sr_thunk/build-device-data-probe.sh "
        f"$PWD/sr_thunk {shlex.quote(NDK)} $PWD/out")
    destination.write_bytes(run(f"cat {remote}/out/libsr_d2_data_probe.so"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--auth-token-env", default="ARMPORT_TOKEN")
    parser.add_argument("--remote-host", default=os.environ.get("ARMPORT_WORKER_HOST"))
    parser.add_argument("--remote-port", type=int, default=int(os.environ.get("ARMPORT_WORKER_PORT", "2222")))
    parser.add_argument("--ssh-key", type=Path, default=Path.home() / ".ssh/id_dropbear")
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("-o", "--output", type=Path, required=True)
    parser.add_argument("--progress-server", default="http://192.168.64.1:8765")
    args = parser.parse_args()
    token = os.environ.get(args.auth_token_env)
    if not token or not args.remote_host:
        parser.error(f"{args.auth_token_env} and --remote-host are required")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    probe = output / "libsr_d2_data_probe.so"
    build_probe(args.remote_host, args.remote_port, args.ssh_key,
                f"{output.parent.name}-{output.name}", probe)
    print("sr-d2 probe-build=PASS", flush=True)
    tables = output / "tables"
    report = capture(args.endpoint, token, probe.read_bytes(), tables, args.cache,
                     max_jobs=128, progress_server=args.progress_server)
    print(f"sr-d2 device-data={report['decision']} words={report['words']} jobs={report['jobs']}")
    return 0 if report["decision"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
