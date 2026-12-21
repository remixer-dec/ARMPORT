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
import sys
import tarfile
from pathlib import Path

from armport.errors import InputError
from armport.io import required_setting
from armport.remote_builder import RemoteBuilder, builder_work_dir

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tools"))
from sr_d2_device_data import capture  # noqa: E402

SOURCES = ("sr_thunk/build-device-data-probe.sh", "sr_thunk/device_data_probe.c",
           "sr_guest_support/support_oracle_abi.h", "sr_guest_support/sr_guest_support_abi.h")


def build_probe(builder: RemoteBuilder, name: str, destination: Path) -> None:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for source in SOURCES:
            archive.add(REPO / "native" / source, arcname=source)
    remote = shlex.quote(builder_work_dir(f"armport-sr-d2-probe/{name}"))

    builder.run(f"test ! -e {remote} && mkdir -p {remote}/.tmp && tar -C {remote} -xf -",
                stdin=buffer.getvalue())
    builder.run(f"cd {remote} && TMPDIR={remote}/.tmp sh sr_thunk/build-device-data-probe.sh "
                f"$PWD/sr_thunk {shlex.quote(required_setting("ARMPORT_WORKER_NDK_ROOT"))} $PWD/out")
    destination.write_bytes(builder.run(f"cat {remote}/out/libsr_d2_data_probe.so"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--auth-token-env", default="ARMPORT_TOKEN")
    parser.add_argument("--remote-host")
    parser.add_argument("--remote-port", type=int)
    parser.add_argument("--ssh-key", type=Path)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("-o", "--output", type=Path, required=True)
    parser.add_argument("--progress-server", default=None)
    args = parser.parse_args()
    token = os.environ.get(args.auth_token_env)
    if not token:
        parser.error(f"{args.auth_token_env} is required")
    try:
        builder = RemoteBuilder.from_env(host=args.remote_host, port=args.remote_port,
                                         key=args.ssh_key, error_code="SR_D2_PROBE_REMOTE")
    except InputError as failure:
        parser.error(str(failure))
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    probe = output / "libsr_d2_data_probe.so"
    try:
        build_probe(builder, f"{output.parent.name}-{output.name}", probe)
    except InputError as failure:
        print(f"sr-d2 probe-build=FAIL reason={failure}", file=sys.stderr)
        return 2
    print("sr-d2 probe-build=PASS", flush=True)
    tables = output / "tables"
    report = capture(args.endpoint, token, probe.read_bytes(), tables, args.cache,
                     max_jobs=128, progress_server=args.progress_server)
    print(f"sr-d2 device-data={report['decision']} words={report['words']} jobs={report['jobs']}")
    return 0 if report["decision"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
