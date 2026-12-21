#!/usr/bin/env python3
"""Link a native-integration SR kit for Linux aarch64/glibc (LX-02/LX-05).

Local mode links with the host toolchain against generated EGL/GLES stubs and
can run the headless boot gate (first EGL call, zero platform misses). Remote
mode runs the same staged build on the TrimUI builder (glibc 2.31, device
mirror, SDL2 from the TrimUI SDK), retrieves the result into a fresh namespace
and applies the D-LX-1 ELF gate. The link kit is never modified.
"""

from __future__ import annotations

import argparse
import shlex
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path

from armport.errors import ArmportError, InputError
from armport.io import env_setting, write_json
from armport.progress_reporting import ProgressReporter
from armport.remote_builder import RemoteBuilder, builder_work_dir
from armport.sr_linux_build import (
    GLIBC_FLOOR, audit_linux_elf, audit_linux_product, build_linux_product,
    run_headless_boot, stage_linux_build, write_headless_gl_stubs,
)



def _trimui_layout() -> tuple[dict[str, str], tuple[str, ...]]:
    """TrimUI builder layout: device mirror for linking, SDK headers for SDL2
    only. glibc/libstdc++ come from the container (2.31)."""

    device = (env_setting("ARMPORT_LINUX_BUILDER_DEVICE_DIR") or "/opt/trimui-device").rstrip("/")
    sysroot = (env_setting("ARMPORT_LINUX_BUILDER_SYSROOT") or "/opt/trimui-sysroot").rstrip("/")
    environment = {
        "SR_LINUX_LIBRARY_PATH": f"{device}/devlinks",
        "SR_LINUX_RPATH_LINK": f"{device}/rpathlink",
        "SR_LINUX_LAUNCHER_CFLAGS": f"-I{sysroot}/usr/include/SDL2",
        "SR_LINUX_LAUNCHER_LIBS": f"-L{device}/devlinks -Wl,-rpath-link,{device}/rpathlink -lSDL2 -lEGL",
        "SR_LINUX_INCLUDE_PATH": "./host-include",
    }
    # Only these SDK headers are exposed; the rest of the sysroot is glibc 2.23-era.
    # zlib 1.2.8 matches the device's libz.so.1.2.8 (dlopen'ed by the marshal bridge).
    return environment, (f"{sysroot}/usr/include/zlib.h", f"{sysroot}/usr/include/zconf.h")


def _summary(audit: dict) -> str:
    reasons = ",".join(f"{k}:{v}" for k, v in sorted(audit["reason_counts"].items())) or "none"
    return (f"audit={audit['decision']} libraries={audit['libraries']} "
            f"glibc_floor={audit['glibc_floor']} glibc_max={audit['glibc_max']} reasons={reasons}")


def _remote_build(args: argparse.Namespace, output: Path) -> None:
    remote = RemoteBuilder.from_env(host=args.remote_host, port=args.remote_port,
                                    key=args.ssh_key, error_code="SR_LINUX_REMOTE",
                                    prefix="ARMPORT_LINUX_BUILDER")
    remote_root = args.remote_root or builder_work_dir("armport-linux", prefix="ARMPORT_LINUX_BUILDER")
    remote_dir = f"{remote_root.rstrip('/')}/{output.parent.name}-{output.name}"
    quoted = shlex.quote(remote_dir)
    staging = output / "staging"
    with tempfile.TemporaryFile(dir=output) as buffer:
        with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
            archive.add(staging, arcname=".")
        buffer.seek(0)
        remote.run(f"test ! -e {quoted} && mkdir -p {quoted} && tar -C {quoted} -xf -", stdin=buffer)
    # The builder's work directory shares a nearly full host disk: the directory
    # created above is removed on every exit; logs and results come back first.
    shutil.rmtree(staging)
    try:
        layout, sdk_headers = _trimui_layout()
        environment = " ".join(f"{name}={shlex.quote(value)}" for name, value in layout.items())
        try:
            remote.run(
                f"cd {quoted} && mkdir -p compiler-temp host-include && "
                f"cp {shlex.join(sdk_headers)} host-include/ && "
                f"TMPDIR={quoted}/compiler-temp {environment} sh ./build-linux.sh ./kit ./platform "
                "./out ./product-build.conf >build.stdout.log 2>build.stderr.log; result=$?; "
                f"cat {quoted}/build.stderr.log >&2; exit $result")
        finally:
            for log in ("build.stdout.log", "build.stderr.log"):
                (output / log).write_bytes(remote.run(f"cat {quoted}/{log} 2>/dev/null || true"))
        payload = remote.run(f"tar -C {quoted}/out -cf - libraries build-record.tsv "
                             f"$(test -f {quoted}/out/mbexp && echo mbexp)")
    finally:
        remote.run(f"rm -rf {quoted}")
    destination = output / "out"
    destination.mkdir()
    with tempfile.TemporaryFile(dir=output) as buffer:
        buffer.write(payload)
        buffer.seek(0)
        with tarfile.open(fileobj=buffer, mode="r") as archive:
            archive.extractall(destination, filter="data")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--link-kit", type=Path, required=True)
    parser.add_argument("-o", "--output-dir", type=Path, required=True)
    parser.add_argument("--remote", action="store_true",
                        help="link on the TrimUI builder (implied by --remote-host)")
    parser.add_argument("--remote-host", help="default: ARMPORT_LINUX_BUILDER_HOST")
    parser.add_argument("--remote-port", type=int,
                        help="default: ARMPORT_LINUX_BUILDER_PORT or 2222")
    parser.add_argument("--ssh-key", type=Path, help="default: ARMPORT_LINUX_BUILDER_SSH_KEY")
    parser.add_argument("--remote-root", help="builder directory for build namespaces "
                        "(default: armport-linux in ARMPORT_LINUX_BUILDER_WORK_DIR)")
    parser.add_argument("--headless", action="store_true",
                        help="local mode: boot to the first EGL call (LX-05 headless gate)")
    parser.add_argument("--game-files", type=Path, help="unpacked game folder for --headless")
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--progress-server", default=None)
    args = parser.parse_args()
    args.remote = args.remote or args.remote_host is not None

    output = args.output_dir.resolve()
    if output.exists():
        print(f"sr-linux=FAIL reason=output namespace already exists: {output}", file=sys.stderr)
        return 2
    reporter = ProgressReporter(script_name="sr-linux-build", server=args.progress_server)

    def progress(phase: str, value: float) -> None:
        reporter.report({"stage": "sr-linux", "phase": phase, "progress": value,
                         "total_progress_all_tasks": value, "cpus_active": 1, "cpus_total": 1})

    try:
        if args.headless and (args.remote or args.game_files is None):
            raise InputError("SR_LINUX_HEADLESS: local mode with --game-files required")
        output.parent.mkdir(parents=True, exist_ok=True)
        progress("stage", 0.0)
        if args.remote:
            output.mkdir()
            product = stage_linux_build(args.link_kit, output / "staging")
            progress("remote-link", 20.0)
            _remote_build(args, output)
            floor = GLIBC_FLOOR
        else:
            output.mkdir()
            write_headless_gl_stubs(args.link_kit.resolve(), output / "gl-stubs")
            progress("local-link", 20.0)
            product = build_linux_product(args.link_kit, output, library_path=output / "gl-stubs")
            floor = None  # host glibc; only builder links are held to D-LX-1's floor
        progress("audit", 80.0)
        libraries = output / "out" / "libraries"
        audit = audit_linux_product(libraries, product, glibc_floor=floor)
        launcher = output / "out" / "mbexp"
        if launcher.is_file():
            row = audit_linux_elf(launcher, glibc_floor=floor or (99, 99))
            audit["rows"].append(row)
            for code, count in row["reason_counts"].items():
                audit["reason_counts"][code] = audit["reason_counts"].get(code, 0) + count
            audit["decision"] = "FAIL" if audit["reason_counts"] else audit["decision"]
        write_json(output / "audit.json", audit)
        print(f"sr-linux-link=PASS launcher={'BUILT' if launcher.is_file() else 'SKIPPED'} "
              + _summary(audit))
        decision = audit["decision"]
        if args.headless and decision == "PASS":
            progress("headless-boot", 90.0)
            boot = run_headless_boot(libraries, product, output / "headless",
                                     game_files=args.game_files.resolve(),
                                     gl_stubs=output / "gl-stubs", timeout=args.timeout)
            write_json(output / "headless.json", boot)
            print(f"sr-linux-headless={boot['decision']} first_platform_call="
                  f"{boot['first_platform_call'] or '-'} platform_misses={boot['platform_misses']} "
                  f"failure={boot['platform_failure'] or '-'}")
            decision = boot["decision"]
    except (ArmportError, OSError) as failure:
        print(f"sr-linux=FAIL reason={failure}", file=sys.stderr)
        progress("failed", 100.0)
        return 2
    progress("complete" if decision == "PASS" else "gate-failed", 100.0)
    return 0 if decision == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
