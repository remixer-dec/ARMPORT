#!/usr/bin/env python3
"""Link one SR-B1 library into the non-promotable SR-B3 interception image."""

from __future__ import annotations

import argparse
import ctypes
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

from armport.io import write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_static_stage_cache import StaticStageCache, link_inputs, link_parameters
from armport.sr_target_fn import (
    NativeFunctionTargetRunner,
    SrProductFunctionImage,
    build_native_function_target,
)


DEFAULT_PROGRESS_SERVER = "http://192.168.64.1:8765"
_SYMBOL = re.compile(r"^sr_[A-Za-z0-9_.$]+$")


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser(description=__doc__)
    value.add_argument("emit_library", type=Path)
    value.add_argument("-o", "--output-dir", type=Path, required=True)
    value.add_argument("--progress-server", default=os.environ.get(
        "LOG_SERVER", DEFAULT_PROGRESS_SERVER,
    ))
    value.add_argument(
        "--remote-progress", action=argparse.BooleanOptionalAction, default=True,
    )
    return value


def report(reporter: ProgressReporter | None, **value: object) -> None:
    if reporter is not None:
        reporter.report({"stage": "sr-b3-target-link", **value})


def undefined_symbols(objects: tuple[Path, ...], nm: str) -> set[str]:
    values: set[str] = set()
    for offset in range(0, len(objects), 200):
        completed = subprocess.run(
            [nm, "-u", *(str(path) for path in objects[offset:offset + 200])],
            check=False,
            capture_output=True,
            text=True,
        )
        if completed.returncode:
            detail = next(
                (line.strip() for line in completed.stderr.splitlines() if line.strip()),
                "symbol scan failed",
            )
            raise SystemExit(f"target link symbol scan failed: {detail}")
        for line in completed.stdout.splitlines():
            fields = line.split()
            if fields and _SYMBOL.fullmatch(fields[-1]):
                values.add(fields[-1])
    return values


def stub_source(symbols: tuple[str, ...], *, region_policy=False) -> str:
    lines = [".arch armv8-a", ".text", ".p2align 2"]
    for symbol in symbols:
        lines.extend((
            f".global {symbol}",
            f".type {symbol}, %function",
            f"{symbol}:",
            "brk #0x8b30",
            f".size {symbol}, .-{symbol}",
        ))
    if region_policy:
        lines.extend(('.data', '.p2align 2', '.global sr_rt_region_cache_enabled',
                      '.type sr_rt_region_cache_enabled, %object',
                      'sr_rt_region_cache_enabled:', '.word 1',
                      '.size sr_rt_region_cache_enabled, 4'))
    lines.extend(('.section .note.GNU-stack,"",%progbits', ""))
    return "\n".join(lines)


def main() -> int:
    args = parser().parse_args()
    if args.output_dir.exists() and any(args.output_dir.iterdir()):
        raise SystemExit(f"output namespace is not empty: {args.output_dir}")
    functions = args.emit_library / "functions"
    objects = tuple(sorted(functions.glob("*.o")))
    if not objects or not (args.emit_library / "entries.jsonl").is_file():
        raise SystemExit("emit library is incomplete")
    nm = shutil.which("aarch64-linux-gnu-nm")
    compiler = shutil.which("gcc")
    if nm is None or compiler is None:
        raise SystemExit("AArch64 nm and gcc are required")
    reporter = ProgressReporter(
        script_name="sr-function-target-link", server=args.progress_server,
    ) if args.remote_progress else None
    report(reporter, phase='bind persistent cache inputs', progress=0)
    cache = StaticStageCache(stage='sr-b3-target-link',
        parameters=link_parameters(args.emit_library.name), inputs=link_inputs(args.emit_library),
        script=Path(__file__), files=('intercepts.S', 'product-intercept.so',
            'function-target-runner.so', 'link-summary.json'),
        summary='link-summary.json', decision='PASS')
    if cache.restore(args.output_dir) is not None:
        cache.report(reporter, hit=True)
        return 0
    args.output_dir.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    report(reporter, phase="scan", progress=0.0, items_completed=0,
           items_total=len(objects))
    undefined = undefined_symbols(objects, nm)
    defined = set()
    with (args.emit_library / "entries.jsonl").open(encoding="utf-8") as handle:
        for line in handle:
            import json
            record = json.loads(line)
            symbol = record.get("symbol")
            if isinstance(symbol, str):
                defined.add(symbol)
    unresolved_product = tuple(sorted(
        symbol for symbol in undefined
        if symbol.startswith(("sr_f_", "sr_fc_")) and symbol not in defined
    ))
    if unresolved_product:
        raise SystemExit(
            f"target link has {len(unresolved_product)} unresolved product symbols"
        )
    region_policy = 'sr_rt_region_cache_enabled' in undefined
    stubs = tuple(sorted(
        symbol for symbol in undefined
        if not symbol.startswith(("sr_f_", "sr_fc_")) and symbol != 'sr_rt_region_cache_enabled'
    ))
    if any(not symbol.startswith(("sr_thunk_", "sr_dispatch_")) and
           symbol not in {"sr_resume", "sr_svc", "sr_setjmp"} for symbol in stubs):
        raise SystemExit("target link found an unsupported runtime symbol class")
    report(reporter, phase="scan", progress=20.0,
           items_completed=len(objects), items_total=len(objects))
    source = args.output_dir / "intercepts.S"
    response = args.output_dir / "objects.rsp"
    output = args.output_dir / "product-intercept.so"
    source.write_text(stub_source(stubs, region_policy=region_policy), encoding="utf-8")
    response.write_text(
        "\n".join(str(path.resolve()) for path in objects) + "\n",
        encoding="utf-8",
    )
    report(reporter, phase="link", progress=25.0,
           items_completed=0, items_total=1)
    completed = subprocess.run(
        [
            compiler,
            "-shared",
            "-fPIC",
            "-nostdlib",
            "-march=armv8-a",
            "-Wl,-Bsymbolic,--no-undefined,--build-id=none",
            str(source),
            f"@{response}",
            "-o",
            str(output),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode:
        detail = next(
            (line.strip() for line in completed.stderr.splitlines() if line.strip()),
            "product interception link failed",
        )
        raise SystemExit(f"target link failed: {detail}")
    report(reporter, phase="entry-audit", progress=85.0,
           items_completed=0, items_total=1)
    runner_path = args.output_dir / "function-target-runner.so"
    build_native_function_target(runner_path)
    runner = NativeFunctionTargetRunner(runner_path)
    image = SrProductFunctionImage(
        output, args.emit_library / "entries.jsonl", runner,
    )
    patch_summary = image.configure(sorted(image.function_ids)[0])
    image.restore()
    brk = int(0xD4200000 | (0x8B30 << 5)).to_bytes(4, "little")
    invalid_stubs = sum(
        ctypes.string_at(image.symbol_address(symbol), 4) != brk
        for symbol in stubs
    )
    if invalid_stubs:
        raise SystemExit(f"target link has {invalid_stubs} invalid intercept stubs")
    elapsed = time.monotonic() - started
    summary = {
        "schema_version": 1,
        "decision": "PASS",
        "promotion": "BLOCKED_ON_SR_B2_SR_A9_SR_C2",
        "library": args.emit_library.name,
        "objects": len(objects),
        "entry_symbols": len(defined),
        "intercept_stubs": len(stubs),
        "validated_stub_sites": len(stubs),
        **patch_summary,
        "function_dependencies": sum(symbol.startswith("sr_f_") for symbol in undefined),
        "continuation_dependencies": sum(symbol.startswith("sr_fc_") for symbol in undefined),
        "output_bytes": output.stat().st_size,
        "seconds": round(elapsed, 6),
    }
    write_json(args.output_dir / "link-summary.json", summary)
    cache.report(reporter, hit=False, publication=cache.publish(args.output_dir))
    report(reporter, phase="complete", progress=100.0,
           items_completed=1, items_total=1)
    print(
        f"sr-b3-target-link=PASS library={summary['library']} "
        f"objects={summary['objects']} stubs={summary['intercept_stubs']} "
        f"output_bytes={summary['output_bytes']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
