#!/usr/bin/env python3
"""Run the SR-B3 ARM32 source-child contract canary without status polling."""

from __future__ import annotations

import argparse
import os
import struct
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from armport.progress_reporting import ProgressReporter
from armport.sr_function_abi import (
    SR_FUNCTION_INTERCEPT_FUNCTION, SR_FUNCTION_INTERCEPT_IMPORT,
    SR_FUNCTION_INTERCEPT_SENTINEL, SR_FUNCTION_INTERCEPT_SVC, SR_FUNCTION_PAGE_EXECUTE,
    SR_FUNCTION_PAGE_READ, SrFunctionIntercept, SrFunctionPage,
)
from armport.sr_verify_fn import SrFunctionBatch, SrFunctionHttpClient, encode_function_batch


DEFAULT_ENDPOINT = os.environ.get("ARMPORT_ENDPOINT")
FUNCTION_PAGE = 0x1400_1000
TARGET = 0x1400_1800
SENTINEL = 0x0001_0000
IMPORT = FUNCTION_PAGE + 0x1000
STACK = 0x1801_0000
HEAP = 0x2800_0000


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser(description=__doc__)
    value.add_argument("--endpoint", default=DEFAULT_ENDPOINT)
    value.add_argument("--auth-token-env", default="ARMPORT_TOKEN")
    value.add_argument("--cache", type=Path, required=True)
    value.add_argument("-o", "--output-dir", type=Path, required=True)
    value.add_argument(
        "--workers", type=int, default=1,
        help="concurrent fresh function children (default: 1)",
    )
    value.add_argument(
        "--progress-server",
        default=None,
    )
    value.add_argument(
        "--remote-progress", action=argparse.BooleanOptionalAction, default=True,
    )
    value.add_argument("--exclusive-writes-only", action="store_true")
    return value


def page(address: int, code: bytes = b"") -> SrFunctionPage:
    contents = bytearray(4096)
    contents[:len(code)] = code
    return SrFunctionPage(
        address,
        bytes(contents),
        permissions=SR_FUNCTION_PAGE_READ | SR_FUNCTION_PAGE_EXECUTE,
    )


def branch_word(source: int, target: int, *, link: bool) -> bytes:
    displacement = target - (source + 8)
    if displacement % 4 or not -(1 << 25) <= displacement < (1 << 25):
        raise ValueError("synthetic branch is out of range")
    word = (0xEB000000 if link else 0xEA000000) | ((displacement >> 2) & 0xFFFFFF)
    return struct.pack("<I", word)


def batch(
    function_id: int,
    code: bytes,
    intercepts: tuple[SrFunctionIntercept, ...],
    call_returns: tuple[int, ...] = (),
    *,
    thumb: bool = False,
) -> bytes:
    pages = [page(SENTINEL)]
    if any(item.guest_address == IMPORT for item in intercepts):
        pages.append(page(IMPORT))
    pages.extend((
        page(FUNCTION_PAGE, code),
        SrFunctionPage(STACK, None, size=4096),
        SrFunctionPage(HEAP, None, size=4096),
    ))
    return encode_function_batch(SrFunctionBatch(
        function_id=function_id,
        function_entry=FUNCTION_PAGE | int(thumb),
        function_low=FUNCTION_PAGE,
        function_high=FUNCTION_PAGE + len(code),
        return_sentinel=SENTINEL,
        vector_seed=0xB300_0000_0000_0000 + function_id,
        first_vector_index=0,
        vector_count=8,
        pages=tuple(sorted(pages, key=lambda item: item.guest_address)),
        intercepts=tuple(sorted(intercepts, key=lambda item: (item.guest_address, item.isa))),
        call_returns=call_returns,
        stack_low=STACK,
        stack_high=STACK + 4096,
        heap_low=HEAP,
        heap_high=HEAP + 4096,
        max_events_per_vector=8,
    ))


def canaries() -> tuple[tuple[str, bytes, tuple[str, ...]], ...]:
    sentinel = SrFunctionIntercept(
        SENTINEL, 1, SR_FUNCTION_INTERCEPT_SENTINEL, SENTINEL,
    )
    target = SrFunctionIntercept(
        TARGET, 1, SR_FUNCTION_INTERCEPT_FUNCTION, TARGET,
    )
    imported = SrFunctionIntercept(
        IMPORT, 1, SR_FUNCTION_INTERCEPT_IMPORT, IMPORT,
    )
    svc = SrFunctionIntercept(
        FUNCTION_PAGE + 4, 1, SR_FUNCTION_INTERCEPT_SVC, FUNCTION_PAGE + 4,
    )
    add_return = bytes.fromhex("010080e21eff2fe1")
    call_code = (
        bytes.fromhex("00402de9")
        + branch_word(FUNCTION_PAGE + 4, TARGET, link=True)
        + bytes.fromhex("010080e20080bde8")
    )
    tail_code = branch_word(FUNCTION_PAGE, TARGET, link=False)
    svc_import_code = (
        bytes.fromhex("00402de9000000ef")
        + branch_word(FUNCTION_PAGE + 8, IMPORT, link=True)
        + bytes.fromhex("0080bde8")
    )
    return (
        ("return", batch(1, add_return, (sentinel,)), ("return",)),
        (
            "call",
            batch(2, call_code, (sentinel, target), (FUNCTION_PAGE + 8,)),
            ("call", "return"),
        ),
        ("tail", batch(3, tail_code, (sentinel, target)), ("tail_call", "return")),
        (
            "svc-import",
            batch(
                4,
                svc_import_code,
                (sentinel, imported, svc),
                (FUNCTION_PAGE + 12,),
            ),
            ("svc", "import", "return"),
        ),
    )


def exclusive_write_canaries():
    sentinel = SrFunctionIntercept(SENTINEL, 1, SR_FUNCTION_INTERCEPT_SENTINEL, SENTINEL)
    # A32 writes an untouched stack page between LDREX and STREX to the heap.
    arm = struct.pack("<6I", 0xe3a0230a, 0xe1923f9f, 0xe2233001, 0xe50d3004, 0xe1820f93, 0xe12fff1e)
    # Thumb repeats on the same heap word across an intercepted SVC. Each
    # sequence flips bit zero and leaves the STREX status in r0.
    thumb_pair = bytes.fromhex("4ff0205252e8003f83f0010342e80030")
    thumb = bytes.fromhex("00b5") + thumb_pair + bytes.fromhex("00df") + thumb_pair + bytes.fromhex("00bd")
    svc_pc = FUNCTION_PAGE + 2 + len(thumb_pair)
    svc = SrFunctionIntercept(svc_pc, 2, SR_FUNCTION_INTERCEPT_SVC, svc_pc)
    return (
        ("strex-arm", batch(5, arm, (sentinel,)), ("return",)),
        ("strex-thumb", batch(6, thumb, (sentinel, svc), thumb=True), ("svc", "return")),
    )


def exclusive_writes_match(result, *, thumb: bool):
    if result.final.core[0] != 0:
        return False
    heap_writes = [
        tuple((address, byte) for address, byte in event.memory_delta if HEAP <= address < HEAP + 4096)
        for event in result.events
    ]
    final_byte = result.final.core[3] & 0xff
    expected = [((HEAP, final_byte),)]
    if thumb:
        if result.events[0].arguments[0] != 0:
            return False
        expected.insert(0, ((HEAP, final_byte ^ 1),))
    return heap_writes == expected


def main() -> int:
    args = parser().parse_args()
    token = os.environ.get(args.auth_token_env)
    if not token:
        raise SystemExit(f"missing {args.auth_token_env}")
    if args.output_dir.exists() and any(args.output_dir.iterdir()):
        raise SystemExit(f"output namespace is not empty: {args.output_dir}")
    args.output_dir.mkdir(parents=True, exist_ok=True)
    reporter = (
        ProgressReporter(script_name="sr-function-worker-canary", server=args.progress_server)
        if args.remote_progress else None
    )
    client = SrFunctionHttpClient(
        args.endpoint, token, args.cache, cache_read_policy="fresh",
    )
    if not 1 <= args.workers <= client.max_concurrency:
        raise SystemExit(
            f"--workers must be between 1 and advertised maximum {client.max_concurrency}"
    )
    values = exclusive_write_canaries() if args.exclusive_writes_only else canaries()
    progress_lock = threading.Lock()
    case_progress = [0.0] * len(values)

    def execute_canary(value: tuple[int, tuple[str, bytes, tuple[str, ...]]]):
        index, (label, encoded, expected) = value

        def progress(event, *, offset=index):
            if reporter is None:
                return None
            value = dict(event)
            value["stage"] = f"sr-b3-canary:{label}:{value.get('phase', '')}"
            with progress_lock:
                case_progress[offset] = max(
                    case_progress[offset], float(value.get("progress", 0.0)),
                )
                value["total_progress_all_tasks"] = sum(case_progress) / len(values)
                return reporter.report(value)

        result, hit, seconds = client.execute(
            encoded, run_label=f"sr-b3-{label}", progress_callback=progress,
        )
        sequences = {tuple(event.kind for event in item.events) for item in result.results}
        decision = result.status == 0 and result.vector_runs == 8 and sequences == {expected}
        if decision and args.exclusive_writes_only:
            decision = all(exclusive_writes_match(item, thumb=label == "strex-thumb") for item in result.results)
        return {
            "label": label,
            "decision": "PASS" if decision else "FAIL",
            "vectors": result.vector_runs,
            "event_sequences": len(sequences),
            "cache_hit": hit,
            "seconds": round(seconds, 6),
        }

    indexed = tuple(enumerate(values))
    if args.workers == 1:
        summaries = [execute_canary(value) for value in indexed]
    else:
        with ThreadPoolExecutor(
            max_workers=args.workers, thread_name_prefix="sr-b3-device",
        ) as pool:
            summaries = list(pool.map(execute_canary, indexed))
    decision = "PASS" if all(
        item["decision"] == "PASS" for item in summaries
    ) else "FAIL"
    from armport.io import write_json
    write_json(args.output_dir / "canary-summary.json", {
        "schema_version": 1,
        "decision": decision,
        "cases": summaries,
        "vectors": sum(item["vectors"] for item in summaries),
        "cache_hits": sum(bool(item["cache_hit"]) for item in summaries),
        "workers": args.workers,
        "exact_pc_promotion": {"numerator": 0, "denominator": 0},
    })
    print(
        f"sr-b3-worker-canary={decision} cases={sum(item['decision'] == 'PASS' for item in summaries)}/{len(values)} "
        f"vectors={sum(item['vectors'] for item in summaries)} cache_hits="
        f"{sum(bool(item['cache_hit']) for item in summaries)} workers={args.workers}"
    )
    return 0 if decision == "PASS" else 2


if __name__ == "__main__":
    sys.exit(main())
