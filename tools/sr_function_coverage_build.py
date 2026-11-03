#!/usr/bin/env python3
"""Build a separate block-counter image from one SR-B1 emitted library."""

from __future__ import annotations

import argparse
import gzip
import io
import json
import multiprocessing
import os
import shutil
import sys
import time
from collections import defaultdict, deque
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from armport.io import write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_static_stage_cache import StaticStageCache, link_inputs, link_parameters
from armport.sr_coverage_fn import (
    SrCoverageCounters,
    assemble_sources,
    coverage_artifact_identity,
    instrument_coverage_source,
    iter_map_groups,
    link_coverage_image,
)
from armport.sr_target_fn import (
    NativeFunctionTargetRunner,
    SrProductFunctionImage,
    build_native_function_target,
)


DEFAULT_PROGRESS_SERVER = "http://192.168.64.1:8765"


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser(description=__doc__)
    value.add_argument("emit_library", type=Path)
    value.add_argument("-o", "--output-dir", type=Path, required=True)
    value.add_argument("--workers", type=int)
    value.add_argument(
        "--progress-server",
        default=os.environ.get("LOG_SERVER", DEFAULT_PROGRESS_SERVER),
    )
    value.add_argument(
        "--remote-progress", action=argparse.BooleanOptionalAction, default=True,
    )
    return value


def _instrument_function(task):
    source_path, target, records, entry_rvas = task
    if not source_path.is_file():
        raise SystemExit(f"coverage source is missing: {source_path.name}")
    instrumented, blocks = instrument_coverage_source(
        source_path.read_text(encoding="utf-8"), records, entry_rvas=entry_rvas)
    target.write_text(instrumented, encoding="utf-8")
    return target, blocks


def _instrumented_functions(source_dir, coverage_sources, entries, map_path, workers):
    def tasks():
        for symbol, records in iter_map_groups(map_path):
            function_id = str(records[0]["function"])
            yield (source_dir / f"{symbol}.s", coverage_sources / f"{symbol}.s",
                   records, tuple(sorted(entries.get(function_id, ()))))
    if workers == 1:
        for task in tasks():
            yield _instrument_function(task)
        return
    with ProcessPoolExecutor(max_workers=workers,
            mp_context=multiprocessing.get_context('fork')) as pool:
        iterator = iter(tasks())
        pending = deque()
        for _ in range(workers * 2):
            task = next(iterator, None)
            if task is None:
                break
            pending.append(pool.submit(_instrument_function, task))
        while pending:
            yield pending.popleft().result()
            task = next(iterator, None)
            if task is not None:
                pending.append(pool.submit(_instrument_function, task))


def main() -> int:
    args = parser().parse_args()
    if args.workers is not None and args.workers < 1:
        raise SystemExit('workers must be positive')
    args.workers = min(args.workers or min(32, os.cpu_count() or 1),
                       len(os.sched_getaffinity(0)))
    if args.output_dir.exists() and any(args.output_dir.iterdir()):
        raise SystemExit(f"output namespace is not empty: {args.output_dir}")
    source_dir = args.emit_library / "functions"
    map_path = args.emit_library / "sr-map.jsonl.gz"
    entries_path = args.emit_library / "entries.jsonl"
    if not source_dir.is_dir() or not map_path.is_file() or not entries_path.is_file():
        raise SystemExit("emit library is incomplete")
    reporter = ProgressReporter(
        script_name="sr-function-coverage-build", server=args.progress_server,
    ) if args.remote_progress else None
    if reporter is not None:
        reporter.report(stage='sr-b3-coverage-build', phase='bind persistent cache inputs', progress=0)
    cache = StaticStageCache(stage='sr-b3-coverage-build',
        parameters=link_parameters(args.emit_library.name), inputs=link_inputs(args.emit_library),
        script=Path(__file__), files=('coverage-intercepts.S', 'coverage-intercepts.o',
            'coverage-map.jsonl.gz', 'coverage-intercept.so', 'function-target-runner.so',
            'coverage-summary.json'), summary='coverage-summary.json', decision='PASS')
    if cache.restore(args.output_dir) is not None:
        cache.report(reporter, hit=True)
        return 0
    args.output_dir.mkdir(parents=True, exist_ok=True)
    coverage_sources = args.output_dir / "functions"
    coverage_sources.mkdir()
    expected_sources = len(tuple(source_dir.glob("*.s")))
    started = time.monotonic()

    def report(phase: str, progress: float, completed: int = 0, total: int = 0) -> None:
        if reporter is not None:
            elapsed = time.monotonic() - started
            reporter.report({
                "stage": "sr-b3-coverage-build",
                "phase": phase,
                "progress": progress,
                "total_progress_all_tasks": progress,
                "uptime": elapsed,
                "eta": elapsed * (100.0 - progress) / progress if progress else 0.0,
                "items_completed": completed,
                "items_total": total,
                "cpus_active": args.workers if phase in ("instrument", "assemble", "symbols") else 1,
                "cpus_total": args.workers,
            })

    entries: dict[str, set[int]] = defaultdict(set)
    with entries_path.open(encoding="utf-8") as handle:
        for line in handle:
            record = json.loads(line)
            function_id = record.get("function")
            rva = record.get("rva")
            if isinstance(function_id, str) and type(rva) is int:
                entries[function_id].add(rva)

    report("instrument", 0.0)
    sources: list[Path] = []
    all_blocks = []
    groups = 0
    coverage_map_path = args.output_dir / "coverage-map.jsonl.gz"
    with coverage_map_path.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
            with io.TextIOWrapper(compressed, encoding="utf-8", newline="\n") as output:
                for target, blocks in _instrumented_functions(
                        source_dir, coverage_sources, entries, map_path, args.workers):
                    sources.append(target)
                    all_blocks.extend(blocks)
                    for block in blocks:
                        output.write(json.dumps(
                            block.to_record(), sort_keys=True, separators=(",", ":"),
                        ) + "\n")
                    groups += 1
                    if groups % 128 == 0:
                        report(
                            "instrument", 35.0 * groups / max(1, expected_sources),
                            groups, expected_sources,
                        )
    if not sources or groups != len(entries) or groups != expected_sources:
        raise SystemExit(
            f"coverage function ownership differs: map={groups} entries={len(entries)}"
        )
    report("assemble", 35.0, 0, len(sources))
    objects = assemble_sources(
        sources,
        workers=args.workers,
        progress_callback=lambda completed, total: report(
            "assemble", 35.0 + 40.0 * completed / total, completed, total,
        ),
    )
    report("symbols", 75.0, 0, 2 * len(objects))
    image_path = args.output_dir / "coverage-intercept.so"
    def symbol_progress(completed, total):
        report("symbols", 75.0 + 10.0 * completed / max(1, total), completed, total)
        if completed == total:
            report("link", 85.0, 0, 1)
    stubs = link_coverage_image(objects, image_path, workers=args.workers,
        progress_callback=symbol_progress)
    report("audit counters", 90.0, 0, groups)
    runner_path = args.output_dir / "function-target-runner.so"
    build_native_function_target(runner_path)
    runner = NativeFunctionTargetRunner(runner_path)
    image = SrProductFunctionImage(image_path, entries_path, runner)
    patch_summary = image.configure(sorted(image.function_ids)[0])
    image.restore()
    by_function = defaultdict(list)
    for block in all_blocks:
        by_function[block.function_id].append(block)
    for audited, function_id in enumerate(sorted(by_function), 1):
        counters = SrCoverageCounters(image.native_library, by_function[function_id])
        if counters.covered():
            raise SystemExit("coverage image has a nonzero initial counter")
        if audited % 128 == 0:
            report("audit counters", 90.0 + 6.0 * audited / groups, audited, groups)
    report("audit", 96.0, groups, groups)
    summary = {
        "schema_version": 1,
        "decision": "PASS",
        "library": args.emit_library.name,
        "functions": groups,
        "blocks": len(all_blocks),
        "objects": len(objects),
        "intercept_stubs": len(stubs),
        "output_bytes": image_path.stat().st_size,
        "product_bytes_unchanged": True,
        "input_contract": "function_generator_seed_index_ranges_v1",
        "default_budget_seconds_per_function": 60,
        **patch_summary,
    }
    summary["artifact_identity"] = coverage_artifact_identity(
        library=args.emit_library.name,
        functions=groups,
        blocks=len(all_blocks),
        image=image_path,
    )
    write_json(args.output_dir / "coverage-summary.json", summary)
    cache.report(reporter, hit=False, publication=cache.publish(args.output_dir))
    # The instrumented sources and objects only feed the link above; a cache
    # restore never recreates them and no consumer reads them (GiBs per run).
    report("cleanup intermediates", 99.0, groups, groups)
    shutil.rmtree(coverage_sources)
    report("complete", 100.0, groups, groups)
    print(
        f"sr-b3-coverage-build=PASS library={summary['library']} "
        f"functions={groups} blocks={len(all_blocks)} objects={len(objects)}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
