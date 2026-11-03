#!/usr/bin/env python3
"""Offline Linux memory diagnostic; never produces verification evidence.

Compare separate invocations with --plain-packets / --unprepared-images.
PSS accounts for shared pages once, unlike summed worker RSS. Image workers
configure owners but do not execute vectors; execution buffers are additional.
"""
from __future__ import annotations

import argparse
import gc
import json
import os
import time
from pathlib import Path

from armport.io import read_jsonl
from armport.progress_reporting import ProgressReporter
from armport.sr_b3 import load_target_map_index, packet_index
from armport.sr_b3_pipeline import shared_fork_heap
from armport.sr_target_fn import NativeFunctionTargetRunner, SrProductFunctionImage


def memory_kib(pid=None):
    fields = {}
    for line in Path(f'/proc/{pid or os.getpid()}/smaps_rollup').read_text().splitlines():
        key, _, value = line.partition(':')
        if key in ('Rss', 'Pss', 'Private_Dirty'):
            fields[key] = int(value.split()[0])
    return fields


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--packets', type=Path, action='append', default=[])
    parser.add_argument('--plain-packets', action='store_true')
    parser.add_argument('--runner', type=Path)
    parser.add_argument('--image', nargs=2, action='append', default=[],
                        metavar=('LIBRARY', 'ENTRIES'))
    parser.add_argument('--coverage-image', nargs=2, action='append', default=[],
                        metavar=('LIBRARY', 'ENTRIES'))
    parser.add_argument('--instruction-maps', action='store_true',
                        help='also measure the complete instruction indexes used for overlaps')
    parser.add_argument('--unprepared-images', action='store_true')
    parser.add_argument('--workers', type=int, default=4)
    parser.add_argument('--function')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    image_specs = [(library, entries, False) for library, entries in args.image]
    image_specs += [(library, entries, True) for library, entries in args.coverage_image]
    if not args.packets and not image_specs:
        parser.error('provide --packets or --image')
    if args.workers < 1 or args.workers > 64 or (image_specs and not args.runner):
        parser.error('workers must be 1..64; images require --runner')
    reporter = ProgressReporter(script_name='sr-function-memory-profile')
    reporter.report(phase='load frozen memory inputs', progress=0)
    started = time.monotonic()
    baseline = memory_kib()
    by_path = {}
    packets = {}
    if args.plain_packets:
        for path in args.packets:
            records = tuple(read_jsonl(path))
            by_path[path] = records
            for record in records:
                owner = record['function_id']
                if owner in packets:
                    raise ValueError('duplicate packet owner')
                packets[owner] = record
    else:
        packets = packet_index(args.packets, by_path=by_path)
    runner = NativeFunctionTargetRunner(args.runner) if image_specs else None
    images = [SrProductFunctionImage(Path(library), Path(entries), runner, instrumented=instrumented)
              for library, entries, instrumented in image_specs]
    maps = {Path(entries).parent: None for _, entries, _ in image_specs}
    if args.instruction_maps:
        maps = {emit: load_target_map_index(emit) for emit in maps}

    def warm_maps():
        if args.instruction_maps:
            for image, (_, entries, _) in zip(images, image_specs):
                emit = Path(entries).parent
                image.instruction_ranges(emit, maps[emit])

    if not args.unprepared_images:
        for image in images:
            image.prepare_interceptions()
        warm_maps()
    owners = [args.function or min(image.function_ids) for image in images]
    if any(owner not in image.function_ids for image, owner in zip(images, owners)):
        parser.error('selected owner is absent from an image')
    gc.collect()
    loaded = memory_kib()
    setup_seconds = time.monotonic() - started
    reporter.report(phase='measure live fork sharing', progress=50)
    children = []
    try:
        with shared_fork_heap():
            for _ in range(args.workers):
                ready_read, ready_write = os.pipe()
                release_read, release_write = os.pipe()
                pid = os.fork()
                if pid == 0:
                    try:
                        os.close(ready_read)
                        os.close(release_write)
                        # Drop unrelated parent pipe ends inherited by later forks.
                        for _, ready, release in children:
                            os.close(ready)
                            os.close(release)
                        for image, owner in zip(images, owners):
                            image.configure(owner)
                        if args.unprepared_images:
                            warm_maps()
                        os.write(ready_write, b'R')
                        os.read(release_read, 1)
                        os._exit(0)
                    except BaseException:
                        os._exit(1)
                os.close(ready_write)
                os.close(release_read)
                children.append((pid, ready_read, release_write))
        for pid, ready, _ in children:
            if os.read(ready, 1) != b'R':
                raise RuntimeError(f'memory probe child failed: pid={pid}')
        child_memory = [memory_kib(pid) for pid, _, _ in children]
        parent = memory_kib()
        report = dict(diagnostic_only=True, packets=len(packets), images=len(images),
                      workers=args.workers, shared_packet_strings=not args.plain_packets,
                      instruction_maps=args.instruction_maps,
                      parent_prepared_images=not args.unprepared_images,
                      setup_seconds=round(setup_seconds, 3), baseline_kib=baseline,
                      loaded_kib=loaded, parent_with_workers_kib=parent,
                      workers_kib=child_memory,
                      total_pss_kib=parent['Pss']+sum(m['Pss'] for m in child_memory))
    finally:
        for pid, ready, release in children:
            os.close(release)
            os.close(ready)
        for pid, _, _ in children:
            os.waitpid(pid, 0)
        for image in images:
            image.restore()
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2)+'\n')
    private = [m['Private_Dirty']/1024 for m in child_memory]
    print('memory-profile diagnostic-only packets=%d images=%d workers=%d setup_s=%.3f '
          'loaded_pss_mib=%.1f total_pss_mib=%.1f worker_private_mib=%s' % (
              len(packets), len(images), args.workers, setup_seconds,
              loaded['Pss']/1024, report['total_pss_kib']/1024,
              ','.join('%.1f' % value for value in private)), flush=True)
    reporter.report(phase='memory profile complete', progress=100)


if __name__ == '__main__':
    main()
