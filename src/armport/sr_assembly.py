"""Assemble emitted functions and bind their object code to map records."""

from __future__ import annotations

import gzip
import json
import os
import shutil
import struct
import subprocess
import tempfile
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from .errors import ToolchainError
from .sr_emission_batch import BatchObject, batch_source
from .sr_emission_object import emission_object_map
from .sr_map_records import OwnerRecords


def _assemble_one(arguments: tuple[str, str, str]) -> tuple[str, str | None]:
    assembler, source, output = arguments
    completed = subprocess.run(
        [assembler, "-march=armv8-a", "-o", output, source],
        check=False, capture_output=True, text=True,
    )
    if completed.returncode:
        detail = next((line for line in completed.stderr.splitlines() if "Error" in line),
                      completed.stderr.strip()[:200])
        return source, detail or f"assembler exited with status {completed.returncode}"
    return source, None


_ASSEMBLY_BATCH_SIZE = 128
_ASSEMBLY_BATCH_MAX_SOURCE_BYTES = 512 * 1024


def _assemble_batch(sources: Sequence[Path], assembler: str, keep_map: bool):
    """Use isolated sections when possible and retain standalone diagnostics."""
    maps, failures, unstripped = {}, [], []
    batch = []
    for source in sources:
        # Give large owners directly to GAS. Avoid retaining and rewriting
        # their source text in Python while the other owners are batched.
        if len(sources) == 1 or source.stat().st_size > _ASSEMBLY_BATCH_MAX_SOURCE_BYTES:
            unstripped.append(source)
            continue
        text = batch_source(source.read_text(encoding="utf-8"), len(batch))
        if text is None:
            unstripped.append(source)
        else:
            batch.append((source, text))
    if len(batch) > 1:
        with tempfile.TemporaryDirectory(prefix=".sr-assembly-", dir=sources[0].parent) as temporary:
            folder = Path(temporary)
            source_path = folder / "batch-input.s"
            object_path = folder / "batch-input.o"
            outputs = folder / "owners"
            outputs.mkdir()
            with source_path.open("w", encoding="utf-8") as stream:
                stream.writelines(text for _, text in batch)
            _, error = _assemble_one((assembler, str(source_path), str(object_path)))
            if error is None:
                try:
                    obj = BatchObject(object_path.read_bytes())
                    for index, (source, _) in enumerate(batch):
                        maps[source.stem] = obj.owner_map(index)
                        (outputs / source.with_suffix(".o").name).write_bytes(
                            obj.owner_object(index, keep_map=keep_map))
                except (IndexError, KeyError, ValueError, struct.error):
                    maps.clear()
                else:
                    for source, _ in batch:
                        path = source.with_suffix(".o")
                        (outputs / path.name).replace(path)
                    batch.clear()
    unstripped.extend(source for source, _ in batch)
    for source in unstripped:
        _, detail = _assemble_one((assembler, str(source), str(source.with_suffix(".o"))))
        if detail is not None:
            failures.append({"source": source.name, "error": detail})
    return failures, maps, [source.with_suffix(".o") for source in unstripped]


def _assemble_all(
    sources: Sequence[Path],
    *,
    assembler: str,
    workers: int | None,
    keep_map: bool = True,
    progress_callback: Callable[[int, int], object] | None = None,
) -> dict[str, Any]:
    executable = shutil.which(assembler)
    if executable is None:
        raise ToolchainError(f"SR_EMIT_ASSEMBLER_MISSING: {assembler}")
    batches = [sources[index:index + _ASSEMBLY_BATCH_SIZE]
               for index in range(0, len(sources), _ASSEMBLY_BATCH_SIZE)]
    failures: list[dict[str, str]] = []
    maps = {}
    unstripped = []
    completed = 0
    if progress_callback is not None:
        progress_callback(0, len(sources))
    with ThreadPoolExecutor(max_workers=workers or os.cpu_count() or 1) as pool:
        futures = {pool.submit(_assemble_batch, batch, executable, keep_map): len(batch)
                   for batch in batches}
        for future in as_completed(futures):
            batch_failures, batch_maps, batch_unstripped = future.result()
            failures.extend(batch_failures)
            maps.update(batch_maps)
            unstripped.extend(batch_unstripped)
            completed += futures[future]
            if progress_callback is not None:
                progress_callback(completed, len(sources))
    failures.sort(key=lambda item: item["source"])
    return {"assembled": len(sources) - len(failures), "failures": failures,
            "object_maps": maps, "unstripped": sorted(unstripped)}


def _strip_map_batch(objects: Sequence[Path], ar: str, objcopy: str) -> None:
    # GNU objcopy strips each member of a regular archive. Preserve the
    # per-function object boundary consumed by B2, the linker and replay.
    with tempfile.TemporaryDirectory(prefix=".sr-strip-", dir=objects[0].parent) as temporary:
        scratch = Path(temporary)
        original, stripped = scratch / "input.a", scratch / "output.a"
        commands = (
            [ar, "rcD", str(original), *(str(path.resolve()) for path in objects)],
            [objcopy, "--remove-section=.sr_map", str(original), str(stripped)],
            [ar, "x", str(stripped)],
        )
        for command in commands:
            completed = subprocess.run(
                command, cwd=scratch, check=False, capture_output=True, text=True,
            )
            if completed.returncode:
                detail = completed.stderr.strip().splitlines()[-1:] or ["tool failed"]
                raise ToolchainError(f"SR_C7_STRIP: {objects[0].name}: {detail[0]}")
        if any(not (scratch / path.name).is_file() for path in objects):
            raise ToolchainError("SR_C7_STRIP: archive extraction lost function objects")
        for path in objects:
            (scratch / path.name).replace(path)


def _strip_instruction_map_sections(function_dir: Path, progress_callback=None, *, workers=1) -> int:
    """Remove maps from per-function objects in bounded archive batches."""

    return _strip_map_objects(sorted(function_dir.glob("*.o")), progress_callback, workers=workers)


def _strip_map_objects(objects, progress_callback=None, *, workers=1) -> int:
    if not objects:
        return 0
    objcopy = shutil.which("aarch64-linux-gnu-objcopy") or shutil.which("llvm-objcopy") or shutil.which("objcopy")
    ar = shutil.which("aarch64-linux-gnu-ar") or shutil.which("llvm-ar") or shutil.which("ar")
    if objcopy is None or ar is None:
        raise ToolchainError("SR_C7_STRIP: objcopy and ar are required")
    batches = [objects[index:index + 128] for index in range(0, len(objects), 128)]
    if progress_callback is not None:
        progress_callback(0, len(objects))
    completed = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_strip_map_batch, batch, ar, objcopy): len(batch) for batch in batches}
        for future in as_completed(futures):
            future.result()
            completed += futures[future]
            if progress_callback is not None:
                progress_callback(completed, len(objects))
    return completed


def _attach_host_ranges(
    function_dir: Path,
    records: list[dict[str, Any]],
    *,
    object_maps=None,
    progress_callback: Callable[[int, int], object] | None = None,
) -> None:
    """Read each object's .sr_map section and bind host offsets to the records."""

    by_symbol: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        by_symbol[record["symbol"]].append(record)
    if progress_callback is not None:
        progress_callback(0, len(by_symbol))
    for completed, (symbol, items) in enumerate(by_symbol.items(), 1):
        _bind_object_map(function_dir, symbol, items, object_maps)
        if progress_callback is not None:
            progress_callback(completed, len(by_symbol))


def _attach_owner_host_ranges(
    function_dir: Path,
    owners: Sequence[OwnerRecords],
    *,
    object_maps=None,
    progress_callback: Callable[[int, int], object] | None = None,
) -> None:
    """``_attach_host_ranges`` for compact owners, one materialized owner at a time."""
    owners = [owner for owner in owners if len(owner)]
    if progress_callback is not None:
        progress_callback(0, len(owners))
    for completed, owner in enumerate(owners, 1):
        rows = list(owner)
        _bind_object_map(function_dir, owner.symbol, rows, object_maps)
        owner.bind_host(rows)
        if progress_callback is not None:
            progress_callback(completed, len(owners))


def _bind_object_map(function_dir: Path, symbol: str, items: Sequence[dict[str, Any]],
                     object_maps) -> None:
    bound = object_maps.get(symbol) if object_maps is not None else None
    data, text_size, region_symbols = bound if bound is not None else emission_object_map(
        function_dir / f"{symbol}.o")
    if len(data) != 20 * len(items):
        raise ToolchainError(f"SR_EMIT_MAP: {symbol}.o map size differs")
    for (guest, _isa, _size, _reserved, start, end, _template), record in zip(
        struct.iter_unpack("<IBBHIII", data), items, strict=True,
    ):
        if guest != record["guest_pc"]:
            raise ToolchainError(f"SR_EMIT_MAP: {symbol}.o map order differs")
        record["host_start"] = start
        record["host_end"] = end
        if 'engine_region' in record:
            region = record['engine_region']
            if 'guard_symbol' in region:
                guard = region_symbols.get(region.pop('guard_symbol'))
                if guard != start or end - start < 4:
                    raise ToolchainError(f'SR_EMIT_MAP: {symbol}.o has invalid region guard')
                region['guard_offset'] = guard - start
            cold = region_symbols.get(region.pop('cold_symbol'))
            outlined = region.get('outlined') is True
            cold_end = (region_symbols.get(region.pop('cold_end_symbol')) if outlined else None)
            if (cold is None or (not outlined and not record['host_start'] <= cold < record['host_end'])
                    or (outlined and (cold_end is None or not record['host_end'] <= cold < cold_end <= text_size))):
                raise ToolchainError(f'SR_EMIT_MAP: {symbol}.o has invalid cold entry')
            region['cold_offset'] = cold - record['host_start']
            if outlined:
                region['cold_end_offset'] = cold_end-record['host_start']
            if 'observation_symbol' in region:
                observed = region_symbols.get(region.pop('observation_symbol'))
                if (observed is None or not record['host_start'] < observed <
                        (record['host_end'] if outlined else cold)):
                    raise ToolchainError(f'SR_EMIT_MAP: invalid SIMD observation point in {symbol}')
                region['observation_offset'] = observed - record['host_start']


def _write_jsonl_gz(path: Path, records: Iterable[Mapping[str, Any]]) -> None:
    with gzip.GzipFile(path, "wb", mtime=0) as raw:
        for record in records:
            raw.write((json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8"))
