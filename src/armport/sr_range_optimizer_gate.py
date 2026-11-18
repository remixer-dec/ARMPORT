"""Determinism and size gate for SR-B4 emission namespaces."""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Final

from elftools.elf.elffile import ELFFile

from .errors import InputError
from .io import read_json, write_json
from .sr_function import validate_range_optimizer_size_scope
from .sr_range_optimizer import read_range_optimizer_report


MBEXP_BASELINE_TEXT_BYTES: Final = 18_173_552
MBEXP_BASELINE_INSTRUCTIONS_PER_PC: Final = 5.34


def _progress(
    callback: Callable[[Mapping[str, Any]], object] | None,
    *,
    started: float,
    phase: str,
    progress: float,
    completed: int = 0,
    total: int = 0,
) -> None:
    if callback is None:
        return
    elapsed = time.monotonic() - started
    eta = elapsed * (100.0 - progress) / progress if progress > 0 else 0.0
    callback({
        "stage": "sr-b4-emission-gate",
        "phase": phase,
        "progress": progress,
        "uptime": elapsed,
        "eta": max(0.0, eta),
        "items_completed": completed,
        "items_total": total,
        "cpus_active": 1,
        "cpus_total": 1,
    })


def _compare_trees(first: Path, second: Path) -> dict[str, Any]:
    left = {path.relative_to(first): path for path in first.rglob("*") if path.is_file()}
    right = {path.relative_to(second): path for path in second.rglob("*") if path.is_file()}
    missing = sorted(set(left) - set(right))
    extra = sorted(set(right) - set(left))
    different: list[Path] = []
    if not missing and not extra:
        for relative in sorted(left):
            if left[relative].read_bytes() != right[relative].read_bytes():
                different.append(relative)
                break
    first_difference = next(iter(missing or extra or different), None)
    return {
        "decision": "PASS" if first_difference is None else "FAIL",
        "files": len(left),
        "missing_files": len(missing),
        "extra_files": len(extra),
        "different_files": len(different),
        "first_difference": None if first_difference is None else str(first_difference),
    }


def _object_text_size(library_dir: Path) -> dict[str, int]:
    objects = sorted((library_dir / "functions").glob("*.o"))
    total = 0
    for path in objects:
        with path.open("rb") as handle:
            section = ELFFile(handle).get_section_by_name(".text")
            if section is None:
                raise InputError(f"SR_B4_SIZE: object has no .text section: {path.name}")
            total += int(section["sh_size"])
    return {"objects": len(objects), "text_bytes": total}


def run_range_optimizer_emission_gate(
    first: Path, second: Path, output_dir: Path,
    *,
    expected_libraries: Sequence[str] = ("libMBExpMobile.so", "libfmodex.so"),
    progress_callback: Callable[[Mapping[str, Any]], object] | None = None,
) -> dict[str, Any]:
    started = time.monotonic()
    _progress(progress_callback, started=started, phase="validate", progress=0.0)
    if not first.is_dir() or not second.is_dir():
        raise InputError("SR_B4_GATE: both emission namespaces must exist")
    if output_dir.exists():
        raise InputError("SR_B4_GATE: output namespace already exists")
    expected = validate_range_optimizer_size_scope(expected_libraries, None)
    if not expected:
        raise InputError("SR_B4_GATE: declared library cohort is empty")
    _progress(progress_callback, started=started, phase="compare", progress=10.0)
    comparison = _compare_trees(first, second)
    libraries: dict[str, Any] = {}
    paths = sorted(
        path for path in first.iterdir()
        if (path / "emit-summary.json").is_file()
    )
    for index, path in enumerate(paths):
        summary_path = path / "emit-summary.json"
        summary = read_json(summary_path)
        peer_summary = read_json(second / path.name / "emit-summary.json")
        if summary != peer_summary:
            comparison["decision"] = "FAIL"
            comparison["different_files"] = max(1, comparison["different_files"])
            comparison["first_difference"] = comparison["first_difference"] or (
                f"{path.name}/emit-summary.json"
            )
        range_optimizer = read_range_optimizer_report(summary, {})
        instructions = range_optimizer.get("instructions", {})
        top = range_optimizer.get("top_five_gate", {})
        size = _object_text_size(path)
        record: dict[str, Any] = {
            "decision": summary.get("decision"),
            "functions": summary.get("functions"),
            "exact_pc_promotion": range_optimizer.get("promotion"),
            "range_instructions": instructions,
            "top_five_gate": top,
            "size_gate_required": range_optimizer.get("size_gate_required", True),
            "object_text": size,
        }
        if path.name == "libMBExpMobile.so":
            text_bytes = size["text_bytes"]
            average = float(instructions.get("average_after", 0.0))
            record["baseline"] = {
                "text_bytes": MBEXP_BASELINE_TEXT_BYTES,
                "instructions_per_pc": MBEXP_BASELINE_INSTRUCTIONS_PER_PC,
            }
            record["reduction"] = {
                "text_bytes": MBEXP_BASELINE_TEXT_BYTES - text_bytes,
                "text_fraction": 1.0 - text_bytes / MBEXP_BASELINE_TEXT_BYTES,
                "instructions_per_pc": MBEXP_BASELINE_INSTRUCTIONS_PER_PC - average,
            }
        libraries[path.name] = record
        _progress(
            progress_callback,
            started=started,
            phase="audit",
            progress=50.0 + 40.0 * (index + 1) / max(1, len(paths)),
            completed=index + 1,
            total=len(paths),
        )
    valid = (
        comparison["decision"] == "PASS"
        and set(libraries) == expected
        and all(item["decision"] == "PASS" for item in libraries.values())
        and all(type(item["size_gate_required"]) is bool for item in libraries.values())
        and all(item["size_gate_required"] for name, item in libraries.items()
                if name in {"libMBExpMobile.so", "libfmodex.so"})
        and all(not item["size_gate_required"] or
                item["top_five_gate"].get("decision") == "PASS"
                for item in libraries.values())
    )
    report = {
        "schema": "sr_b4_peephole_emission_gate_v1",
        "gate": "sr-b4-emission-determinism-size",
        "decision": "PASS" if valid else "FAIL",
        "determinism": comparison,
        "declared_libraries": sorted(expected),
        "libraries": libraries,
    }
    output_dir.mkdir(parents=True, exist_ok=False)
    write_json(output_dir / "sr-b4-emission-report.json", report)
    _progress(
        progress_callback,
        started=started,
        phase="complete",
        progress=100.0,
        completed=len(paths),
        total=len(paths),
    )
    return report
