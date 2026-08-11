#!/usr/bin/env python3
"""Measure deterministic-rule coverage on ARMv7 ELF files."""

from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = PROJECT_ROOT / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from armport.analyze import analyze_functions  # noqa: E402
from armport.extract import scan_elf  # noqa: E402
from armport.inventory import inventory_elf  # noqa: E402
from armport.io import (  # noqa: E402
    read_json,
    safe_name,
    sha256_file,
    stable_digest,
    write_json,
)
from armport.object_verify import inspect_function_object  # noqa: E402
from armport.release import command_identity  # noqa: E402
from armport.rule_engine import (  # noqa: E402
    SUPPORTED_RULE_MNEMONICS,
    RuleTranslationEngine,
    normalize_rule_mnemonic,
)
from armport.translation_engine import (  # noqa: E402
    EngineRequest,
    build_function_plan,
    region_from_plan,
)
from armport.translate import validate_model_assembly  # noqa: E402

REPORT_SCHEMA_VERSION = 2


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Measure actual whole-function rule coverage and a clearly labeled "
            "mnemonic-only opportunity upper bound."
        )
    )
    parser.add_argument(
        "inputs",
        nargs="+",
        type=Path,
        help="ARMv7 ELF files or directories searched recursively for .so/.o files",
    )
    parser.add_argument("-o", "--output", type=Path)
    parser.add_argument(
        "--assembler",
        help="optional AArch64 assembler command used for object verification",
    )
    parser.add_argument(
        "--max-instructions",
        type=int,
        default=1500,
        help="same per-function analysis limit used by armport (default: 1500)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="remeasure inputs instead of reusing exact output checkpoints",
    )
    args = parser.parse_args(arguments)
    if args.max_instructions <= 0:
        parser.error("--max-instructions must be positive")
    files = _input_files(args.inputs)
    if not files:
        parser.error("no .so or .o inputs were found")

    engine_identity = RuleTranslationEngine().identity()
    measurement_configuration = {
        "engine": engine_identity,
        "assembler": command_identity(
            args.assembler, fallback_clang=False
        ) if args.assembler else None,
        "max_instructions": args.max_instructions,
    }
    configuration_id = stable_digest(measurement_configuration)
    cached = _cached_measurements(
        args.output,
        configuration_id=configuration_id,
        force=args.force,
    )
    reports: list[dict[str, Any]] = []
    for index, path in enumerate(files, 1):
        input_sha256 = sha256_file(path)
        measurement_id = stable_digest(
            {
                "input_sha256": input_sha256,
                "configuration_id": configuration_id,
            }
        )
        reused = cached.get(measurement_id)
        if reused is not None:
            print(
                f"[{index}/{len(files)}] {path} [checkpoint]",
                file=sys.stderr,
                flush=True,
            )
            reports.append(reused)
            continue
        print(f"[{index}/{len(files)}] {path}", file=sys.stderr, flush=True)
        try:
            measured = measure_file(
                path,
                assembler=args.assembler,
                max_instructions=args.max_instructions,
                input_sha256=input_sha256,
            )
            measured["measurement_id"] = measurement_id
            reports.append(measured)
        except Exception as error:
            reports.append(
                {
                    "path": _display_path(path),
                    "sha256": input_sha256,
                    "measurement_id": measurement_id,
                    "status": "measurement_failed",
                    "error": f"{type(error).__name__}: {error}",
                }
            )
        if args.output:
            write_json(
                args.output,
                _aggregate(
                    reports,
                    assembler=args.assembler,
                    requested_inputs=len(files),
                    complete=False,
                    configuration_id=configuration_id,
                    measurement_configuration=measurement_configuration,
                ),
            )
    report = _aggregate(
        reports,
        assembler=args.assembler,
        requested_inputs=len(files),
        complete=True,
        configuration_id=configuration_id,
        measurement_configuration=measurement_configuration,
    )
    if args.output:
        write_json(args.output, report)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1 if any(item.get("status") != "measured" for item in reports) else 0


def measure_file(
    path: Path,
    *,
    assembler: str | None = None,
    max_instructions: int = 1500,
    input_sha256: str | None = None,
) -> dict[str, Any]:
    """Measure one ARMv7 ELF without invoking an LLM."""

    raw_packets, rejected = scan_elf(path)
    inventory = inventory_elf(path)
    packets, module_context, _ = analyze_functions(
        raw_packets,
        inventory=inventory,
        max_instructions=max_instructions,
        build_layout_graph=False,
    )
    engine = RuleTranslationEngine()
    lanes: Counter[str] = Counter()
    decline_reasons: Counter[str] = Counter()
    mnemonics: Counter[str] = Counter()
    direct_mnemonics: Counter[str] = Counter()
    accepted_symbols: list[str] = []
    verification_failures: list[dict[str, Any]] = []
    counts = {
        "extracted_functions": len(packets),
        "rejected_decode": len(rejected),
        "source_instructions": 0,
        "direct_functions": 0,
        "direct_instructions": 0,
        "rule_matched_functions": 0,
        "rule_matched_instructions": 0,
        "object_verified_functions": 0,
        "object_verified_instructions": 0,
        "mnemonic_candidate_instructions": 0,
        "direct_mnemonic_candidate_instructions": 0,
    }

    with tempfile.TemporaryDirectory(prefix="armport-rule-coverage-") as temporary:
        temporary_root = Path(temporary)
        for packet in packets:
            instructions = packet.get("instructions", [])
            instruction_count = len(instructions)
            counts["source_instructions"] += instruction_count
            lane = str((packet.get("classification") or {}).get("lane", "unknown"))
            lanes[lane] += 1
            if lane == "direct":
                counts["direct_functions"] += 1
                counts["direct_instructions"] += instruction_count
            for instruction in instructions:
                mnemonic = normalize_rule_mnemonic(
                    str(instruction.get("mnemonic", ""))
                )
                mnemonics[mnemonic] += 1
                if mnemonic in SUPPORTED_RULE_MNEMONICS:
                    counts["mnemonic_candidate_instructions"] += 1
                if lane == "direct":
                    direct_mnemonics[mnemonic] += 1
                    if mnemonic in SUPPORTED_RULE_MNEMONICS:
                        counts["direct_mnemonic_candidate_instructions"] += 1

            related_prototypes = _related_prototypes(packet, module_context)
            plan = build_function_plan(
                packet=packet,
                related_prototypes=related_prototypes,
                layout_facts=[],
                target_style="speed",
                target="aarch64-linux-android21",
                route=["rules"],
            )
            result = engine.translate(
                EngineRequest(
                    packet=packet,
                    function_plan=plan,
                    region=region_from_plan(plan),
                    module_context=module_context,
                    layout_facts=[],
                    target_style="speed",
                    target="aarch64-linux-android21",
                )
            )
            if result.status != "translated":
                reason_codes = result.metadata.get("reason_codes", [])
                decline_reasons.update(str(item) for item in reason_codes)
                continue
            counts["rule_matched_functions"] += 1
            counts["rule_matched_instructions"] += instruction_count
            accepted_symbols.append(str(packet["symbol"]))
            if assembler is None:
                continue
            failure = _verify_result(
                result.assembly or "",
                packet=packet,
                module_context=module_context,
                assembler=assembler,
                temporary_root=temporary_root,
            )
            if failure is None:
                counts["object_verified_functions"] += 1
                counts["object_verified_instructions"] += instruction_count
            else:
                verification_failures.append(failure)

    return {
        "status": "measured",
        "path": _display_path(path),
        "sha256": input_sha256 or sha256_file(path),
        "engine": engine.identity(),
        "counts": counts,
        "coverage": _coverage(counts, assembler_configured=assembler is not None),
        "lanes": dict(sorted(lanes.items())),
        "decline_reasons": dict(sorted(decline_reasons.items())),
        "accepted_symbols": sorted(accepted_symbols),
        "object_verification_failures": verification_failures,
        "top_mnemonics": _top_counts(mnemonics),
        "top_direct_mnemonics": _top_counts(direct_mnemonics),
        "rejected_decode_statuses": dict(
            sorted(Counter(str(item.get("status", "unknown")) for item in rejected).items())
        ),
    }


def _verify_result(
    assembly: str,
    *,
    packet: dict[str, Any],
    module_context: dict[str, Any],
    assembler: str,
    temporary_root: Path,
) -> dict[str, Any] | None:
    policy_errors = validate_model_assembly(assembly, str(packet["symbol"]))
    if policy_errors:
        return {"function_id": packet["function_id"], "diagnostics": policy_errors}
    stem = safe_name(str(packet["function_id"]))
    source = temporary_root / f"{stem}.S"
    object_path = temporary_root / f"{stem}.o"
    source.write_text(assembly, encoding="utf-8")
    completed = subprocess.run(
        [*shlex.split(assembler), "-o", str(object_path), str(source)],
        text=True,
        capture_output=True,
        check=False,
    )
    if completed.returncode:
        return {
            "function_id": packet["function_id"],
            "diagnostics": [completed.stderr.strip() or "assembler failed"],
        }
    symbol = str(packet["symbol"]).split("@", 1)[0]
    known = module_context.get("known_prototypes", {})
    report, diagnostics = inspect_function_object(
        object_path,
        symbol=str(packet["symbol"]),
        source_calls=[str(item) for item in packet.get("calls", [])],
        source_globals=[str(item) for item in packet.get("global_references", [])],
        prototype=known.get(symbol, {}) if isinstance(known, dict) else {},
        known_prototypes=known if isinstance(known, dict) else {},
    )
    if diagnostics or report.get("status") != "passed":
        return {
            "function_id": packet["function_id"],
            "diagnostics": [item.to_dict() for item in diagnostics],
        }
    return None


def _coverage(
    counts: dict[str, int], *, assembler_configured: bool
) -> dict[str, Any]:
    accepted_functions = (
        counts["object_verified_functions"]
        if assembler_configured
        else counts["rule_matched_functions"]
    )
    accepted_instructions = (
        counts["object_verified_instructions"]
        if assembler_configured
        else counts["rule_matched_instructions"]
    )
    return {
        "basis": "object_verified" if assembler_configured else "rule_matched",
        "whole_function_percent": _percent(
            accepted_functions, counts["extracted_functions"]
        ),
        "source_instruction_percent": _percent(
            accepted_instructions, counts["source_instructions"]
        ),
        "direct_function_percent": _percent(
            accepted_functions, counts["direct_functions"]
        ),
        "direct_instruction_percent": _percent(
            accepted_instructions, counts["direct_instructions"]
        ),
        "mnemonic_opportunity_percent": _percent(
            counts["mnemonic_candidate_instructions"],
            counts["source_instructions"],
        ),
        "direct_mnemonic_opportunity_percent": _percent(
            counts["direct_mnemonic_candidate_instructions"],
            counts["direct_instructions"],
        ),
        "mnemonic_opportunity_is_upper_bound": True,
    }


def _aggregate(
    libraries: list[dict[str, Any]],
    *,
    assembler: str | None,
    requested_inputs: int | None = None,
    complete: bool = True,
    configuration_id: str | None = None,
    measurement_configuration: dict[str, Any] | None = None,
) -> dict[str, Any]:
    measured = [item for item in libraries if item.get("status") == "measured"]
    counts: Counter[str] = Counter()
    lanes: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    for item in measured:
        counts.update(item["counts"])
        lanes.update(item["lanes"])
        reasons.update(item["decline_reasons"])
    counts_dict = dict(sorted(counts.items()))
    engine = measured[0]["engine"] if measured else RuleTranslationEngine().identity()
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "status": "complete" if complete else "in_progress",
        "measurement": {
            "configuration_id": configuration_id,
            "configuration": measurement_configuration or {},
            "requested_inputs": (
                requested_inputs
                if requested_inputs is not None
                else len(libraries)
            ),
            "completed_inputs": len(libraries),
            "atomic_per_library_checkpoints": True,
        },
        "engine": engine,
        "assembler": assembler,
        "inputs": (
            requested_inputs
            if requested_inputs is not None
            else len(libraries)
        ),
        "measured_inputs": len(measured),
        "counts": counts_dict,
        "coverage": _coverage(
            counts_dict,
            assembler_configured=assembler is not None,
        ) if measured else {},
        "lanes": dict(sorted(lanes.items())),
        "decline_reasons": dict(sorted(reasons.items())),
        "notes": [
            "Whole-function coverage counts only functions accepted in full.",
            "Instruction coverage counts instructions inside those complete functions.",
            "Mnemonic opportunity is an upper bound; it ignores operands, ABI state, control-flow borders, and whole-function blockers.",
            "Rejected decode ranges are reported but are not included in instruction denominators.",
        ],
        "libraries": libraries,
    }


def _cached_measurements(
    output: Path | None,
    *,
    configuration_id: str,
    force: bool,
) -> dict[str, dict[str, Any]]:
    if force or output is None or not output.is_file():
        return {}
    try:
        previous = read_json(output)
    except (OSError, ValueError):
        return {}
    measurement = previous.get("measurement", {})
    if (
        previous.get("schema_version") != REPORT_SCHEMA_VERSION
        or not isinstance(measurement, dict)
        or measurement.get("configuration_id") != configuration_id
    ):
        return {}
    return {
        str(item["measurement_id"]): item
        for item in previous.get("libraries", [])
        if isinstance(item, dict)
        and item.get("status") == "measured"
        and isinstance(item.get("measurement_id"), str)
    }


def _related_prototypes(
    packet: dict[str, Any], module_context: dict[str, Any]
) -> dict[str, Any]:
    prototypes = module_context.get("known_prototypes", {})
    if not isinstance(prototypes, dict):
        return {}
    names = [str(packet["symbol"]), *map(str, packet.get("calls", []))]
    return {
        normalized: prototypes[normalized]
        for name in names
        if (normalized := name.split("@", 1)[0]) in prototypes
    }


def _input_files(inputs: list[Path]) -> list[Path]:
    files: set[Path] = set()
    for raw in inputs:
        path = raw.resolve()
        if path.is_file() and path.suffix in {".so", ".o"}:
            files.add(path)
        elif path.is_dir():
            files.update(
                candidate.resolve()
                for candidate in path.rglob("*")
                if candidate.is_file() and candidate.suffix in {".so", ".o"}
            )
        else:
            raise ValueError(f"input does not exist or is not an ELF candidate: {raw}")
    return sorted(files)


def _display_path(path: Path) -> str:
    try:
        return str(path.relative_to(Path.cwd().resolve()))
    except ValueError:
        return str(path)


def _percent(numerator: int, denominator: int) -> float:
    return round(100.0 * numerator / denominator, 4) if denominator else 0.0


def _top_counts(values: Counter[str], limit: int = 20) -> list[dict[str, Any]]:
    return [
        {"mnemonic": name, "instructions": count}
        for name, count in values.most_common(limit)
    ]


if __name__ == "__main__":
    raise SystemExit(main())
