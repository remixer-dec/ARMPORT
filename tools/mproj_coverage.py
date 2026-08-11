#!/usr/bin/env python3
"""Measure Mproj source mapping and separately verified native output."""

from __future__ import annotations

import argparse
import json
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
from armport.io import sha256_file, write_json  # noqa: E402
from armport.link import link_shared_library  # noqa: E402
from armport.mproj_bridge import (  # noqa: E402
    MPROJ_PARSER_VERSION,
    MprojTranslationEngine,
    parse_mproj_cache,
    run_mproj_pretranslator,
)
from armport.translate import translate_functions  # noqa: E402
from armport.verify import resolve_assembler, verify_translations  # noqa: E402

REPORT_SCHEMA_VERSION = 6


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Generate MX64 caches, attribute source PCs to per-binding fragment "
            "spans, and separately count object-verified linked AArch64 output."
        )
    )
    parser.add_argument("inputs", nargs="+", type=Path)
    parser.add_argument("--pretranslator", type=Path, required=True)
    parser.add_argument("--assembler", default="aarch64-linux-gnu-as")
    parser.add_argument("--linker", default="aarch64-linux-gnu-ld")
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args(arguments)
    inputs = _input_files(args.inputs)
    if not inputs:
        parser.error("no .so inputs were found")

    libraries: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="armport-mproj-coverage-") as temporary:
        root = Path(temporary)
        for ordinal, source in enumerate(inputs, 1):
            print(f"[{ordinal}/{len(inputs)}] {source}", file=sys.stderr, flush=True)
            try:
                libraries.append(
                    measure_file(
                        source,
                        pretranslator=args.pretranslator,
                        assembler=args.assembler,
                        linker=args.linker,
                        work_dir=root / f"input-{ordinal}",
                    )
                )
            except Exception as error:
                libraries.append(
                    {
                        "status": "measurement_failed",
                        "path": _display_path(source),
                        "sha256": sha256_file(source),
                        "error": f"{type(error).__name__}: {error}",
                    }
                )
    report = _aggregate(libraries, args)
    if args.output:
        write_json(args.output, report)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1 if any(item["status"] != "measured" for item in libraries) else 0


def measure_file(
    source: Path,
    *,
    pretranslator: Path,
    assembler: str,
    linker: str,
    work_dir: Path,
) -> dict[str, Any]:
    work_dir.mkdir(parents=True, exist_ok=True)
    cache_path = work_dir / f"{source.name}.mproj"
    producer = run_mproj_pretranslator(
        binary=pretranslator,
        source_path=source,
        output_path=cache_path,
    )
    cache = parse_mproj_cache(cache_path)
    raw_packets, rejected = scan_elf(source)
    # Cache attribution and admission use extraction facts directly.  Running
    # whole-module layout clustering first is quadratic in the number of layout
    # candidates and made corpus measurement impractical for large libraries.
    # Analyze only the small admitted subset needed by the translation pipeline.
    engine = MprojTranslationEngine(
        cache=cache,
        source_path=source,
        packets=raw_packets,
        producer_execution=producer,
    )
    native_ids = {
        function_id
        for function_id, evidence in engine.functions.items()
        if evidence["status"] == "native"
    }
    native_raw_packets = [
        packet for packet in raw_packets if packet["function_id"] in native_ids
    ]
    native_packets: list[dict[str, Any]] = []
    context: dict[str, Any] = {"module_ids": []}
    candidates: dict[str, Any] = {"object_candidates": []}
    if native_raw_packets:
        native_packets, context, candidates = analyze_functions(native_raw_packets)
    source_instruction_count = sum(
        len(item["instructions"]) for item in raw_packets
    )
    cache_mapped_instruction_count = sum(
        int(item["cache_mapped_instruction_count"])
        for item in engine.functions.values()
    )
    native_instruction_count = sum(
        len(item["instructions"]) for item in native_packets
    )
    verified_manifests: list[dict[str, Any]] = []
    linked: dict[str, Any] | None = None
    translation_failures: list[dict[str, Any]] = []
    verification_failures: list[dict[str, Any]] = []
    if native_packets:
        manifests, translation_failures = translate_functions(
            native_packets,
            provider=None,
            module_context=context,
            layout_candidates=candidates,
            frozen_layouts={"object_families": []},
            generated_dir=work_dir / "generated",
            manifest_dir=work_dir / "manifests",
            translation_route=["mproj"],
            artifact_dir=work_dir / "artifacts",
            engines={"mproj": engine},
        )
        verified_manifests, verification_failures = verify_translations(
            native_packets,
            manifests,
            assembler=resolve_assembler(
                assembler,
                target="aarch64-linux-android21",
                sysroot=None,
                allow_gnu_as=True,
            ),
            object_dir=work_dir / "objects",
            manifest_dir=work_dir / "manifests",
            module_context=context,
            layout_candidates=candidates,
            frozen_layouts={"object_families": []},
            provider=None,
        )
        verified = [item for item in verified_manifests if item["status"] == "verified"]
        if verified:
            output = link_shared_library(
                verified,
                object_dir=work_dir / "objects",
                output=work_dir / f"{source.stem}-mproj-accepted-aarch64.so",
                linker_command=linker,
                target="aarch64-linux-android21",
                sysroot=None,
                allow_gnu_ld=True,
            )
            linked = {
                "sha256": sha256_file(output),
                "size": output.stat().st_size,
                "verified_functions": len(verified),
                "verified_source_instructions": sum(
                    len(packet["instructions"])
                    for packet in native_packets
                    if any(
                        item["function_id"] == packet["function_id"]
                        and item["status"] == "verified"
                        for item in verified
                    )
                ),
                "complete_input": (
                    len(verified) == len(raw_packets) and not rejected
                ),
            }

    inspections = engine.fragment_inspections
    disassembly = engine.report["cache"]["disassembly"]
    milestone_l = engine.report["milestone_l"]
    mapping_skip_reasons = Counter(
        str(mapping["reason_code"])
        for evidence in engine.functions.values()
        for mapping in evidence["instruction_mappings"]
        if mapping["status"] != "mapped"
    )
    return {
        "status": "measured",
        "path": _display_path(source),
        "sha256": sha256_file(source),
        "cache_sha256": cache.sha256,
        "producer": producer,
        "counts": {
            "extracted_functions": len(raw_packets),
            "rejected_decode": len(rejected),
            "source_instructions": source_instruction_count,
            "cache_mapped_source_instructions": cache_mapped_instruction_count,
            "cache_fragments": len(cache.fragments),
            "cache_futures": len(cache.futures),
            "cache_binding_profiles": len(cache.binding_profiles),
            "cache_aarch64_instructions_disassembled": sum(
                int(item["instruction_count"]) for item in inspections
            ),
            "cache_fragments_fully_disassembled": sum(
                bool(item["fully_decoded"]) for item in inspections
            ),
            "native_admitted_functions": len(native_packets),
            "native_admitted_source_instructions": native_instruction_count,
            "object_verified_functions": sum(
                item.get("status") == "verified" for item in verified_manifests
            ),
            "linked_source_instructions": (
                int(linked["verified_source_instructions"]) if linked else 0
            ),
            "linked_shared_objects": int(linked is not None),
            "complete_input_shared_objects": int(
                bool(linked and linked["complete_input"])
            ),
            "native_exclusive_atomic_functions": int(
                milestone_l["native_exclusive_atomic_functions"]
            ),
            "native_linear_fragment_functions": int(
                milestone_l["native_linear_fragment_functions"]
            ),
        },
        "runtime_feature_counts": disassembly["runtime_feature_counts"],
        "stack_model_counts": disassembly["stack_model_counts"],
        "exact_exit_audit": disassembly["exact_exit_audit"],
        "fixed_address_audit": disassembly["fixed_address_audit"],
        "native_admission_audit": engine.report["native_admission_audit"],
        "milestone_l": milestone_l,
        "paired_source_boundary_audit": engine.cache_entry_boundary_audit,
        "native_paired_semantics": {
            "canonical_matches": sum(
                item.get("paired_source_semantics") == "canonical_match"
                for item in engine.functions.values()
            ),
            "comparison_is_semantic_not_instruction_for_instruction": True,
        },
        "mapping_skip_reasons": dict(sorted(mapping_skip_reasons.items())),
        "decline_reasons": dict(
            sorted(
                Counter(
                    str(item["reason_code"])
                    for item in engine.functions.values()
                    if item["status"] != "native"
                ).items()
            )
        ),
        "translation_failures": translation_failures,
        "verification_failures": verification_failures,
        "linked_output": linked,
    }


def _aggregate(
    libraries: list[dict[str, Any]], args: argparse.Namespace
) -> dict[str, Any]:
    counts: Counter[str] = Counter()
    features: Counter[str] = Counter()
    mapping_skips: Counter[str] = Counter()
    fragment_boundaries: Counter[str] = Counter()
    future_boundaries: Counter[str] = Counter()
    declines: Counter[str] = Counter()
    exit_targets: Counter[str] = Counter()
    exit_blockers: Counter[str] = Counter()
    fixed_targets: Counter[str] = Counter()
    fixed_blockers: Counter[str] = Counter()
    stack_models: Counter[str] = Counter()
    milestone_l_categories: Counter[str] = Counter()
    milestone_l_named_results: Counter[str] = Counter()
    milestone_l_admissions: Counter[str] = Counter()
    milestone_l_resolutions: dict[str, Counter[str]] = {}
    measured = [item for item in libraries if item["status"] == "measured"]
    for item in measured:
        counts.update(item["counts"])
        features.update(item["runtime_feature_counts"])
        mapping_skips.update(item["mapping_skip_reasons"])
        fragment_boundaries.update(
            item["paired_source_boundary_audit"]["fragments"]
        )
        future_boundaries.update(item["paired_source_boundary_audit"]["futures"])
        declines.update(item["decline_reasons"])
        exit_targets.update(
            item["exact_exit_audit"]["target_classification_counts"]
        )
        exit_blockers.update(item["exact_exit_audit"]["blocker_counts"])
        fixed_targets.update(
            item["fixed_address_audit"]["target_classification_counts"]
        )
        fixed_blockers.update(item["fixed_address_audit"]["blocker_counts"])
        stack_models.update(item["stack_model_counts"])
        milestone_l_categories.update(
            item["milestone_l"]["category_function_counts"]
        )
        milestone_l_named_results.update(
            item["milestone_l"]["named_result_counts"]
        )
        milestone_l_admissions.update(
            item["milestone_l"]["native_admission_reason_counts"]
        )
        for category, resolutions in item["milestone_l"][
            "category_resolution_counts"
        ].items():
            milestone_l_resolutions.setdefault(category, Counter()).update(
                resolutions
            )
    source_instructions = counts["source_instructions"]
    mapped_instructions = counts["cache_mapped_source_instructions"]
    linked_instructions = counts["linked_source_instructions"]
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "parser_version": MPROJ_PARSER_VERSION,
        "pretranslator": str(args.pretranslator.resolve()),
        "assembler": args.assembler,
        "linker": args.linker,
        "inputs": len(libraries),
        "measured_inputs": len(measured),
        "counts": dict(sorted(counts.items())),
        "coverage": {
            "mapping_basis": (
                "source instructions attributed by source PC to independent "
                "binding-profile cache spans; Futures are never mapping candidates"
            ),
            "cache_mapped_source_instruction_percent": (
                round(mapped_instructions * 100 / source_instructions, 4)
                if source_instructions
                else 0.0
            ),
            "native_basis": "source instructions linked from admitted Mproj cache output",
            "linked_source_instruction_percent": (
                round(linked_instructions * 100 / source_instructions, 4)
                if source_instructions
                else 0.0
            ),
            "cache_mapping_is_not_native_acceptance": True,
            "cache_mapping_is_not_instruction_equivalence": True,
        },
        "runtime_feature_counts": dict(sorted(features.items())),
        "mapping_skip_reasons": dict(sorted(mapping_skips.items())),
        "paired_source_boundary_audit": {
            "purpose": "address-boundary corroboration, not semantic equivalence",
            "semantic_equivalence_inferred": False,
            "fragments": dict(sorted(fragment_boundaries.items())),
            "futures": dict(sorted(future_boundaries.items())),
        },
        "cache_safety_classification": {
            "exact_exit_classification_complete": all(
                bool(item["exact_exit_audit"]["complete"]) for item in measured
            ),
            "fixed_address_classification_complete": all(
                bool(item["fixed_address_audit"]["complete"])
                for item in measured
            ),
            "exit_target_classification_counts": dict(sorted(exit_targets.items())),
            "exit_blocker_counts": dict(sorted(exit_blockers.items())),
            "fixed_address_target_classification_counts": dict(
                sorted(fixed_targets.items())
            ),
            "fixed_address_blocker_counts": dict(sorted(fixed_blockers.items())),
            "stack_model_counts": dict(sorted(stack_models.items())),
            "unresolved_multi_fragment_stack_and_call_cases_remain_fail_closed": True,
        },
        "milestone_l": {
            "plan_schema_version": 1,
            "category_function_counts": dict(sorted(milestone_l_categories.items())),
            "category_resolution_counts": {
                category: dict(sorted(resolutions.items()))
                for category, resolutions in sorted(milestone_l_resolutions.items())
            },
            "named_result_counts": dict(sorted(milestone_l_named_results.items())),
            "native_admission_reason_counts": dict(
                sorted(milestone_l_admissions.items())
            ),
            "unsupported_and_unplanned_cases_fail_closed": True,
            "classification_is_not_admission": True,
        },
        "decline_reasons": dict(sorted(declines.items())),
        "libraries": libraries,
    }


def _input_files(inputs: list[Path]) -> list[Path]:
    result: set[Path] = set()
    for value in inputs:
        if value.is_dir():
            result.update(path.resolve() for path in value.rglob("*.so"))
        elif value.is_file() and value.suffix == ".so":
            result.add(value.resolve())
    return sorted(result)


def _display_path(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(PROJECT_ROOT))
    except ValueError:
        return str(path.resolve())


if __name__ == "__main__":
    raise SystemExit(main())
