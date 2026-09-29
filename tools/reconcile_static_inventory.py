#!/usr/bin/env python3
"""Reconcile ARMport extraction records with an independent function index.

The tool deliberately separates three facts:

* a structurally evidenced function start;
* a proved ARM/Thumb state and decoded instruction PC;
* a complete whole-library exact-PC denominator.

An external index may corroborate starts and boundaries, but its decoder choice
is not accepted as ARM/Thumb evidence.  That keeps the extraction and exact-PC
gates fail closed.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import json
from bisect import bisect_right
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Iterator


TRUSTED_START_SEEDS = {
    "direct_call",
    "direct_branch_state",
    "a32_mov_lr_pc_direct_call",
    "abi_transparent_direct_tail",
    "balanced_aapcs_direct_tail",
    "arm_exidx",
    "arm_exidx_relocated_symbol",
    "symbol",
    "zero_sized_symbol",
    "pc_relative_thumb_code_pointer",
}


def _read_jsonl(path: Path) -> Iterator[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def _same_bytes(left: Path, right: Path) -> bool:
    if left.stat().st_size != right.stat().st_size:
        return False
    with left.open("rb") as lhs, right.open("rb") as rhs:
        while True:
            left_chunk = lhs.read(1024 * 1024)
            right_chunk = rhs.read(1024 * 1024)
            if left_chunk != right_chunk:
                return False
            if not left_chunk:
                return True


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_sections(path: Path) -> dict[int, dict[str, Any]]:
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError as error:
        raise RuntimeError("pyelftools is required") from error

    sections: dict[int, dict[str, Any]] = {}
    with path.open("rb") as handle:
        elf = ELFFile(handle)
        for index, section in enumerate(elf.iter_sections()):
            if not int(section["sh_flags"]) & 0x4:
                continue
            sections[index] = {
                "name": section.name,
                "address": int(section["sh_addr"]),
                "size": int(section["sh_size"]),
                "data": section.data(),
            }
    return sections


def _seed_sources(evidence: dict[str, Any]) -> tuple[str, ...]:
    raw = (
        evidence.get("decoder_contract", {})
        .get("code_evidence", {})
        .get("seed_sources", [])
    )
    return tuple(sorted(str(item) for item in raw))


def _trusted_seed(source: str) -> bool:
    return source in TRUSTED_START_SEEDS or source.startswith(
        ("initializer_relocation:", "relocated_code_pointer:")
    )


def load_armport_inventory(
    functions_path: Path,
    rejected_path: Path,
    sections: dict[int, dict[str, Any]],
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    inputs = (
        ("accepted", functions_path, "extraction_evidence"),
        ("rejected", rejected_path, "entry_evidence"),
    )
    for status, path, evidence_key in inputs:
        for raw in _read_jsonl(path):
            evidence = raw[evidence_key]
            boundary = evidence["boundary"]
            section_index = int(boundary["section_index"])
            section = sections.get(section_index)
            if section is None:
                raise ValueError(
                    f"record names missing executable section {section_index}"
                )
            section_offset = int(boundary["section_offset"])
            size = int(boundary["size"])
            if not (0 <= section_offset < section_offset + size <= section["size"]):
                raise ValueError("function boundary lies outside its section")
            proof = evidence.get("entry_mode_proof", {})
            selected_mode = proof.get("selected_mode")
            if selected_mode not in {"arm", "thumb"}:
                selected_mode = None
            seeds = _seed_sources(evidence)
            records.append(
                {
                    "schema_version": 1,
                    "section_index": section_index,
                    "section": section["name"],
                    "section_offset": section_offset,
                    "rva": section["address"] + section_offset,
                    "size": size,
                    "symbol": str(raw.get("symbol") or ""),
                    "boundary_source": str(boundary.get("source") or ""),
                    "seed_sources": list(seeds),
                    "start_evidence_trusted": bool(seeds)
                    and all(_trusted_seed(item) for item in seeds),
                    "inventory_status": status,
                    "decode_status": (
                        "complete" if status == "accepted" else "rejected"
                    ),
                    "entry_mode": selected_mode,
                    "entry_mode_status": (
                        "proved" if selected_mode is not None else "unresolved"
                    ),
                    "rejection_reason": (
                        str(raw.get("reason") or "")
                        if status == "rejected"
                        else None
                    ),
                    "_evidence": evidence,
                    "_raw": raw,
                }
            )
    records.sort(key=lambda item: (item["section_index"], item["section_offset"]))
    starts = [(item["section_index"], item["section_offset"]) for item in records]
    if len(starts) != len(set(starts)):
        raise ValueError("ARMport inventory contains duplicate function starts")
    return records


def load_reference_inventory(path: Path) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", newline="") as handle:
        for raw in csv.DictReader(handle, delimiter="\t"):
            result.append(
                {
                    "rva": int(raw["rva"], 16) & ~1,
                    "size": int(raw["size"]),
                    "reported_mode": "thumb" if int(raw["thumb"]) else "arm",
                    "source": str(raw["source"]),
                    "symbol": str(raw.get("name") or ""),
                }
            )
    starts = [item["rva"] for item in result]
    if len(starts) != len(set(starts)):
        raise ValueError("reference inventory contains duplicate function starts")
    return result


def load_shared_tail_index(
    path: Path,
    *,
    sections: dict[int, dict[str, Any]],
    armport: list[dict[str, Any]],
) -> tuple[
    dict[int, tuple[tuple[int, int], ...]],
    list[dict[str, Any]],
    Counter[str],
]:
    """Load a source-bound index of ledger-proved shared-tail intervals.

    The ownership artifact is accepted only when it is a complete, contiguous
    partition of every executable ELF section and names the same module as all
    extraction records.  This prevents a shared-tail classification from an
    unrelated or partial ledger from weakening duplicate-PC rejection.
    """

    raw = json.loads(path.read_text(encoding="utf-8"))
    if raw.get("schema_version") != 1:
        raise ValueError("executable ownership ledger is not schema 1")
    module_id = str(raw.get("module_id") or "")
    inventory_modules = {
        str(item.get("_raw", {}).get("module_id") or "") for item in armport
    }
    if not module_id or inventory_modules != {module_id}:
        raise ValueError("executable ownership ledger describes another module")

    ledger_sections = raw.get("sections")
    if not isinstance(ledger_sections, list):
        raise ValueError("executable ownership ledger has no section partition")
    by_index: dict[int, dict[str, Any]] = {}
    for item in ledger_sections:
        if not isinstance(item, dict):
            raise ValueError("executable ownership section is malformed")
        index = int(item.get("section_index", -1))
        if index in by_index:
            raise ValueError("executable ownership ledger repeats a section")
        by_index[index] = item
    if set(by_index) != set(sections):
        raise ValueError("executable ownership sections do not match the source ELF")

    shared: dict[int, tuple[tuple[int, int], ...]] = {}
    coverage: list[dict[str, Any]] = []
    classifications: Counter[str] = Counter()
    for index, section in sorted(sections.items()):
        ledger_section = by_index[index]
        if (
            str(ledger_section.get("section") or "") != str(section["name"])
            or int(ledger_section.get("size", -1)) != int(section["size"])
        ):
            raise ValueError("executable ownership section metadata mismatch")
        regions = ledger_section.get("regions")
        if not isinstance(regions, list):
            raise ValueError("executable ownership section has no regions")
        cursor = 0
        intervals: list[tuple[int, int]] = []
        for region in regions:
            if not isinstance(region, dict):
                raise ValueError("executable ownership region is malformed")
            start = int(region.get("offset", -1))
            size = int(region.get("size", 0))
            end = start + size
            if start != cursor or size <= 0 or end > int(section["size"]):
                raise ValueError("executable ownership regions are not a partition")
            if region.get("classification") == "proved_shared_tail":
                intervals.append((start, end))
            cursor = end
        if cursor != int(section["size"]):
            raise ValueError("executable ownership regions do not cover the section")
        shared[index] = tuple(intervals)
        counts = Counter()
        for region in regions:
            counts[str(region["classification"])] += int(region["size"])
        classifications.update(counts)
        coverage.append(
            {
                "section_index": index,
                "section": section["name"],
                "size": section["size"],
                "function_ranges": sum(
                    int(item["section_index"]) == index for item in armport
                ),
                "covered_bytes": section["size"],
                "gap_bytes": 0,
                "overlap_bytes": 0,
                "role": str(ledger_section.get("role") or "classified"),
                "authority": "validated_executable_ownership_partition",
                "classification_bytes": dict(sorted(counts.items())),
            }
        )
    return shared, coverage, classifications


def _inside_shared_tail(
    shared_tail_index: dict[int, tuple[tuple[int, int], ...]],
    *,
    section_index: int,
    section_offset: int,
    size: int,
) -> bool:
    intervals = shared_tail_index.get(section_index, ())
    starts = [item[0] for item in intervals]
    position = bisect_right(starts, section_offset) - 1
    return (
        position >= 0
        and intervals[position][0] <= section_offset
        and section_offset + size <= intervals[position][1]
    )


def reconcile_inventory(
    armport: list[dict[str, Any]],
    reference: list[dict[str, Any]],
    sections: dict[int, dict[str, Any]] | None = None,
    ownership_section_coverage: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    arm_by_rva = {int(item["rva"]): item for item in armport}
    reference_functions = [item for item in reference if int(item["size"]) > 0]
    reference_markers = [item for item in reference if int(item["size"]) <= 0]
    ref_by_rva = {int(item["rva"]): item for item in reference_functions}
    arm_starts = set(arm_by_rva)
    ref_starts = set(ref_by_rva)
    conflicts: list[str] = []

    reference_only = sorted(ref_starts - arm_starts)
    if reference_only:
        conflicts.append("REFERENCE_FUNCTION_STARTS_MISSING_FROM_ARMPORT")

    corrected: list[dict[str, Any]] = []
    relations: Counter[str] = Counter()
    for ordinal, item in enumerate(armport):
        clean = {key: value for key, value in item.items() if not key.startswith("_")}
        clean["inventory_ordinal"] = ordinal
        ref = ref_by_rva.get(int(item["rva"]))
        if ref is None:
            relation = "armport_additional_start"
            if not item["start_evidence_trusted"]:
                conflicts.append("UNTRUSTED_ARMPORT_ADDITIONAL_START")
            clean["reference"] = {"start_corroborated": False}
        elif int(ref["size"]) == int(item["size"]):
            relation = "exact_boundary_match"
            clean["reference"] = {
                "start_corroborated": True,
                "boundary_corroborated": True,
                "source": ref["source"],
                "reported_size": ref["size"],
                "reported_mode_not_used_as_evidence": ref["reported_mode"],
            }
        else:
            arm_end = int(item["rva"]) + int(item["size"])
            ref_end = int(ref["rva"]) + int(ref["size"])
            inner = sorted(
                start for start in arm_starts if int(item["rva"]) < start < ref_end
            )
            if int(item["size"]) < int(ref["size"]) and inner and arm_end == inner[0]:
                relation = "reference_range_refined_by_additional_start"
            else:
                relation = "boundary_conflict"
                conflicts.append("UNEXPLAINED_BOUNDARY_CONFLICT")
            clean["reference"] = {
                "start_corroborated": True,
                "boundary_corroborated": False,
                "source": ref["source"],
                "reported_size": ref["size"],
                "reported_mode_not_used_as_evidence": ref["reported_mode"],
            }
        clean["reconciliation"] = relation
        relations[relation] += 1
        corrected.append(clean)

    rejected = [item for item in corrected if item["inventory_status"] == "rejected"]
    rejected_corroborated = sum(
        bool(item["reference"]["start_corroborated"]) for item in rejected
    )
    section_coverage: list[dict[str, Any]] = []
    if ownership_section_coverage is not None:
        section_coverage = ownership_section_coverage
    elif sections is not None:
        for section_index, section in sorted(sections.items()):
            intervals = sorted(
                (
                    int(item["section_offset"]),
                    int(item["section_offset"]) + int(item["size"]),
                )
                for item in corrected
                if int(item["section_index"]) == section_index
            )
            if not intervals:
                section_coverage.append(
                    {
                        "section_index": section_index,
                        "section": section["name"],
                        "size": section["size"],
                        "function_ranges": 0,
                        "covered_bytes": 0,
                        "gap_bytes": section["size"],
                        "overlap_bytes": 0,
                        "role": "linker_or_nonfunction_executable_section",
                    }
                )
                continue
            cursor = 0
            gap_bytes = 0
            overlap_bytes = 0
            covered_bytes = 0
            for start, end in intervals:
                if start > cursor:
                    gap_bytes += start - cursor
                if start < cursor:
                    overlap_bytes += min(cursor, end) - start
                if end > cursor:
                    covered_bytes += end - max(cursor, start)
                    cursor = end
            if cursor < int(section["size"]):
                gap_bytes += int(section["size"]) - cursor
            if gap_bytes or overlap_bytes:
                conflicts.append("EXECUTABLE_FUNCTION_RANGE_OWNERSHIP_INCOMPLETE")
            section_coverage.append(
                {
                    "section_index": section_index,
                    "section": section["name"],
                    "size": section["size"],
                    "function_ranges": len(intervals),
                    "covered_bytes": covered_bytes,
                    "gap_bytes": gap_bytes,
                    "overlap_bytes": overlap_bytes,
                    "role": "function_owned",
                }
            )
    report = {
        "schema_version": 1,
        "status": "reconciled" if not conflicts else "conflict",
        "counts": {
            "corrected_functions": len(corrected),
            "armport_accepted": sum(
                item["inventory_status"] == "accepted" for item in corrected
            ),
            "armport_rejected_retained": len(rejected),
            "rejected_starts_reference_corroborated": rejected_corroborated,
            "rejected_additional_evidenced_starts": len(rejected)
            - rejected_corroborated,
            "reference_rows": len(reference),
            "reference_function_rows": len(reference_functions),
            "reference_nonfunction_markers_excluded": len(reference_markers),
            "reference_starts_missing_from_armport": len(reference_only),
            **dict(sorted(relations.items())),
        },
        "decisions": {
            "boundary_authority": "armport_structural_evidence",
            "reference_mode_is_isa_evidence": False,
            "rejected_entries_removed": 0,
            "reference_nonfunction_marker_rvas": [
                item["rva"] for item in reference_markers
            ],
        },
        "executable_section_coverage": section_coverage,
        "conflict_codes": sorted(set(conflicts)),
    }
    return corrected, report


def _accepted_exact_pcs(item: dict[str, Any]) -> Iterator[dict[str, Any]]:
    raw = item["_raw"]
    mode = item["entry_mode"]
    if mode not in {"arm", "thumb"}:
        raise ValueError("accepted packet lacks proved entry mode")
    for instruction in raw.get("instructions", []):
        offset = int(instruction["offset"])
        size = int(instruction["size"])
        if not (0 <= offset < offset + size <= int(item["size"])):
            raise ValueError("accepted instruction lies outside function boundary")
        yield {
            "schema_version": 1,
            "section_index": item["section_index"],
            "section": item["section"],
            "section_offset": int(item["section_offset"]) + offset,
            "rva": int(item["rva"]) + offset,
            "mode": mode,
            "size": size,
            "inventory_ordinal": item["inventory_ordinal"],
            "qualification": "accepted_packet",
        }


def _rejected_region_exact_pcs(
    item: dict[str, Any], sections: dict[int, dict[str, Any]]
) -> Iterator[dict[str, Any]]:
    mode = item["entry_mode"]
    if mode not in {"arm", "thumb"}:
        return
    try:
        from capstone import (
            CS_ARCH_ARM,
            CS_MODE_ARM,
            CS_MODE_LITTLE_ENDIAN,
            CS_MODE_THUMB,
            Cs,
        )
    except ImportError as error:
        raise RuntimeError("capstone is required") from error
    decoder = Cs(
        CS_ARCH_ARM,
        (CS_MODE_THUMB if mode == "thumb" else CS_MODE_ARM)
        | CS_MODE_LITTLE_ENDIAN,
    )
    section = sections[int(item["section_index"])]
    data = section["data"]
    evidence = item["_evidence"]
    for region in evidence.get("regions", []):
        if region.get("kind") != "code":
            continue
        relative = int(region["offset"])
        size = int(region["size"])
        start = int(item["section_offset"]) + relative
        end = start + size
        position = start
        for instruction in decoder.disasm(data[start:end], start):
            if instruction.address != position:
                break
            yield {
                "schema_version": 1,
                "section_index": item["section_index"],
                "section": item["section"],
                "section_offset": instruction.address,
                "rva": int(section["address"]) + instruction.address,
                "mode": mode,
                "size": instruction.size,
                "inventory_ordinal": item["inventory_ordinal"],
                "qualification": "rejected_established_code_region",
            }
            position += instruction.size
        if position != end:
            raise ValueError("established rejected code region did not decode exactly")


def build_exact_pc_denominator(
    armport: list[dict[str, Any]],
    corrected: list[dict[str, Any]],
    sections: dict[int, dict[str, Any]],
    decoder_consensus: dict[str, Any] | None = None,
    shared_tail_index: dict[int, tuple[tuple[int, int], ...]] | None = None,
    ownership_classifications: Counter[str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    by_start = {
        (item["section_index"], item["section_offset"]): item for item in armport
    }
    for clean in corrected:
        source = by_start[(clean["section_index"], clean["section_offset"])]
        source["inventory_ordinal"] = clean["inventory_ordinal"]

    exact: dict[tuple[int, int, str, int], dict[str, Any]] = {}
    counts: Counter[str] = Counter()
    region_bytes: Counter[str] = Counter()
    rejected_modes: Counter[str] = Counter()
    shared_tail_duplicate_keys: set[tuple[int, int, str, int]] = set()
    shared_tail_duplicate_claims = 0
    for item in armport:
        if item["inventory_status"] == "accepted":
            candidates = _accepted_exact_pcs(item)
        else:
            rejected_modes[item["entry_mode"] or "unresolved"] += 1
            for region in item["_evidence"].get("regions", []):
                region_bytes[str(region.get("kind") or "unknown")] += int(
                    region.get("size", 0)
                )
            candidates = _rejected_region_exact_pcs(item, sections)
        for record in candidates:
            key = (
                int(record["section_index"]),
                int(record["section_offset"]),
                str(record["mode"]),
                int(record["size"]),
            )
            previous = exact.get(key)
            if previous is not None:
                if shared_tail_index is None or not _inside_shared_tail(
                    shared_tail_index,
                    section_index=key[0],
                    section_offset=key[1],
                    size=key[3],
                ):
                    raise ValueError(
                        "exact PC appears in more than one function outside "
                        "a proved shared tail"
                    )
                shared_tail_duplicate_keys.add(key)
                shared_tail_duplicate_claims += 1
                # Inventory order is stable and assigned after canonical
                # section/start sorting.  Keep the lowest ordinal so input
                # iteration cannot change the selected owner record.
                if int(record["inventory_ordinal"]) < int(
                    previous["inventory_ordinal"]
                ):
                    exact[key] = record
            else:
                exact[key] = record

    records = [exact[key] for key in sorted(exact)]
    counts.update(str(record["qualification"]) for record in records)
    unknown_items = [
        item
        for item in armport
        if item["inventory_status"] == "rejected" and item["entry_mode"] is None
    ]
    known_rejected = [
        item
        for item in armport
        if item["inventory_status"] == "rejected" and item["entry_mode"] is not None
    ]
    unresolved_reason_counts = Counter(
        str(item["rejection_reason"]) for item in armport
        if item["inventory_status"] == "rejected"
    )
    decoder_audit = decoder_consensus or {
        "status": "not_supplied",
        "exact_pcs": 0,
        "engines": {},
    }
    residual_classifications = {
        key: value
        for key, value in sorted((ownership_classifications or {}).items())
        if key in {
            "deferred_unreachable_bytes",
            "sr_unowned_a32_bytes",
            "rejected_bytes",
            "unowned_bytes",
            "ambiguous_bytes",
        }
        and value
    }
    denominator_complete = (
        decoder_audit["status"] == "complete"
        and not unknown_items
        and not known_rejected
        and not any(
            residual_classifications.get(key, 0)
            for key in ("rejected_bytes", "unowned_bytes", "ambiguous_bytes")
        )
    )
    report = {
        "schema_version": 1,
        "status": "complete" if denominator_complete else "incomplete",
        "denominator_kind": (
            "multi_decoder_qualified_exact_pc_floor"
            if decoder_audit["status"] == "complete"
            else "single_decoder_qualified_exact_pc_floor"
        ),
        "qualified_exact_pcs": len(records),
        "shared_tail_canonicalization": {
            "policy": "lowest_inventory_ordinal_within_proved_shared_tail",
            "duplicate_pcs": len(shared_tail_duplicate_keys),
            "additional_claims": shared_tail_duplicate_claims,
        },
        "historical_accepted_packet_exact_pcs": counts["accepted_packet"],
        "newly_accounted_rejected_region_exact_pcs": counts[
            "rejected_established_code_region"
        ],
        "complete_whole_library_denominator": denominator_complete,
        "classified_non_denominator_bytes": residual_classifications,
        "independent_decoder_audit": decoder_audit,
        "unresolved": {
            "unknown_isa_functions": len(unknown_items),
            "unknown_isa_range_bytes": sum(int(item["size"]) for item in unknown_items),
            "known_isa_rejected_functions": len(known_rejected),
            "known_isa_unexplained_bytes": region_bytes["unexplained"],
            "known_isa_data_bytes": region_bytes["data"],
            "known_isa_padding_bytes": region_bytes["padding"],
            "dominant_rejection_reasons": [
                {"reason": reason, "functions": count}
                for reason, count in unresolved_reason_counts.most_common(12)
            ],
        },
        "rejected_entry_modes": dict(sorted(rejected_modes.items())),
        "decision": {
            "heavy_semantic_coverage_ready": denominator_complete,
            "reason_code": (
                "STATIC_EXACT_PC_DENOMINATOR_COMPLETE"
                if denominator_complete
                else "STATIC_EXACT_PC_DENOMINATOR_INCOMPLETE"
            ),
            "next_gate": (
                "SR instruction/form census"
                if denominator_complete
                else "recover ISA state and complete code ownership for rejected functions"
            ),
        },
    }
    return records, report


def load_decoder_consensus(
    manifest_path: Path,
    *,
    source_path: Path,
    exact_pcs: Iterable[dict[str, Any]],
) -> dict[str, Any]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != 1 or manifest.get("status") != "complete":
        raise ValueError("independent decoder manifest is not complete schema 1")
    source = manifest.get("source", {})
    if (
        int(source.get("size", -1)) != source_path.stat().st_size
        or source.get("sha256") != _sha256_file(source_path)
    ):
        raise ValueError("independent decoder evidence describes another source")
    evidence_path = manifest_path.parent / str(manifest.get("records", ""))
    if not evidence_path.is_file():
        raise ValueError("independent decoder evidence records are missing")
    if manifest.get("records_sha256") != _sha256_file(evidence_path):
        raise ValueError("independent decoder evidence integrity check failed")

    expected = {
        (
            int(item["section_index"]),
            int(item["section_offset"]),
            str(item["mode"]),
            int(item["size"]),
        )
        for item in exact_pcs
    }
    observed: set[tuple[int, int, str, int]] = set()
    engines: Counter[str] = Counter()
    with gzip.open(evidence_path, "rt", encoding="utf-8") as handle:
        for line in handle:
            raw = json.loads(line)
            if raw.get("decision") != "agree":
                raise ValueError("independent decoder evidence contains a disagreement")
            key = (
                int(raw["section_index"]),
                int(raw["section_offset"]),
                str(raw["mode"]),
                int(raw["size"]),
            )
            if key in observed:
                raise ValueError("independent decoder evidence contains duplicate PCs")
            observed.add(key)
            engines[str(raw["engine"])] += 1
    if observed != expected:
        raise ValueError("independent decoder evidence does not match the exact-PC set")
    if int(manifest.get("records_count", -1)) != len(observed):
        raise ValueError("independent decoder evidence count does not reconcile")
    return {
        "status": "complete",
        "exact_pcs": len(observed),
        "engines": dict(sorted(engines.items())),
        "contract": "exact_mode_and_instruction_size_agreement",
    }


def _write_json(path: Path, value: dict[str, Any]) -> None:
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def _write_jsonl(path: Path, records: Iterable[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, sort_keys=True, separators=(",", ":")))
            handle.write("\n")


def _write_jsonl_gzip(path: Path, records: Iterable[dict[str, Any]]) -> None:
    with path.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
            with io.TextIOWrapper(compressed, encoding="utf-8") as text:
                for record in records:
                    text.write(
                        json.dumps(record, sort_keys=True, separators=(",", ":"))
                    )
                    text.write("\n")


def run(args: argparse.Namespace) -> dict[str, Any]:
    if not _same_bytes(args.source_elf, args.reference_elf):
        raise ValueError("ARMport and reference inventories describe different binaries")
    sections = _load_sections(args.source_elf)
    armport = load_armport_inventory(args.functions, args.rejected, sections)
    shared_tail_index, ownership_coverage, ownership_classifications = load_shared_tail_index(
        args.executable_ownership,
        sections=sections,
        armport=armport,
    )
    reference = load_reference_inventory(args.reference_funcbounds)
    corrected, reconciliation = reconcile_inventory(
        armport,
        reference,
        sections,
        ownership_section_coverage=ownership_coverage,
    )
    exact_pcs, denominator = build_exact_pc_denominator(
        armport,
        corrected,
        sections,
        shared_tail_index=shared_tail_index,
        ownership_classifications=ownership_classifications,
    )
    if args.decoder_consensus_manifest is not None:
        consensus = load_decoder_consensus(
            args.decoder_consensus_manifest,
            source_path=args.source_elf,
            exact_pcs=exact_pcs,
        )
        exact_pcs, denominator = build_exact_pc_denominator(
            armport,
            corrected,
            sections,
            decoder_consensus=consensus,
            shared_tail_index=shared_tail_index,
            ownership_classifications=ownership_classifications,
        )

    args.output_dir.mkdir(parents=True, exist_ok=True)
    _write_jsonl(args.output_dir / "corrected-static-functions.jsonl", corrected)
    _write_jsonl_gzip(args.output_dir / "qualified-exact-pcs.jsonl.gz", exact_pcs)
    module_id = str(armport[0].get("_raw", {}).get("module_id") or "")
    _write_json(
        args.output_dir / "sr-structural-scope.json",
        {
            "schema_version": 1,
            "source_sha256": _sha256_file(args.source_elf),
            "library": module_id.split(":", 1)[0] or args.source_elf.name,
            "scope": "decoder_qualified_exact_pcs",
            "eligible_source_instructions": [
                [item["rva"], item["mode"], item["size"]] for item in exact_pcs
            ],
        },
    )
    _write_json(args.output_dir / "reconciliation-report.json", reconciliation)
    _write_json(args.output_dir / "exact-pc-denominator.json", denominator)
    return {"reconciliation": reconciliation, "denominator": denominator}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-elf", type=Path, required=True)
    parser.add_argument("--functions", type=Path, required=True)
    parser.add_argument("--rejected", type=Path, required=True)
    parser.add_argument("--reference-elf", type=Path, required=True)
    parser.add_argument("--reference-funcbounds", type=Path, required=True)
    parser.add_argument("--executable-ownership", type=Path, required=True)
    parser.add_argument("--decoder-consensus-manifest", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    return parser


def main() -> int:
    result = run(_parser().parse_args())
    reconciliation = result["reconciliation"]
    denominator = result["denominator"]
    print(
        f"inventory={reconciliation['status']} "
        f"functions={reconciliation['counts']['corrected_functions']} "
        f"rejected_retained={reconciliation['counts']['armport_rejected_retained']}"
    )
    print(
        f"qualified_exact_pcs={denominator['qualified_exact_pcs']} "
        f"new_exact_pcs={denominator['newly_accounted_rejected_region_exact_pcs']}"
    )
    print(
        f"denominator={denominator['status']} "
        f"decision={denominator['decision']['reason_code']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
