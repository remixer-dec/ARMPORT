#!/usr/bin/env python3
"""Canonicalize, prioritize, and summarize a Mproj unit frontier."""

from __future__ import annotations

import argparse
import bisect
import json
from collections import defaultdict
from pathlib import Path

from armport.io import read_jsonl, write_gzip_jsonl, write_json
from armport.mproj_unit_frontier import (
    MprojUnitFrontierRecord,
    prioritize_mproj_unit_frontier,
    summarize_mproj_unit_frontier,
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("inputs", nargs="*", type=Path)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--packets", type=Path)
    parser.add_argument("--graph-records", type=Path)
    parser.add_argument("--units", type=Path)
    parser.add_argument("--rejections", type=Path)
    parser.add_argument("--ownership-cache", type=Path)
    parser.add_argument("--library")
    parser.add_argument("--covered-pcs", type=Path)
    parser.add_argument("--frontier", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    args = parser.parse_args()
    extract_paths = (
        args.source,
        args.packets,
        args.graph_records,
        args.units,
        args.rejections,
        args.ownership_cache,
    )
    if any(path is not None for path in extract_paths) and not all(
        path is not None for path in extract_paths
    ):
        parser.error("artifact extraction requires source, packets, graph-records, units, rejections, and ownership-cache")
    if not args.inputs and not all(path is not None for path in extract_paths):
        parser.error("provide frontier inputs or a complete artifact extraction set")
    extracted, static_covered = (
        _extract_frontier(
            source=args.source,
            packets=args.packets,
            graph_records=args.graph_records,
            units=args.units,
            rejections=args.rejections,
            ownership_cache=args.ownership_cache,
            library=args.library or args.source.name,
        )
        if all(path is not None for path in extract_paths)
        else ((), set())
    )
    records = tuple(extracted) + tuple(
        MprojUnitFrontierRecord.from_record(record)
        for path in args.inputs
        for record in read_jsonl(path)
    )
    covered = (
        {
            int(str(record["guest_pc"]), 0)
            for record in read_jsonl(args.covered_pcs)
        }
        if args.covered_pcs is not None
        else set()
    )
    covered.update(static_covered)
    ordered = prioritize_mproj_unit_frontier(records, covered_source_pcs=covered)
    write_gzip_jsonl(args.frontier, (item.as_record() for item in ordered))
    summary = summarize_mproj_unit_frontier(ordered, covered_source_pcs=covered)
    write_json(args.summary, summary)
    print(json.dumps(summary, sort_keys=True))
    return 0


_REASON_FAMILY = {
    "MPROJ_UNIT_BUILD_CACHE_CFG_NOT_LINEAR": "cache_cfg",
    "MPROJ_UNIT_BUILD_SOURCE_CFG_NOT_LINEAR": "source_cfg",
    "MPROJ_UNIT_BUILD_SOURCE_ENTRY_AMBIGUOUS": "source_cfg",
    "MPROJ_UNIT_BUILD_SOURCE_EXIT_UNDECLARED": "source_cfg",
    "MPROJ_UNIT_BUILD_SOURCE_OWNERSHIP_MISSING": "ownership_missing",
    "MPROJ_UNIT_BUILD_SOURCE_OWNERSHIP_AMBIGUOUS": "ownership_ambiguous",
    "MPROJ_UNIT_BUILD_EXIT_CONTRACT_REQUIRED": "helper_return_endpoints",
}
_ATOMIC_MNEMONICS = ("ldrex", "strex", "ldaex", "stlex", "swp", "cas")


def _extract_frontier(
    *,
    source: Path,
    packets: Path,
    graph_records: Path,
    units: Path,
    rejections: Path,
    ownership_cache: Path,
    library: str,
) -> tuple[tuple[MprojUnitFrontierRecord, ...], set[int]]:
    """Extract exact unrepresented PCs from canonical V10 artifacts."""

    corpus_pcs, atomic_pcs = _packet_pcs(source, packets)
    ordered_corpus = sorted(corpus_pcs)
    graph: dict[int, dict[str, int]] = {}
    for record in read_jsonl(graph_records):
        if record.get("record_kind") != "fragment":
            continue
        span = record.get("source_span") or {}
        cache = record.get("cache_reference") or {}
        try:
            owner = int(record["record_index"])
            graph[owner] = {
                "source_start": int(str(span["start_guest_pc"]), 0),
                "source_end": int(str(span["end_guest_pc_exclusive"]), 0),
                "cache_start": int(cache.get("code_offset", 0)),
                "cache_end": int(cache.get("code_offset", 0))
                + int(cache.get("code_size", 0)),
            }
        except (KeyError, TypeError, ValueError):
            continue

    covered: set[int] = set()
    covered_by_owner: defaultdict[int, set[int]] = defaultdict(set)
    for unit in read_jsonl(units):
        owner = int(unit["owner_fragment_index"])
        pcs = {
            int(str(item["guest_pc"]), 0)
            for item in unit.get("source_instructions", ())
        }
        covered.update(pcs)
        covered_by_owner[owner].update(pcs)

    owner_pcs: dict[int, set[int]] = {}
    candidate_owners: defaultdict[int, set[int]] = defaultdict(set)
    atomic_owners: set[int] = set()
    for record in read_jsonl(ownership_cache):
        owner = int(record["owner_fragment_index"])
        effects = record.get("effects", ())
        pcs = {
            int(str(effect["guest_pc"]), 0)
            for effect in effects
            if effect.get("guest_pc") is not None
        }
        owner_pcs[owner] = pcs
        for effect in effects:
            candidate_owners[owner].update(
                int(value)
                for value in effect.get("cache_candidate_fragment_indices", ())
            )
            if str(effect.get("mnemonic", "")).lower().startswith(_ATOMIC_MNEMONICS):
                atomic_owners.add(owner)

    rejected = {
        int(record["owner_fragment_index"]): record
        for record in read_jsonl(rejections)
    }

    def pcs_for_owner(owner: int) -> set[int]:
        if owner in owner_pcs:
            return set(owner_pcs[owner])
        span = graph.get(owner)
        if span is None:
            return set()
        left = bisect.bisect_left(ordered_corpus, span["source_start"])
        right = bisect.bisect_left(ordered_corpus, span["source_end"], lo=left)
        return set(ordered_corpus[left:right])

    values: list[MprojUnitFrontierRecord] = []
    owners = sorted(set(covered_by_owner) | set(rejected))
    for owner in owners:
        source_pcs = pcs_for_owner(owner) - covered
        if not source_pcs:
            continue
        rejection = rejected.get(owner)
        if rejection is None:
            family = "residual_subfragment"
            details = {"library": library, "basis": "owner_pcs_minus_static_units"}
            target_kind = None
            obligations = 4
        else:
            reason = str(rejection["reason_code"])
            details = {
                "library": library,
                "reason_code": reason,
                **dict(rejection.get("details") or {}),
            }
            target_kind = details.get("target_kind")
            if reason == "MPROJ_UNIT_BUILD_MEMORY_CONTRACT_REQUIRED":
                family = (
                    "atomic_exclusive_memory"
                    if owner in atomic_owners or bool(source_pcs & atomic_pcs)
                    else "remaining_memory"
                )
                obligations = 6
            else:
                family = _REASON_FAMILY.get(reason, "source_cfg")
                outcomes = int(details.get("required_path_outcomes", 1))
                obligations = max(4, outcomes * 4)
        span = graph.get(owner, {})
        values.append(
            MprojUnitFrontierRecord.create(
                family=family,
                owner_fragment_index=owner,
                source_pcs=source_pcs,
                cache_start=int(span.get("cache_start", 0)),
                cache_end=int(span.get("cache_end", 0)),
                candidate_owner_indices=(
                    candidate_owners.get(owner, ())
                    if family == "ownership_ambiguous"
                    else ()
                ),
                target_kind=str(target_kind) if target_kind is not None else None,
                estimated_obligations=obligations,
                details=details,
            )
        )
    represented = covered | {
        pc for value in values for pc in value.source_pcs
    }
    unattributed = corpus_pcs - represented
    if unattributed:
        values.append(
            MprojUnitFrontierRecord.create(
                family="ownership_missing",
                owner_fragment_index=0,
                source_pcs=unattributed,
                cache_start=0,
                cache_end=0,
                estimated_obligations=4,
                details={
                    "library": library,
                    "reason_code": "MPROJ_UNIT_FRONTIER_CORPUS_UNATTRIBUTED",
                    "basis": "source_corpus_minus_static_units_and_fragment_frontier",
                },
            )
        )
    return tuple(values), covered


def _packet_pcs(source: Path, packets: Path) -> tuple[set[int], set[int]]:
    from elftools.elf.elffile import ELFFile

    pcs: set[int] = set()
    atomic: set[int] = set()
    with source.open("rb") as handle:
        elf = ELFFile(handle)
        section_addresses = {
            index: int(section["sh_addr"])
            for index, section in enumerate(elf.iter_sections())
        }
    for packet in read_jsonl(packets):
        boundary = (packet.get("extraction_evidence") or {}).get("boundary") or {}
        section_index = int(boundary["section_index"])
        start = section_addresses[section_index] + int(boundary["section_offset"])
        for instruction in packet.get("instructions", ()):
            pc = start + int(instruction["offset"])
            pcs.add(pc)
            if str(instruction.get("mnemonic", "")).lower().startswith(_ATOMIC_MNEMONICS):
                atomic.add(pc)
    return pcs, atomic


if __name__ == "__main__":
    raise SystemExit(main())
