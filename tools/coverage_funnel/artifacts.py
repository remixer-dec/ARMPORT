"""Read existing artifacts through their existing validation boundaries.

The only new identity is the input manifest boundary. File pins detect changes
to consumed artifacts; historical units, caches, and frontier records are never
rewritten. A static plan index is checked against freshly reconstructed plans,
without executing ARM/AArch64 or accessing a result cache.
"""

from bisect import bisect_left
from pathlib import Path
from typing import Any

from armport.io import read_json, read_jsonl, sha256_file, stable_digest
from armport.mproj_bridge import MprojCacheError
from armport.mproj_verification_ir import (
    MprojSourceInstruction, MprojVerificationUnit, MprojVerificationUnitEvidence,
    require_mproj_source_boundary, validate_mproj_accepted_verification_unit_evidence,
)

from .accounting import Candidate, Survey

REQUIRED = {"source", "cache", "runtime", "packets", "graph_report", "graph_records",
            "closure_report", "closure_records", "ownership_cache", "units", "anchors",
            "rejections", "accepted_units", "accepted_evidence"}
OPTIONAL = {"plan_index", "selection", "after_units", "after_evidence", "coverage_scope",
            "cost_snapshot"}


def freeze_config(path: Path) -> dict[str, Any]:
    config = read_json(path)
    if set(config) != {"schema_version", "libraries"} or config["schema_version"] != 1:
        raise ValueError("FUNNEL_CONFIG_SCHEMA")
    if not isinstance(config["libraries"], list) or not config["libraries"]:
        raise ValueError("FUNNEL_CONFIG_LIBRARIES")
    libraries = []
    for item in config["libraries"]:
        if (set(item) - {"library", "artifacts", "level1", "master_seed", "instruction_limit", "proposal"}
                or not isinstance(item.get("library"), str) or not item["library"]):
            raise ValueError("FUNNEL_CONFIG_LIBRARY")
        artifacts = item["artifacts"]
        if REQUIRED - set(artifacts) or set(artifacts) - REQUIRED - OPTIONAL:
            raise ValueError("FUNNEL_CONFIG_ARTIFACTS")
        if ("after_units" in artifacts) != ("after_evidence" in artifacts):
            raise ValueError("FUNNEL_CONFIG_AFTER_LEDGER_PAIR")
        if "plan_index" in artifacts and not {"master_seed", "instruction_limit"} <= set(item):
            raise ValueError("FUNNEL_CONFIG_PLAN_PARAMETERS_REQUIRED")
        if not isinstance(item.get("level1", False), bool):
            raise ValueError("FUNNEL_CONFIG_LEVEL1")
        for name in ("master_seed", "instruction_limit"):
            if name in item and (type(item[name]) is not int or item[name] < (1 if name == "instruction_limit" else 0)):
                raise ValueError("FUNNEL_CONFIG_PLAN_PARAMETERS")
        from .planning import validate_proposal_options
        validate_proposal_options(item.get("proposal", {}))
        files = {}
        for name, raw in artifacts.items():
            if not isinstance(raw, str) or not raw:
                raise ValueError("FUNNEL_CONFIG_PATH")
            artifact = (path.parent / raw).resolve()
            files[name] = {"path": str(artifact), "sha256": sha256_file(artifact)}
        ownership_manifest = Path(files["ownership_cache"]["path"] + ".manifest.json")
        files["ownership_manifest"] = {"path": str(ownership_manifest),
                                       "sha256": sha256_file(ownership_manifest)}
        libraries.append({**{key: value for key, value in item.items() if key != "artifacts"},
                          "artifacts": files})
    if len({item["library"] for item in libraries}) != len(libraries):
        raise ValueError("FUNNEL_DUPLICATE_LIBRARY")
    if len({item["artifacts"]["source"]["sha256"] for item in libraries}) != len(libraries):
        raise ValueError("FUNNEL_DUPLICATE_SOURCE_ARTIFACT")
    body = {"schema_version": 1, "family": "helper-only",
            "libraries": sorted(libraries, key=lambda item: item["library"])}
    return {**body, "manifest_id": stable_digest(body)}


def _stamp(path: Path):
    stat = path.stat()
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


def validate_manifest(manifest: dict[str, Any]) -> dict[Path, tuple[int, ...]]:
    body = {k: v for k, v in manifest.items() if k != "manifest_id"}
    if (manifest.get("schema_version") != 1 or manifest.get("family") != "helper-only"
            or manifest.get("manifest_id") != stable_digest(body)):
        raise ValueError("FUNNEL_STALE_MANIFEST")
    libraries = manifest["libraries"]
    if (not libraries or len({i["library"] for i in libraries}) != len(libraries)
            or len({i["artifacts"]["source"]["sha256"] for i in libraries}) != len(libraries)):
        raise ValueError("FUNNEL_DUPLICATE_LIBRARY_OR_SOURCE")
    stamps = {}
    for item in libraries:
        for name, artifact in item["artifacts"].items():
            path = Path(artifact["path"])
            before = _stamp(path)
            if sha256_file(path) != artifact["sha256"] or _stamp(path) != before:
                raise ValueError(f"FUNNEL_STALE_ARTIFACT: {name}")
            stamps[path] = before
    return stamps


def require_unchanged(stamps: dict[Path, tuple[int, ...]]) -> None:
    # Avoid a second full scan of large files. inode/ctime also catch replacement
    # and edits which preserve size or restore mtime during a trusted local read.
    if any(_stamp(path) != before for path, before in stamps.items()):
        raise ValueError("FUNNEL_INPUT_CHANGED_DURING_SURVEY")


def qualified(source: str, instructions):
    return {(source, *instruction.identity) for instruction in instructions}


def ledger(units_path: Path, evidence_path: Path, source: str):
    units = tuple(MprojVerificationUnit.from_record(row) for row in read_jsonl(units_path))
    require_mproj_source_boundary(units, source_sha256=source)
    # Check the graph before the cumulative evidence validator follows successors.
    unit_ids = {u.unit_id for u in units}
    if any(set(u.entry_dependency_unit_ids) - unit_ids or
           {s for p in u.paired_exits for s in p.successor_unit_ids} - unit_ids for u in units):
        raise ValueError("FUNNEL_LEDGER_DEPENDENCY_MISSING")
    promoted = validate_mproj_accepted_verification_unit_evidence(
        units=units, evidence=(MprojVerificationUnitEvidence.from_record(row)
                               for row in read_jsonl(evidence_path)))
    return {pc for unit in promoted.values() for pc in qualified(source, unit.source_instructions)}


def packet_corpus(source_path: Path, packet_path: Path, source: str):
    from elftools.elf.elffile import ELFFile
    pcs = set()
    with source_path.open("rb") as stream:
        elf = ELFFile(stream)
        if elf.elfclass != 32 or elf.header["e_machine"] != "EM_ARM":
            raise ValueError("FUNNEL_SOURCE_NOT_ARM32")
        for packet in read_jsonl(packet_path):
            boundary = packet["extraction_evidence"]["boundary"]
            section = elf.get_section(int(boundary["section_index"]))
            offset = int(boundary["section_offset"])
            size = int(boundary.get("size", packet["code_size"]))
            if section is None or offset < 0 or size <= 0 or offset + size > int(section["sh_size"]):
                raise ValueError("FUNNEL_PACKET_BOUNDS")
            isa = str(packet["source_isa"])
            if not (isa.startswith("arm") or isa.startswith("thumb")):
                raise ValueError("FUNNEL_PACKET_ISA")
            for instruction in packet["instructions"]:
                delta, width = int(instruction["offset"]), int(instruction["size"])
                if delta < 0 or delta + width > size:
                    raise ValueError("FUNNEL_PACKET_INSTRUCTION_BOUNDS")
                pc = MprojSourceInstruction.from_record({
                    "guest_pc": int(section["sh_addr"]) + offset + delta,
                    "isa_state": "thumb" if isa.startswith("thumb") else "arm", "size": width})
                pcs.add((source, *pc.identity))
    if not pcs:
        raise ValueError("FUNNEL_EMPTY_CORPUS")
    return pcs


def _admission(units, *, level1: bool):
    from armport.mproj_unit_prioritization import (
        admit_mproj_pre_helper_units, prioritize_mproj_verification_units,
    )
    # One canonical admission artifact for the whole boundary. Do not create
    # per-unit plan identities merely to recover diagnostic first-error labels.
    plan = prioritize_mproj_verification_units(units=units, include_zero_marginal=True)
    result = admit_mproj_pre_helper_units(units=units, candidate_priority_plan=plan, level1=level1)
    admitted = {row["unit_id"] for row in result["selections"]}
    return ({unit.unit_id: () if unit.unit_id in admitted else ("ADMISSION_REJECTED",) for unit in units},
            dict(sorted(result["rejection_counts"].items())))


def _plans(item, paths, units, anchors, cache, source, runtime):
    from armport.mproj_differential import MprojDifferentialHarness
    from armport.mproj_emulator import MprojUnicornBoundaryRunner
    from armport.mproj_runtime_state import MprojRuntimeStateContract
    from armport.mproj_unit_campaign import build_mproj_verification_unit_execution_plan

    if "plan_index" not in paths:
        return set()
    by_id = {u.unit_id: u for u in units}
    runner = None
    planned = set()
    for row in read_jsonl(paths["plan_index"]):
        unit_id = row["unit_id"]
        if unit_id not in by_id or unit_id in planned:
            raise ValueError("FUNNEL_PLAN_UNKNOWN_OR_DUPLICATE_UNIT")
        unit = by_id[unit_id]
        if runner is None:
            runner = MprojUnicornBoundaryRunner(cache=cache, source_path=paths["source"], runtime_sha256=runtime)
            contract = MprojDifferentialHarness(MprojRuntimeStateContract(runner.dispatcher)).contract_id
        anchor_ids = {c.entry_anchor_id for c in unit.entry_cutpoints if c.entry_anchor_id}
        if len(anchor_ids) > 1 or anchor_ids - set(anchors):
            raise ValueError("FUNNEL_PLAN_ANCHOR_CLOSURE")
        plan = build_mproj_verification_unit_execution_plan(
            runner=runner, unit=unit, anchor=anchors[next(iter(anchor_ids))] if anchor_ids else None,
            differential_contract_id=contract, master_seed=item["master_seed"],
            instruction_limit=item["instruction_limit"], artifact_mode="identity")
        if row["plan_id"] != plan["plan_id"]:
            raise ValueError("FUNNEL_STALE_EXECUTION_PLAN")
        if (plan["source_identity"] != source or plan["required_obligation_ids"] != list(unit.required_obligation_ids)
                or plan["directed_rejections"]
                or not set(unit.required_path_outcome_ids) <= {r["outcome_id"] for r in plan["directed_recipes"]}
                or set(unit.required_fault_ids) != {r["fault_id"] for r in plan["fault_recipes"]}):
            raise ValueError("FUNNEL_INCOMPLETE_EXECUTION_PLAN")
        planned.add(unit_id)
    return planned


def load_survey(item: dict[str, Any]):
    from armport.mproj_block_anchors import MprojBlockAnchor
    from armport.mproj_bridge import parse_mproj_cache, _validate_cache_source_identity
    from armport.mproj_selection import _decision_stratum_components
    from armport.mproj_source_ownership import MprojSourceOwnershipIndex
    from armport.mproj_static_closure import _validate_graph
    from armport.mproj_verification_builder import (
        MprojVerificationUnitRejection, _validated_closure_decisions, _unit_anchor_ids,
    )
    from armport.mproj_unit_prioritization import validate_mproj_unit_priority_plan

    paths = {name: Path(value["path"]) for name, value in item["artifacts"].items()}
    source = item["artifacts"]["source"]["sha256"]
    runtime = item["artifacts"]["runtime"]["sha256"]
    cache = parse_mproj_cache(paths["cache"])
    _validate_cache_source_identity(cache, paths["source"])
    graph_report, closure_report = read_json(paths["graph_report"]), read_json(paths["closure_report"])
    graph = []
    graph_ids = []

    def graph_stream():
        for row in read_jsonl(paths["graph_records"]):
            graph_ids.append(row["record_id"])
            if row["record_kind"] == "fragment":
                graph.append(row)
            yield row

    _validate_graph(cache=cache, source_sha256=source, runtime_sha256=runtime,
                    graph_report=graph_report, graph_records=graph_stream())
    decisions = _validated_closure_decisions(
        cache=cache, source_sha256=source, runtime_sha256=runtime,
        graph_id=graph_report["graph_id"], report=closure_report,
        records=read_jsonl(paths["closure_records"]))
    components = frozenset({"declared_cache_runtime_helper"})
    owner_ids = frozenset(index for (kind, index), row in decisions.items()
                          if kind == "fragment" and _decision_stratum_components(row) == components)
    ownership_manifest = read_json(paths["ownership_manifest"])
    ownership_identity = {
        "source_sha256": source, "cache_sha256": cache.sha256,
        "graph_id": graph_report["graph_id"], "closure_id": closure_report["closure_id"],
        "packet_corpus_sha256": item["artifacts"]["packets"]["sha256"],
        "include_raw_elf_fallback": ownership_manifest["input_identity"]["include_raw_elf_fallback"],
    }
    ownership = MprojSourceOwnershipIndex.load_filtered_cache(
        paths["ownership_cache"], cache=cache, graph_records=tuple(graph),
        graph_record_ids_digest=stable_digest(sorted(graph_ids)),
        input_identity=ownership_identity, owner_fragment_indices=owner_ids)
    corpus = packet_corpus(paths["source"], paths["packets"], source)
    if "coverage_scope" in paths:
        from armport.mproj_coverage_scope import validate_mproj_coverage_scope
        scope = read_json(paths["coverage_scope"])
        validate_mproj_coverage_scope(scope, units=(), source_sha256=source,
                                     library=item["library"], library_key=scope["library_key"],
                                     denominator=len(corpus))
        if {(source, *pc) for pc in scope["eligible_source_instructions"]} != corpus:
            raise ValueError("FUNNEL_COVERAGE_DENOMINATOR_DIFFERS")
    baseline = ledger(paths["accepted_units"], paths["accepted_evidence"], source)
    after = ledger(paths["after_units"], paths["after_evidence"], source) if "after_units" in paths else None
    by_owner = {int(row["record_index"]): row for row in graph}
    owners = {owner: qualified(source, ownership.instructions_by_owner.get(owner, ())) for owner in owner_ids}
    # Graph intervals are an explicitly separate upper bound, never exact owners.
    ordered_corpus = sorted(corpus, key=lambda pc: pc[1])
    addresses = [pc[1] for pc in ordered_corpus]
    upper_bound = set()
    for owner in owner_ids:
        span = by_owner[owner].get("source_span") or {}
        if "start_guest_pc" in span and "end_guest_pc_exclusive" in span:
            left = bisect_left(addresses, int(str(span["start_guest_pc"]), 0))
            right = bisect_left(addresses, int(str(span["end_guest_pc_exclusive"]), 0))
            upper_bound.update(ordered_corpus[left:right])
    owner_reasons = {}
    for row in read_jsonl(paths["rejections"]):
        rejection = MprojVerificationUnitRejection.from_record(row)
        owner = rejection.owner_fragment_index
        if (owner not in by_owner or rejection.owner_record_id != by_owner[owner]["record_id"]
                or rejection.decision_id != decisions[("fragment", owner)]["decision_id"]):
            raise ValueError("FUNNEL_STALE_REJECTION_OWNER")
        if owner in owner_ids:
            owner_reasons[owner] = tuple(sorted(set(owner_reasons.get(owner, ())) | {rejection.reason_code}))
    units = []
    seen = set()
    for row in read_jsonl(paths["units"]):
        unit = MprojVerificationUnit.from_record(row)
        require_mproj_source_boundary((unit,), source_sha256=source)
        if unit.cache_sha256 != cache.sha256 or unit.runtime_sha256 != runtime:
            raise ValueError("FUNNEL_STALE_UNIT_BOUNDARY")
        if unit.unit_id in seen:
            raise ValueError("FUNNEL_DUPLICATE_UNIT")
        seen.add(unit.unit_id)
        if unit.owner_record_id != by_owner[unit.owner_fragment_index]["record_id"]:
            raise ValueError("FUNNEL_STALE_UNIT_OWNER")
        if unit.owner_fragment_index in owner_ids:
            units.append(unit)
    anchors = {}
    for row in read_jsonl(paths["anchors"]):
        anchor = MprojBlockAnchor.from_record(row)
        if (anchor.source_sha256 != source or anchor.cache_sha256 != cache.sha256
                or anchor.runtime_sha256 != runtime):
            raise ValueError("FUNNEL_STALE_ANCHOR_BOUNDARY")
        anchors[anchor.anchor_id] = anchor
    units.sort(key=lambda u: (u.owner_fragment_index, u.cache_start, u.cache_end, u.unit_id))
    labels = {u.unit_id: f"owner-{u.owner_fragment_index}/unit-{i}" for i, u in enumerate(units)}
    # Successors and inferred predecessors are required companions, even at zero marginal mass.
    dependencies = {u.unit_id: set(u.entry_dependency_unit_ids) for u in units}
    for unit in units:
        for paired in unit.paired_exits:
            for successor in paired.successor_unit_ids:
                dependencies[unit.unit_id].add(successor)
                if successor in dependencies:
                    dependencies[successor].add(unit.unit_id)
    admitted_reasons, admission_counts = _admission(units, level1=item.get("level1", False))
    planned = _plans(item, paths, units, anchors, cache, source, runtime)
    candidates = []
    from .planning import unit_shape
    for unit in units:
        pcs = qualified(source, unit.source_instructions)
        anchor_ids = {c.entry_anchor_id for c in unit.entry_cutpoints if c.entry_anchor_id}
        construction_reasons = []
        if not pcs <= owners[unit.owner_fragment_index]:
            construction_reasons.append("OWNERSHIP_NOT_ESTABLISHED")
        if len(anchor_ids) > 1 or anchor_ids - set(anchors):
            construction_reasons.append("ENTRY_ANCHOR_MISSING")
        if anchor_ids and any(c.entry_anchor_id is None for c in unit.entry_cutpoints):
            construction_reasons.append("ENTRY_ANCHOR_INCONSISTENT")
        if _unit_anchor_ids((unit,)) - set(anchors):
            construction_reasons.append("BOUNDARY_ANCHOR_MISSING")
        for anchor_id in anchor_ids & set(anchors):
            anchor = anchors[anchor_id]
            if (anchor.owner_record_id != unit.owner_record_id
                    or anchor.owner_fragment_index != unit.owner_fragment_index
                    or anchor.cache_code_offset != unit.cache_start
                    or anchor.binding_profile_id != unit.binding_profile_id
                    or anchor.live_state != unit.live_in
                    or {c.key for c in unit.entry_cutpoints} != {anchor.key}):
                raise ValueError("FUNNEL_ANCHOR_UNIT_BINDING_DIFFERS")
        # A unit retains its entire PC set, including any out-of-corpus instructions.
        if construction_reasons:
            owner_reasons[unit.owner_fragment_index] = tuple(sorted(set(
                owner_reasons.get(unit.owner_fragment_index, ())) | set(construction_reasons)))
        reasons = (*construction_reasons, *admitted_reasons[unit.unit_id])
        candidates.append(Candidate(
            label=labels[unit.unit_id], owner=unit.owner_fragment_index, pcs=frozenset(pcs),
            constructed=not construction_reasons,
            executable=False if reasons else (True if unit.unit_id in planned else None),
            blockers=tuple(sorted(set(reasons))), diagnosis_complete=False,
            dependencies=tuple(sorted(labels.get(d, "outside-scope-dependency") for d in dependencies[unit.unit_id])),
            shape=unit_shape(unit, components)))
    selected = None
    if "selection" in paths:
        selection = read_json(paths["selection"])
        validate_mproj_unit_priority_plan(selection)
        selection_ids = {r["unit_id"] for r in selection["selections"]}
        accepted_input_sets = (sorted(labels), sorted(selection_ids),
                               sorted(u.unit_id for u in units if not admitted_reasons[u.unit_id]))
        if selection.get("unit_ids_digest") not in {stable_digest(ids) for ids in accepted_input_sets}:
            raise ValueError("FUNNEL_SELECTION_INPUT_UNITS_DIFFER")
        if not selection_ids <= set(labels):
            raise ValueError("FUNNEL_SELECTION_OUTSIDE_SCOPE")
        if ("initially_covered_instructions_digest" in selection
                and selection["initially_covered_instructions_digest"] != stable_digest(sorted(pc[1:] for pc in baseline))):
            raise ValueError("FUNNEL_SELECTION_BASELINE_DIFFERS")
        if (selection.get("eligible_source_instructions_digest", "unrestricted")
                not in {"unrestricted", stable_digest(sorted(pc[1:] for pc in corpus))}):
            raise ValueError("FUNNEL_SELECTION_CORPUS_DIFFERS")
        selected = {labels[unit_id] for unit_id in selection_ids}
    survey = Survey(library=item["library"], source_identity=source, corpus=corpus,
                    baseline=baseline, owners=owners, candidates=tuple(candidates),
                    owner_reasons=owner_reasons, owner_upper_bound=upper_bound,
                    selected=selected, accepted_after=after,
                    diagnostics={"admission_rejection_unit_counts": admission_counts,
                                 "admission_per_candidate_reason_membership": "unavailable_in_existing_api"})
    return survey, tuple(units), labels, anchors


def candidate_records(survey: Survey):
    for c in survey.candidates:
        yield {"library": survey.library, "label": c.label, "owner": c.owner,
               "constructed": c.constructed, "plan_executable": c.executable,
               "raw_exact_pcs": len(c.pcs),
               "eligible_marginal_exact_pcs": len((c.pcs & survey.corpus) - survey.baseline),
               "accepted_overlap_exact_pcs": len(c.pcs & survey.baseline),
               "blockers": list(c.blockers), "diagnosis_complete": c.diagnosis_complete,
               "dependencies": list(c.dependencies), "shape": c.shape,
               "source_instructions": [{"guest_pc": hex(pc[1]), "isa_state": pc[2], "size": pc[3]}
                                       for pc in sorted(c.pcs)]}
