"""Static proposals over the existing deterministic prioritizer, never campaigns."""

from collections import defaultdict
import json

from armport.mproj_unit_prioritization import prioritize_mproj_verification_units

from .accounting import Survey, closed_candidates

COST_STAGES = ("construction", "preflight", "canary", "forward", "fresh_forward",
               "reverse", "merge", "compatibility")


def unit_shape(unit, components):
    """Describe supported dataflow facts without inventing semantic predicates."""
    from armport.mproj_unit_prioritization import _effect_is_predicated
    effects = [e for e in unit.normalized_effects if e.get("side") == "arm32_source"]
    memory = []
    base_groups = {}
    for access in unit.memory_accesses:
        address = access.get("source_address") or {}
        base = str(address.get("base", "unknown"))
        if base not in base_groups:
            base_groups[base] = len(base_groups)
        memory.append({
            "address_shape": "absolute" if "absolute" in address else
                             "base_index" if address.get("index") else
                             "base_displacement" if "base" in address else "unknown",
            "base_role": "stack" if base in {"sp", "r13"} else
                         "pc" if base in {"pc", "r15"} else
                         "unknown" if base == "unknown" else "register",
            "base_alias_group": base_groups[base],
            "access_size": access.get("access_size"),
            "access_class": access.get("access_class", "unknown"),
            "semantic_kind": access.get("semantic_kind", "unknown"),
            "memory_ordering": access.get("memory_ordering", "unknown"),
            "writeback": bool(access.get("source_writeback", False)),
        })
    return {"execution_shape": "pre_helper_caller" if any(p.exit_kind.value == "pre_helper" for p in unit.paired_exits)
            else "owner_metadata_only",
            "runtime_components": sorted(components),
            "entry_kinds": sorted({c.kind.value for c in unit.entry_cutpoints}),
            "exit_kinds": sorted({p.exit_kind.value for p in unit.paired_exits}),
            "live_in": list(unit.live_in),
            "control_flow_kinds": sorted({str((e.get("control_flow") or {}).get("kind", "unknown")) for e in effects}),
            "predicated_effects": sum(_effect_is_predicated(e) for e in effects),
            "memory_shape": memory, "memory_accesses": len(unit.memory_accesses),
            "fault_obligations": len(unit.required_fault_ids),
            "path_obligations": len(unit.required_path_outcome_ids),
            "state_obligations": len(unit.required_state_obligations),
            "runtime_execution_proved": False}


def validate_proposal_options(options):
    if not isinstance(options, dict) or set(options) - {"minimum_marginal_exact_pcs", "unit_limit"}:
        raise ValueError("FUNNEL_PROPOSAL_OPTIONS")
    for value in options.values():
        if type(value) is not int or value <= 0:
            raise ValueError("FUNNEL_PROPOSAL_OPTIONS")


def cost_model(snapshot):
    """Freeze estimates once; measured timings never change selection mid-run."""
    if snapshot is None:
        return None, {"status": "unmeasured_total", "confidence": "low",
                      "basis": "existing state/fault/NZCV ranking estimates only",
                      "missing_stages": list(COST_STAGES)}
    expected = {"schema_version", "workload", "implementation", "measurement_source",
                "sample_count", "hardware", "concurrency", "confidence", "stages"}
    if (set(snapshot) != expected or snapshot["schema_version"] != 1
            or snapshot["confidence"] not in {"low", "medium", "high"}
            or any(not isinstance(snapshot[k], str) or not snapshot[k]
                   for k in ("workload", "implementation", "measurement_source", "hardware"))
            or type(snapshot["sample_count"]) is not int or snapshot["sample_count"] < 1
            or type(snapshot["concurrency"]) is not int or snapshot["concurrency"] < 1
            or set(snapshot["stages"]) != set(COST_STAGES)):
        raise ValueError("FUNNEL_COST_SNAPSHOT_INCOMPLETE")
    timings = dict.fromkeys(("state", "fault", "nzcv"), 0)
    for stage in snapshot["stages"].values():
        if set(stage) != {"state", "fault", "nzcv", "shared_worker_ms"} or any(
                type(value) is not int or value < 0 for value in stage.values()):
            raise ValueError("FUNNEL_COST_STAGE_INVALID")
        for name in timings:
            timings[name] += stage[name]
    if any(value <= 0 for value in timings.values()):
        raise ValueError("FUNNEL_COST_TOTAL_INVALID")
    # Labels are descriptive; artifact hashes, if used, stay in the input manifest.
    return timings, {"status": "estimated", "confidence": snapshot["confidence"],
                     "sample_count": snapshot["sample_count"],
                     "assumed_concurrency": snapshot["concurrency"],
                     "cost_stages": list(COST_STAGES)}


def build_proposal(survey: Survey, *, units, labels, options, cost_snapshot=None):
    validate_proposal_options(options)
    minimum = options.get("minimum_marginal_exact_pcs", 10_000)
    known, unknown = closed_candidates(survey.candidates)
    by_label = {c.label: c for c in survey.candidates}
    available = {pc for label in known for pc in by_label[label].pcs}
    marginal_bound = (available & survey.corpus) - survey.baseline
    timings, costs = cost_model(cost_snapshot)
    proposal = {"library": survey.library, "kind": "static_proposal_only",
                "minimum_marginal_exact_pcs": minimum,
                "known_executable_marginal_exact_pcs": len(marginal_bound),
                "selected_exact_pcs": None, "selected_units": None,
                "cost": costs, "campaign_authorized": False}
    if unknown:
        return {**proposal, "decision": "STOP", "gate": "static_plans_unmeasured"}, None
    if any(c.constructed and c.pcs - survey.corpus for c in survey.candidates):
        return {**proposal, "decision": "STOP", "gate": "coverage_denominator"}, None
    if len(marginal_bound) < minimum:
        return {**proposal, "decision": "STOP", "gate": "marginal_pc_upper_bound"}, None
    executable = tuple(u for u in units if labels[u.unit_id] in known)
    arguments = dict(
        covered_source_instructions=[pc[1:] for pc in survey.baseline],
        eligible_source_instructions=[pc[1:] for pc in survey.corpus],
        estimated_milliseconds_per_obligation=timings)
    seed_plan = prioritize_mproj_verification_units(
        units=executable, unit_limit=options.get("unit_limit"), **arguments)
    selected = {labels[row["unit_id"]] for row in seed_plan["selections"]}
    # General graph closure, not a post-execution successful subset. Every required
    # companion survives even when its marginal source contribution is zero.
    pending = list(selected)
    while pending:
        label = pending.pop()
        for dependency in by_label[label].dependencies:
            if dependency not in selected:
                selected.add(dependency)
                pending.append(dependency)
    selected_units = tuple(u for u in executable if labels[u.unit_id] in selected)
    plan = prioritize_mproj_verification_units(
        units=selected_units, include_zero_marginal=True, **arguments)
    exact = {pc for label in selected for pc in by_label[label].pcs}
    marginal = (exact & survey.corpus) - survey.baseline
    variable_ms = sum(row["estimated_milliseconds"] for row in plan["selections"])
    if cost_snapshot is not None:
        shared_ms = sum(stage["shared_worker_ms"] for stage in cost_snapshot["stages"].values())
        total = variable_ms + shared_ms
        costs.update({"estimated_worker_ms": total,
                      "shared_worker_ms_counted_once": shared_ms,
                      "estimated_worker_hours": round(total / 3_600_000, 6),
                      "ideal_parallel_wall_hours_lower_bound": round(total / 3_600_000 / cost_snapshot["concurrency"], 6),
                      "exact_marginal_pcs_per_worker_hour": {
                          "numerator": len(marginal) * 3_600_000, "denominator": total}})
    else:
        costs["ranking_estimate_ms"] = variable_ms
    proposal.update({"selected_exact_pcs": len(marginal), "selected_units": len(selected),
                     "added_dependency_units": len(selected) - len(seed_plan["selections"]),
                     "decision": "PROPOSED" if len(marginal) >= minimum else "STOP",
                     "gate": "static_marginal_pc"})
    return proposal, plan if len(marginal) >= minimum else None


def shape_records(survey: Survey):
    """Exact shape unions with contract facts; no guess at engineering unlocks."""
    groups = defaultdict(list)
    for c in survey.candidates:
        # Canonical text groups facts; it is not a new hashed proof/cache identity.
        key = json.dumps(c.shape, sort_keys=True, separators=(",", ":"))
        groups[key].append(c)
    for i, (key, candidates) in enumerate(sorted(groups.items())):
        pcs = set().union(*(c.pcs for c in candidates))
        yield {"library": survey.library, "shape": f"shape-{i}",
               "contract": candidates[0].shape, "candidate_units": len(candidates),
               "raw_exact_pcs": len(pcs), "accepted_overlap_exact_pcs": len(pcs & survey.baseline),
               "eligible_marginal_exact_pcs": len((pcs & survey.corpus) - survey.baseline),
               "blockers": sorted({reason for c in candidates for reason in c.blockers}),
               "diagnosis_complete": all(c.diagnosis_complete for c in candidates),
               "template_fan_out": "unmeasured", "engineering_days": None,
               "unlocked_exact_pcs_per_engineering_day": None}


def dependency_records(survey: Survey):
    groups = defaultdict(set)
    units = defaultdict(set)
    owners = defaultdict(set)
    shapes = defaultdict(set)
    for c in survey.candidates:
        for reason in c.blockers:
            groups[reason].update((c.pcs & survey.corpus) - survey.baseline)
            units[reason].add(c.label)
            owners[reason].add(c.owner)
            shapes[reason].add(str(c.shape.get("execution_shape", "unknown")))
    for owner, reasons in survey.owner_reasons.items():
        for reason in reasons:
            groups[reason].update((survey.owners[owner] & survey.corpus) - survey.baseline)
            owners[reason].add(owner)
    for reason, pcs in sorted(groups.items(), key=lambda item: (-len(item[1]), item[0])):
        yield {"library": survey.library, "reason": reason,
               "overlapping_affected_marginal_exact_pcs": len(pcs),
               "candidate_units": len(units[reason]),
               "owner_fragments": len(owners[reason]),
               "execution_shapes": sorted(shapes[reason]),
               "unlocked_exact_pcs": None, "diagnosis_complete": False}
