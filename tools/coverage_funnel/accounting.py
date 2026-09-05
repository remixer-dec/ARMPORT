"""Exact set accounting; callers supply artifact-validated survey inputs.

This module creates no proof, cache identity, executable cohort, or acceptance.
Unknown stages remain unknown. All instruction keys include the source artifact.
"""

from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Iterator

PC = tuple[str, int, str, int]
STAGES = ("owner", "constructed", "static_executable", "selected", "accepted")


@dataclass(frozen=True)
class Candidate:
    label: str
    owner: int
    pcs: frozenset[PC]
    constructed: bool = True
    executable: bool | None = None
    blockers: tuple[str, ...] = ()
    diagnosis_complete: bool = False
    dependencies: tuple[str, ...] = ()
    shape: dict[str, Any] = field(default_factory=dict)


@dataclass
class Survey:
    library: str
    source_identity: str
    corpus: set[PC]
    baseline: set[PC]
    owners: dict[int, set[PC]]
    candidates: tuple[Candidate, ...]
    owner_reasons: dict[int, tuple[str, ...]] = field(default_factory=dict)
    owner_upper_bound: set[PC] = field(default_factory=set)
    selected: set[str] | None = None
    accepted_after: set[PC] | None = None
    blockers: tuple[str, ...] = ()
    diagnostics: dict[str, Any] = field(default_factory=dict)


def closed_candidates(candidates: tuple[Candidate, ...]) -> tuple[set[str], set[str]]:
    """Resolve dependency failures/unknowns without dropping required companions."""
    by_label = {c.label: c for c in candidates if c.constructed}
    if len({c.label for c in candidates}) != len(candidates):
        raise ValueError("FUNNEL_DUPLICATE_CANDIDATE")
    possible = {label for label, c in by_label.items() if c.executable is not False}
    known = {label for label, c in by_label.items() if c.executable is True}
    dependents = defaultdict(set)
    for label, c in by_label.items():
        for dependency in c.dependencies:
            dependents[dependency].add(label)
    for cohort in (possible, known):
        pending = deque(label for label in cohort if not set(by_label[label].dependencies) <= cohort)
        while pending:
            label = pending.popleft()
            if label in cohort:
                cohort.remove(label)
                pending.extend(dependents[label] & cohort)
    return known, possible - known


def analyze(survey: Survey) -> tuple[dict[str, Any], dict[str, set[PC] | None]]:
    candidates = survey.candidates
    all_pcs = set(survey.corpus) | survey.baseline | survey.owner_upper_bound
    all_pcs.update(pc for pcs in survey.owners.values() for pc in pcs)
    all_pcs.update(pc for c in candidates for pc in c.pcs)
    all_pcs.update(survey.accepted_after or ())
    if any(pc[0] != survey.source_identity for pc in all_pcs):
        raise ValueError("FUNNEL_SOURCE_BOUNDARY")
    if not survey.baseline <= survey.corpus:
        raise ValueError("FUNNEL_BASELINE_OUTSIDE_CORPUS")
    if survey.accepted_after is not None and not survey.baseline <= survey.accepted_after:
        raise ValueError("FUNNEL_ACCEPTED_LEDGER_REGRESSION")
    owner = set().union(*survey.owners.values()) if survey.owners else set()
    constructed = {pc for c in candidates if c.constructed for pc in c.pcs}
    if not constructed <= owner:
        raise ValueError("FUNNEL_CONSTRUCTED_OUTSIDE_OWNER_SCOPE")
    known, unknown = closed_candidates(candidates)
    by_label = {c.label: c for c in candidates}
    executable = {pc for label in known for pc in by_label[label].pcs}
    possible = executable | {pc for label in unknown for pc in by_label[label].pcs}
    blockers = set(survey.blockers)
    if constructed - survey.corpus:
        blockers.add("OUT_OF_CORPUS_UNIT_PCS")
    selected = None
    if survey.selected is not None:
        if not survey.selected <= set(by_label):
            raise ValueError("FUNNEL_UNKNOWN_SELECTION")
        if any(not by_label[label].constructed for label in survey.selected):
            raise ValueError("FUNNEL_UNCONSTRUCTED_SELECTION")
        if any(not set(by_label[label].dependencies) <= survey.selected
               for label in survey.selected):
            raise ValueError("FUNNEL_SELECTION_DEPENDENCY_NOT_CLOSED")
        selected = {pc for label in survey.selected for pc in by_label[label].pcs}
        if not survey.selected <= known:
            blockers.add("SELECTION_NOT_PROVED_EXECUTABLE")
    gain = None if survey.accepted_after is None else survey.accepted_after - survey.baseline
    accepted = None if gain is None else gain & owner
    if accepted is not None and selected is not None and not accepted <= selected:
        blockers.add("ACCEPTED_GAIN_OUTSIDE_SELECTION")
    raw = dict(zip(STAGES, (owner, constructed, None if unknown else executable,
                           selected, accepted)))
    marginal = {name: None if pcs is None else (pcs & survey.corpus) - survey.baseline
                for name, pcs in raw.items()}
    stages = {}
    for name, pcs in raw.items():
        stages[name] = {
            "status": "unmeasured" if pcs is None else "measured",
            "raw_exact_pcs": None if pcs is None else len(pcs),
            "eligible_marginal_exact_pcs": None if pcs is None else len(marginal[name]),
            "accepted_overlap_exact_pcs": None if pcs is None else len(pcs & survey.baseline),
            "out_of_corpus_exact_pcs": None if pcs is None else len(pcs - survey.corpus),
        }
    stages["static_executable"].update({
        "known_executable_marginal_exact_pcs": len((executable & survey.corpus) - survey.baseline),
        "possible_marginal_exact_pcs": len((possible & survey.corpus) - survey.baseline),
        "units_with_unknown_plans_or_dependencies": len(unknown),
    })
    transitions = []
    for before, after in zip(STAGES, STAGES[1:]):
        left, right = marginal[before], marginal[after]
        if left is None or right is None:
            transitions.append({"from": before, "to": after, "status": "unmeasured"})
            continue
        lost, retained, added = left - right, left & right, right - left
        primary = Counter()
        overlapping = Counter()
        incomplete = 0
        for row in loss_records(survey, before, after, lost, known):
            primary[row["primary_reason"]] += 1
            overlapping.update(row["blockers"])
            incomplete += not row["diagnosis_complete"]
        assert len(retained) + len(lost) == len(left)
        if added:
            blockers.add("NON_NESTED_STAGE_UNION")
        transitions.append({
            "from": before, "to": after, "status": "measured",
            "previous_exact_pcs": len(left), "retained_exact_pcs": len(retained),
            "lost_exact_pcs": len(lost), "added_exact_pcs": len(added),
            "primary_reasons": dict(sorted(primary.items())),
            "overlapping_blocker_unions": dict(sorted(overlapping.items())),
            "incomplete_diagnosis_exact_pcs": incomplete,
        })
    if any(pcs is None for pcs in raw.values()):
        blockers.add("UNMEASURED_STAGES")
    shapes = defaultdict(set)
    for c in candidates:
        if c.constructed:
            shapes[str(c.shape.get("execution_shape", "owner_metadata_only"))].update(c.pcs)
    return {
        "library": survey.library, "denominator_exact_pcs": len(survey.corpus),
        "baseline_accepted_exact_pcs": len(survey.baseline),
        "owner_count": len(survey.owners), "candidate_count": len(candidates),
        "owner_graph_span_upper_bound_exact_pcs": len(survey.owner_upper_bound & survey.corpus),
        "constructed_shape_unions": {name: len(pcs) for name, pcs in sorted(shapes.items())},
        "accepted_gain_outside_owner_scope_exact_pcs": None if gain is None else len(gain - owner),
        "stages": stages, "transitions": transitions,
        "readiness": "INCOMPLETE" if blockers else "ACCOUNTED",
        "blockers": sorted(blockers),
        "diagnostics": survey.diagnostics,
    }, marginal


def loss_records(survey: Survey, before: str, after: str, lost: set[PC],
                 known: set[str]) -> Iterator[dict[str, Any]]:
    """One primary reason per PC; overlapping blockers never imply unlock mass."""
    memberships = defaultdict(list)
    for c in survey.candidates:
        for pc in c.pcs & lost:
            memberships[pc].append(c)
    owners = defaultdict(list)
    if before == "owner":
        for owner, pcs in survey.owners.items():
            for pc in pcs & lost:
                owners[pc].append(owner)
    for pc in sorted(lost):
        reasons = set()
        complete = True
        paths = sorted(memberships[pc], key=lambda c: c.label)
        if before == "owner":
            for owner in owners[pc]:
                reasons.update(survey.owner_reasons.get(owner, ("CONSTRUCTION_RESIDUAL_UNDIAGNOSED",)))
            complete = False  # Historical rejections expose only their first error.
        elif after == "static_executable":
            for c in paths:
                reasons.update(c.blockers)
                if c.constructed and c.executable is True and c.label not in known:
                    reasons.add("DEPENDENCY_NOT_EXECUTABLE")
                complete &= c.diagnosis_complete
        elif after == "selected":
            reasons.add("NOT_SELECTED")
        elif after == "accepted":
            reasons.add("NOT_ACCEPTED_IN_LEDGER")
        if not reasons:
            reasons.add("UNDIAGNOSED")
            complete = False
        ordered = sorted(reasons)
        yield {"library": survey.library, "from": before, "to": after,
               "guest_pc": hex(pc[1]), "isa_state": pc[2], "size": pc[3],
               "primary_reason": ordered[0], "blockers": ordered,
               "candidate_labels": [c.label for c in paths],
               "diagnosis_complete": complete}


def report_records(survey: Survey, marginal: dict[str, set[PC] | None]):
    known, _ = closed_candidates(survey.candidates)
    for before, after in zip(STAGES, STAGES[1:]):
        if marginal[before] is not None and marginal[after] is not None:
            yield from loss_records(survey, before, after,
                                    marginal[before] - marginal[after], known)


def combine(reports: list[dict[str, Any]]) -> dict[str, Any]:
    """Sources must be distinct (enforced at the manifest boundary)."""
    stages = {}
    for stage in STAGES:
        measured = all(r["stages"][stage]["status"] == "measured" for r in reports)
        stages[stage] = {"status": "measured" if measured else "unmeasured"}
        for key in ("raw_exact_pcs", "eligible_marginal_exact_pcs"):
            stages[stage][key] = sum(r["stages"][stage][key] for r in reports) if measured else None
    return {"schema_version": 1, "family": "helper-only", "stages": stages,
            "denominator_exact_pcs": sum(r["denominator_exact_pcs"] for r in reports),
            "baseline_accepted_exact_pcs": sum(r["baseline_accepted_exact_pcs"] for r in reports),
            "readiness": "ACCOUNTED" if all(r["readiness"] == "ACCOUNTED" for r in reports) else "INCOMPLETE",
            "policy": {"campaign_authorized": False, "acceptance_performed": False,
                       "blocker_unions_are_unlock_estimates": False},
            "libraries": reports}
