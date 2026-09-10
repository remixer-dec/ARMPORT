"""Ordering, fail-closed behavior, and work bounds for later-stage indexes."""

import random
import unittest
from dataclasses import fields, replace
from types import SimpleNamespace
from unittest.mock import patch

from armport import mproj_integration_stages as stages
from armport import mproj_verification_ir as ir
from armport.mproj_bridge import MprojCacheError
from tests.test_mproj_regression_suite import _evidence, _unit


def _with_dependencies(unit, dependencies=(), successors=()):
    paired = unit.paired_exits[0]
    paired = ir.MprojPairedExit.create(
        exit_kind=paired.exit_kind, cache_cutpoint=paired.cache_cutpoint,
        source_cutpoints=paired.source_cutpoints, successor_unit_ids=successors,
    )
    return ir.MprojVerificationUnit.create(**{
        **{field.name: getattr(unit, field.name)
           for field in fields(unit) if field.name != "unit_id"},
        "entry_dependency_unit_ids": dependencies,
        "paired_exits": (paired,),
    })


def _claimed(unit, promoted):
    evidence = _evidence(unit, campaign_id="f" * 64)
    return ir.MprojVerificationUnitEvidence.create(**{
        **{field.name: getattr(evidence, field.name)
           for field in fields(evidence) if field.name != "evidence_id"},
        "claimed_promoted": promoted,
    })


def _legacy_promotion_order(units, evidence):
    """Independent oracle for the previous sorted fixed-point traversal."""
    by_id = {unit.unit_id: unit for unit in units}
    by_evidence = {item.unit_id: item for item in evidence}
    predecessors = {unit_id: set() for unit_id in by_id}
    for unit in units:
        for paired in unit.paired_exits:
            for successor in paired.successor_unit_ids:
                predecessors[successor].add(unit.unit_id)
    pending = set(by_evidence)
    promoted = {}
    while pending:
        changed = False
        for unit_id in sorted(pending):
            unit = by_id[unit_id]
            item = by_evidence[unit_id]
            missing = (set(unit.entry_dependency_unit_ids) | predecessors[unit_id]) - set(promoted)
            if missing & pending:
                continue
            valid = (
                item.claimed_promoted and not unit.opaque_dependencies
                and bool(item.passing_witness_ids)
                and set(item.satisfied_obligation_ids) == set(unit.required_obligation_ids)
                and {"cutpoint", "source_pc_set", "live_in", "dominance", "comparator"}
                <= set(item.negative_mutation_ids) and not missing
            )
            if item.claimed_promoted and not valid:
                raise MprojCacheError("MPROJ_UNIT_PROMOTION")
            if valid:
                promoted[unit_id] = unit
            pending.remove(unit_id)
            changed = True
        if not changed:
            raise MprojCacheError("MPROJ_UNIT_DEPENDENCY")
    return tuple(promoted)


def _legacy_canary(units, shapes, affected, canary, replacements, accepted, qualification):
    affected_by_id = {record["unit_id"]: set(record["features"]) for record in affected}
    features = set().union(*affected_by_id.values())
    representatives = {
        feature: next(unit.unit_id for unit in units
                      if feature in affected_by_id.get(unit.unit_id, set()))
        for feature in sorted(features)
    }
    selected = set(replacements) | set(canary.get("unit_ids", ()))
    selected.update(representatives.values() if qualification else affected_by_id)
    missing_required = []
    for feature in canary["required_strata"]:
        match = canary.get("strata", {}).get(feature)
        if match is None:
            match = next((unit.unit_id for unit in units
                          if feature in shapes[unit.unit_id]), None)
        if match is None:
            missing_required.append(feature)
        else:
            selected.add(match)
    controls, missing_controls = set(), []
    pool = accepted if qualification else {unit.unit_id for unit in units} - set(affected_by_id)
    for feature in sorted(features):
        control = next((unit.unit_id for unit in units
                        if unit.unit_id in pool and unit.unit_id != representatives[feature]
                        and feature in shapes[unit.unit_id]), None)
        if control is None:
            missing_controls.append(feature)
        else:
            controls.add(control)
            selected.add(control)
    by_id = {unit.unit_id: unit for unit in units}
    pending = list(selected)
    while pending:
        unit = by_id[pending.pop()]
        related = set(unit.entry_dependency_unit_ids)
        related.update(successor for paired in unit.paired_exits
                       for successor in paired.successor_unit_ids)
        for unit_id in sorted(related - selected):
            selected.add(unit_id)
            pending.append(unit_id)
    return stages.CanarySelection(
        tuple(unit.unit_id for unit in units if unit.unit_id in selected),
        tuple(sorted(set(representatives.values()))), tuple(sorted(controls)),
        tuple(sorted(set(missing_required))), tuple(sorted(set(missing_controls))),
    )


class LaterStageEfficiencyTests(unittest.TestCase):
    def test_evidence_worklist_matches_legacy_order_and_exact_pc_gate(self):
        rng = random.Random(37)
        units = []
        for ordinal in range(48):
            dependencies = rng.sample(units, min(len(units), ordinal % 4))
            units.append(_with_dependencies(
                _unit(source_pcs=(0x1000 + ordinal * 8, 0x1004 + ordinal * 8)),
                tuple(unit.unit_id for unit in dependencies),
            ))
        evidence = [_claimed(unit, True) for unit in units]
        before = [item.as_record() for item in (*units, *evidence)]
        expected = _legacy_promotion_order(units, evidence)
        for _ in range(5):
            rng.shuffle(units)
            rng.shuffle(evidence)
            promoted = ir.validate_mproj_verification_unit_evidence(units=units, evidence=evidence)
            self.assertTrue(tuple(promoted) == expected, "legacy promotion order changed")
            gate = ir.measure_mproj_verification_unit_exact_pc_gate(units=units, evidence=evidence)
            self.assertEqual((gate["promoted_exact_pcs"], gate["exact_pcs"]), (96, 96))
        after = [item.as_record() for item in (*units, *evidence)]
        key = lambda record: record.get("evidence_id", record.get("unit_id"))
        self.assertTrue(sorted(before, key=key) == sorted(after, key=key), "artifacts mutated")

    def test_evidence_cycles_missing_and_failed_dependencies_stay_closed(self):
        first = _unit(source_pcs=(0x1000,))
        second = _with_dependencies(_unit(source_pcs=(0x2000,)), (first.unit_id,))
        cycle = _with_dependencies(
            _unit(source_pcs=(0x3000,)), (first.unit_id,), (first.unit_id,),
        )
        cases = (
            ((first, cycle), (_claimed(first, True), _claimed(cycle, True)), "MPROJ_UNIT_DEPENDENCY"),
            ((first, second), (_claimed(second, True),), "MPROJ_UNIT_PROMOTION"),
            ((first, second), (_claimed(first, False), _claimed(second, True)), "MPROJ_UNIT_PROMOTION"),
            ((first, second), (_claimed(first, False), _claimed(second, False)), None),
        )
        for units, evidence, reason in cases:
            with self.subTest(reason=reason):
                if reason:
                    with self.assertRaisesRegex(MprojCacheError, reason):
                        ir.validate_mproj_verification_unit_evidence(units=units, evidence=evidence)
                else:
                    self.assertFalse(ir.validate_mproj_verification_unit_evidence(units=units, evidence=evidence))
        evidence = _claimed(first, True)
        with self.assertRaises(MprojCacheError):
            ir.validate_mproj_verification_unit_evidence(
                units=(first,), evidence=(replace(evidence, claimed_promoted=False),),
            )

    def test_evidence_worklist_pops_each_unit_once(self):
        units = []
        for ordinal in range(128):
            units.append(_with_dependencies(
                _unit(source_pcs=(0x1000 + ordinal * 4,)),
                (units[-1].unit_id,) if units else (),
            ))
        evidence = tuple(_claimed(unit, True) for unit in units)
        with patch.object(ir.heapq, "heappop", wraps=ir.heapq.heappop) as pop:
            promoted = ir.validate_mproj_verification_unit_evidence(units=units, evidence=evidence)
        self.assertEqual(len(promoted), len(units))
        self.assertEqual(pop.call_count, len(units))

    def test_canary_indexes_match_scan_oracle_and_do_not_rebuild_cohort_sets(self):
        rng = random.Random(83)
        units = tuple(SimpleNamespace(
            unit_id=f"unit-{ordinal:03d}",
            entry_dependency_unit_ids=(f"unit-{ordinal-1:03d}",) if ordinal else (),
            paired_exits=(),
        ) for ordinal in range(40))
        shapes = {unit.unit_id: {f"shape-{j}" for j in range(6) if rng.randrange(3) == 0}
                  for unit in units}
        affected = tuple({"unit_id": unit.unit_id, "features": sorted(shapes[unit.unit_id])}
                         for unit in units[::3])
        canary = {"required_strata": ["shape-0", "shape-4", "missing"]}
        accepted = {unit.unit_id for unit in units if rng.randrange(2)}
        for qualification in (False, True):
            for ordered in (units, tuple(reversed(units))):
                expected = _legacy_canary(ordered, shapes, affected, canary, set(), accepted, qualification)
                full_set_copies = []
                def counted_set(value=()):
                    if isinstance(value, dict) and len(value) == len(units):
                        full_set_copies.append(1)
                    return set(value)
                with patch("armport.mproj_integration_stage_canary._unit_strata", side_effect=lambda unit: shapes[unit.unit_id]) as strata:
                    with patch("armport.mproj_integration_stage_canary.set", counted_set, create=True):
                        actual = stages._select_canary_units(
                            units=ordered, affected_records=affected, canary=canary,
                            replacement_ids=set(), accepted_promoted_ids=accepted,
                            qualification=qualification,
                        )
                self.assertEqual(actual, expected)
                self.assertEqual(strata.call_count, len(units))
                self.assertEqual(len(full_set_copies), 1)

    def test_canary_indexes_reject_unknown_dependencies_and_invalid_strata(self):
        unit = SimpleNamespace(unit_id="unit", entry_dependency_unit_ids=("unknown",), paired_exits=())
        for canary, reason in (
            ({"required_strata": ["memory"]}, "dependency is outside"),
            ({"required_strata": ["fault"], "strata": {"fault": "unit"}}, "named shape"),
        ):
            with patch("armport.mproj_integration_stage_canary._unit_strata", return_value={"memory"}):
                with self.assertRaisesRegex(stages.MprojIntegrationContractError, reason):
                    stages._select_canary_units(
                        units=(unit,), affected_records=(), canary=canary,
                        replacement_ids=set(), accepted_promoted_ids=set(), qualification=False,
                    )
