from __future__ import annotations

import unittest
from dataclasses import replace

from armport.mproj_bridge import MprojCacheError
from armport.mproj_dispatcher import MprojIsaState
from armport.mproj_exit_automaton import MprojPairedExitAutomaton
from armport.mproj_selection import greedy_marginal_selection
from armport.mproj_verification_ir import (
    MprojSourceInstruction,
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
    mproj_verification_unit_manifest,
    measure_mproj_verification_unit_exact_pc_gate,
    validate_mproj_accepted_verification_unit_evidence,
    validate_mproj_verification_unit_evidence,
)
from .mproj_support.units import _unit_evidence, _verification_unit


class MprojVerificationIrTests(unittest.TestCase):
    def test_verification_unit_identity_obligations_and_overlap_union(self) -> None:
        first = _verification_unit(source_pc=0x1000, cache_start=0, exit_pc=0x1004)
        overlapping = _verification_unit(
            source_pc=0x1000, cache_start=4, exit_pc=0x1008
        )
        manifest = mproj_verification_unit_manifest((first, overlapping))
        promoted = validate_mproj_verification_unit_evidence(
            units=(first, overlapping),
            evidence=(_unit_evidence(first), _unit_evidence(overlapping)),
        )

        self.assertEqual(manifest["units"], 2)
        self.assertEqual(manifest["unique_source_instructions"], 1)
        self.assertEqual(set(promoted), {first.unit_id, overlapping.unit_id})
        self.assertEqual(MprojVerificationUnit.from_record(first.as_record()), first)
        first_evidence = _unit_evidence(first)
        self.assertEqual(
            MprojVerificationUnitEvidence.from_record(first_evidence.as_record()),
            first_evidence,
        )
        mutated_records = []
        cutpoint_mutation = first.as_record()
        cutpoint_mutation["entry_cutpoints"][0]["cutpoint_id"] = "0" * 64
        mutated_records.append(cutpoint_mutation)
        source_mutation = first.as_record()
        source_mutation["source_instructions"][0]["guest_pc"] = "0x1004"
        mutated_records.append(source_mutation)
        live_in_mutation = first.as_record()
        live_in_mutation["live_in"].append("opaque_private_state")
        mutated_records.append(live_in_mutation)
        dominance_mutation = first.as_record()
        dominance_mutation["dominance_proof"][
            "sibling_units_disjoint_by_predicate"
        ] = False
        mutated_records.append(dominance_mutation)
        for record in mutated_records:
            with self.assertRaises(MprojCacheError):
                MprojVerificationUnit.from_record(record)
        mutated = replace(
            first,
            source_instructions=(
                MprojSourceInstruction(0x1004, MprojIsaState.ARM, 4),
            ),
        )
        with self.assertRaisesRegex(MprojCacheError, "UNIT_IDENTITY"):
            mutated.validate_identity()

        incomplete = MprojVerificationUnitEvidence.create(
            campaign_id="f" * 64,
            backend_id="9" * 64,
            differential_contract_id="8" * 64,
            exit_automaton_id=MprojPairedExitAutomaton(first).automaton_id,
            unit_id=first.unit_id,
            passing_witness_ids=("1" * 64,),
            satisfied_obligation_ids=first.required_obligation_ids[:-1],
            negative_mutation_ids=_unit_evidence(first).negative_mutation_ids,
            claimed_promoted=True,
        )
        with self.assertRaisesRegex(MprojCacheError, "incomplete proof"):
            validate_mproj_verification_unit_evidence(
                units=(first,), evidence=(incomplete,)
            )

    def test_accepted_evidence_allows_valid_independent_campaigns(self) -> None:
        first = _verification_unit(source_pc=0x1000, cache_start=0, exit_pc=0x1004)
        second = _verification_unit(source_pc=0x1004, cache_start=4, exit_pc=0x1008)
        first_evidence = _unit_evidence(first)
        ordinary_second = _unit_evidence(second)
        second_evidence = MprojVerificationUnitEvidence.create(
            campaign_id="e" * 64,
            backend_id="7" * 64,
            differential_contract_id="6" * 64,
            exit_automaton_id=ordinary_second.exit_automaton_id,
            unit_id=ordinary_second.unit_id,
            passing_witness_ids=ordinary_second.passing_witness_ids,
            satisfied_obligation_ids=ordinary_second.satisfied_obligation_ids,
            negative_mutation_ids=ordinary_second.negative_mutation_ids,
            claimed_promoted=True,
        )

        with self.assertRaisesRegex(MprojCacheError, "mixed evidence identities"):
            validate_mproj_verification_unit_evidence(
                units=(first, second),
                evidence=(first_evidence, second_evidence),
            )
        promoted = validate_mproj_accepted_verification_unit_evidence(
            units=(first, second),
            evidence=(first_evidence, second_evidence),
        )
        self.assertEqual(set(promoted), {first.unit_id, second.unit_id})

        stale = MprojVerificationUnitEvidence.create(
            campaign_id=second_evidence.campaign_id,
            backend_id=second_evidence.backend_id,
            differential_contract_id=second_evidence.differential_contract_id,
            exit_automaton_id="0" * 64,
            unit_id=second_evidence.unit_id,
            passing_witness_ids=second_evidence.passing_witness_ids,
            satisfied_obligation_ids=second_evidence.satisfied_obligation_ids,
            negative_mutation_ids=second_evidence.negative_mutation_ids,
            claimed_promoted=True,
        )
        with self.assertRaisesRegex(MprojCacheError, "exit automaton identity is stale"):
            validate_mproj_accepted_verification_unit_evidence(
                units=(first, second),
                evidence=(first_evidence, stale),
            )

    def test_verification_unit_failed_predecessor_blocks_only_dependent_unit(self) -> None:
        successor = _verification_unit(
            source_pc=0x1004, cache_start=4, exit_pc=0x1008
        )
        predecessor = _verification_unit(
            source_pc=0x1000,
            cache_start=0,
            exit_pc=0x1004,
            successor_unit_ids=(successor.unit_id,),
        )
        promoted = validate_mproj_verification_unit_evidence(
            units=(predecessor, successor),
            evidence=(_unit_evidence(predecessor), _unit_evidence(successor, promoted=False)),
        )
        self.assertEqual(set(promoted), {predecessor.unit_id})

        with self.assertRaisesRegex(MprojCacheError, "incomplete proof"):
            validate_mproj_verification_unit_evidence(
                units=(predecessor, successor),
                evidence=(
                    _unit_evidence(predecessor, promoted=False),
                    _unit_evidence(successor),
                ),
            )

    def test_exact_pc_gate_ignores_unpromoted_evidence_records(self) -> None:
        promoted_unit = _verification_unit(
            source_pc=0x1000, cache_start=0, exit_pc=0x1004
        )
        lower_tier_unit = _verification_unit(
            source_pc=0x1004, cache_start=4, exit_pc=0x1008
        )
        gate = measure_mproj_verification_unit_exact_pc_gate(
            units=(promoted_unit, lower_tier_unit),
            evidence=(
                _unit_evidence(promoted_unit),
                _unit_evidence(lower_tier_unit, promoted=False),
            ),
        )

        self.assertEqual(gate["units"], 2)
        self.assertEqual(gate["promoted_units"], 1)
        self.assertEqual(gate["exact_pcs"], 2)
        self.assertEqual(gate["promoted_exact_pcs"], 1)
        self.assertEqual(gate["forward_percent"], 50.0)

    def test_verification_unit_unvisited_sibling_exit_cannot_promote(self) -> None:
        unit = _verification_unit(
            source_pc=0x1000,
            cache_start=0,
            exit_pc=0x1004,
            paired_exit_count=2,
        )
        evidence = MprojVerificationUnitEvidence.create(
            campaign_id="f" * 64,
            backend_id="9" * 64,
            differential_contract_id="8" * 64,
            exit_automaton_id=MprojPairedExitAutomaton(unit).automaton_id,
            unit_id=unit.unit_id,
            passing_witness_ids=("1" * 64,),
            satisfied_obligation_ids=(unit.paired_exits[0].paired_exit_id,),
            negative_mutation_ids=_unit_evidence(unit).negative_mutation_ids,
            claimed_promoted=True,
        )
        with self.assertRaisesRegex(MprojCacheError, "incomplete proof"):
            validate_mproj_verification_unit_evidence(
                units=(unit,), evidence=(evidence,)
            )

    def test_marginal_selector_counts_overlap_once_and_is_deterministic(self) -> None:
        instruction_sets = {
            7: {(0x1000, "arm", 4), (0x1004, "arm", 4), (0x1008, "arm", 4)},
            8: {(0x1000, "arm", 4), (0x1004, "arm", 4), (0x2000, "arm", 4)},
            9: {(0x3000, "arm", 4), (0x3004, "arm", 4)},
        }
        features = {
            7: {"bindings_index": 1, "behavior_strata": 0},
            8: {"bindings_index": 1, "behavior_strata": 0},
            9: {"bindings_index": 2, "behavior_strata": 1},
        }
        first = greedy_marginal_selection(
            instruction_sets=instruction_sets,
            feature_records=features,
            requested_fragment_count=3,
        )
        second = greedy_marginal_selection(
            instruction_sets=instruction_sets,
            feature_records=features,
            requested_fragment_count=3,
        )
        self.assertEqual(first, second)
        self.assertEqual([item["record_index"] for item in first], [7, 9, 8])
        self.assertEqual(
            [item["marginal_unique_instruction_mass"] for item in first],
            [3, 2, 1],
        )
        self.assertEqual(first[-1]["cumulative_marginal_instructions"], 6)

    def test_marginal_selector_prior_coverage_changes_order(self) -> None:
        instruction_sets = {
            1: {(0x1000, "arm", 4), (0x1004, "arm", 4)},
            2: {(0x2000, "arm", 4)},
        }
        selected = greedy_marginal_selection(
            instruction_sets=instruction_sets,
            initially_covered={(0x1000, "arm", 4), (0x1004, "arm", 4)},
            requested_fragment_count=1,
        )
        self.assertEqual(selected[0]["record_index"], 2)
