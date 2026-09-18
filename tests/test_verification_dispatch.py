from __future__ import annotations

import unittest

from armport.mproj_bridge import MprojCacheError
from armport.mproj_verification_ir import (
    MprojVerificationUnitEvidence,
    measure_mproj_verification_unit_exact_pc_gate,
    validate_mproj_accepted_verification_unit_evidence,
    validate_mproj_verification_unit_evidence,
)
from armport.verification_boundary import VerificationBoundaryError
from armport.verification_dispatch import (
    measure_verification_exact_pc_gate,
    summarize_profile_exact_pc_coverage,
    validate_verification_evidence,
)
from armport.verification_evidence import (
    measure_exact_source_gate,
    promotion_proof_is_complete,
)

from .mproj_support.units import _unit_evidence, _verification_unit


class VerificationDispatchTests(unittest.TestCase):
    def test_w50_profile_exact_pc_namespaces_do_not_sum_overlap(self) -> None:
        compat32 = (("source-a", "pc-0"), ("source-a", "pc-1"))
        wide = (("source-a", "pc-1"), ("source-a", "pc-2"))

        separate = summarize_profile_exact_pc_coverage(
            compat32_exact_pc_keys=compat32,
            wide_data64_exact_pc_keys=wide,
        )
        self.assertEqual(
            separate["policy"],
            "separate_profile_namespaces_no_summed_overlap",
        )
        self.assertEqual(separate["compat32"]["exact_pcs"], 2)
        self.assertEqual(separate["wide_data64"]["exact_pcs"], 2)
        self.assertEqual(separate["overlap"]["exact_pcs"], 1)
        self.assertEqual(separate["labeled_union"], {"status": "not_requested"})

        union = summarize_profile_exact_pc_coverage(
            compat32_exact_pc_keys=compat32,
            wide_data64_exact_pc_keys=wide,
            include_labeled_union=True,
        )
        self.assertEqual(
            union["labeled_union"],
            {
                "status": "measured",
                "label": "compat32_or_wide_data64",
                "exact_pcs": 3,
            },
        )
        self.assertNotEqual(
            union["labeled_union"]["exact_pcs"],
            union["compat32"]["exact_pcs"]
            + union["wide_data64"]["exact_pcs"],
        )

        missing = summarize_profile_exact_pc_coverage(
            wide_data64_exact_pc_keys=wide,
            include_labeled_union=True,
        )
        self.assertEqual(missing["compat32"]["status"], "not_supplied")
        self.assertEqual(missing["overlap"]["status"], "not_computable")
        self.assertEqual(missing["labeled_union"]["status"], "unavailable")
        with self.assertRaisesRegex(ValueError, "string pairs"):
            summarize_profile_exact_pc_coverage(
                compat32_exact_pc_keys=(("source-a", ""),),
            )

    def test_shared_predicates_require_exact_proof_and_union_overlaps(self) -> None:
        self.assertTrue(
            promotion_proof_is_complete(
                passing_witnesses=("case-a",),
                satisfied_obligations=("state", "exit"),
                required_obligations=("exit", "state"),
                detected_mutation_classes=("branch", "register"),
                required_mutation_classes=("branch",),
                opaque_dependencies=(),
                dependencies=("predecessor",),
                promoted_dependencies=("predecessor",),
            )
        )
        incomplete_arguments = (
            {"passing_witnesses": ()},
            {"satisfied_obligations": ("state",)},
            {"detected_mutation_classes": ()},
            {"opaque_dependencies": ("opaque",)},
            {"promoted_dependencies": ()},
        )
        base = {
            "passing_witnesses": ("case-a",),
            "satisfied_obligations": ("state", "exit"),
            "required_obligations": ("exit", "state"),
            "detected_mutation_classes": ("branch",),
            "required_mutation_classes": ("branch",),
            "opaque_dependencies": (),
            "dependencies": ("predecessor",),
            "promoted_dependencies": ("predecessor",),
        }
        for changed in incomplete_arguments:
            self.assertFalse(promotion_proof_is_complete(**(base | changed)))
        self.assertEqual(
            measure_exact_source_gate(
                predeclared_source_sets=(("a", "b"), ("b", "c")),
                promoted_source_sets=(("a", "b"),),
            ),
            (2, 3),
        )
        with self.assertRaises(ValueError):
            measure_exact_source_gate(
                predeclared_source_sets=(("a",),),
                promoted_source_sets=(("foreign",),),
            )

    def test_mproj_dispatch_matches_public_validation_and_exact_pc_gate(self) -> None:
        first = _verification_unit(source_pc=0x1000, cache_start=0, exit_pc=0x1004)
        second = _verification_unit(source_pc=0x1004, cache_start=4, exit_pc=0x1008)
        units = (first, second)
        evidence = (_unit_evidence(first), _unit_evidence(second))
        self.assertEqual(
            validate_verification_evidence(
                backend="mproj", records=evidence, mproj_units=units
            ),
            validate_mproj_verification_unit_evidence(units=units, evidence=evidence),
        )
        self.assertEqual(
            measure_verification_exact_pc_gate(
                backend="mproj", records=evidence, mproj_units=units
            ),
            measure_mproj_verification_unit_exact_pc_gate(
                units=units, evidence=evidence
            ),
        )

        successor = _verification_unit(
            source_pc=0x1004, cache_start=4, exit_pc=0x1008
        )
        predecessor = _verification_unit(
            source_pc=0x1000,
            cache_start=0,
            exit_pc=0x1004,
            successor_unit_ids=(successor.unit_id,),
        )
        dependent_units = (predecessor, successor)
        dependent_evidence = (
            _unit_evidence(predecessor),
            _unit_evidence(successor),
        )
        self.assertEqual(
            validate_verification_evidence(
                backend="mproj",
                records=dependent_evidence,
                mproj_units=dependent_units,
            ),
            validate_mproj_verification_unit_evidence(
                units=dependent_units, evidence=dependent_evidence
            ),
        )

        ordinary = _unit_evidence(first)
        invalid = MprojVerificationUnitEvidence.create(
            campaign_id=ordinary.campaign_id,
            backend_id=ordinary.backend_id,
            differential_contract_id=ordinary.differential_contract_id,
            exit_automaton_id=ordinary.exit_automaton_id,
            unit_id=ordinary.unit_id,
            passing_witness_ids=ordinary.passing_witness_ids,
            satisfied_obligation_ids=ordinary.satisfied_obligation_ids[:-1],
            negative_mutation_ids=ordinary.negative_mutation_ids,
            claimed_promoted=True,
        )
        for validate in (
            lambda: validate_mproj_verification_unit_evidence(
                units=(first,), evidence=(invalid,)
            ),
            lambda: validate_verification_evidence(
                backend="mproj", records=(invalid,), mproj_units=(first,)
            ),
        ):
            with self.assertRaisesRegex(MprojCacheError, "incomplete proof"):
                validate()

    def test_mproj_callback_order_and_callback_exceptions_are_preserved(self) -> None:
        unit = _verification_unit(source_pc=0x1000, cache_start=0, exit_pc=0x1004)
        events = []
        validate_mproj_accepted_verification_unit_evidence(
            units=(unit,),
            evidence=(_unit_evidence(unit),),
            progress_callback=lambda stage, complete, total: events.append(
                (stage, complete, total)
            ),
        )
        self.assertEqual(
            events,
            [
                ("validate-unit-identities", 0, 1),
                ("validate-unit-identities", 1, 1),
                ("validate-evidence", 0, 1),
                ("validate-evidence", 1, 1),
                ("index-dependencies", 0, 1),
                ("index-dependencies", 1, 1),
                ("validate-promotion", 0, 1),
                ("validate-promotion", 1, 1),
            ],
        )

        def stop_on_evidence(stage: str, complete: int, total: int) -> None:
            del complete, total
            if stage == "validate-evidence":
                raise RuntimeError("callback-stop")

        with self.assertRaisesRegex(RuntimeError, "callback-stop"):
            validate_mproj_accepted_verification_unit_evidence(
                units=(unit,),
                evidence=(_unit_evidence(unit),),
                progress_callback=stop_on_evidence,
            )

    def test_dispatch_rejects_unknown_mixed_and_wrong_branch_records(self) -> None:
        unit = _verification_unit(source_pc=0x1000, cache_start=0, exit_pc=0x1004)
        evidence = _unit_evidence(unit)
        with self.assertRaisesRegex(
            VerificationBoundaryError, "VERIFICATION_DISPATCH_BACKEND"
        ):
            validate_verification_evidence(backend="unknown", records=())
        with self.assertRaisesRegex(
            VerificationBoundaryError, "VERIFICATION_DISPATCH_TYPE"
        ):
            validate_verification_evidence(
                backend="direct_rule", records=(evidence,)
            )
        with self.assertRaisesRegex(
            VerificationBoundaryError, "VERIFICATION_DISPATCH_TYPE"
        ):
            validate_verification_evidence(
                backend="mproj", records=(evidence, object()), mproj_units=(unit,)
            )


if __name__ == "__main__":
    unittest.main()
