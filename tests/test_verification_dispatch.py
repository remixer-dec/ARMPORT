from __future__ import annotations

import unittest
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

    def test_dispatch_rejects_unknown_mixed_and_wrong_branch_records(self) -> None:
        with self.assertRaisesRegex(
            VerificationBoundaryError, "VERIFICATION_DISPATCH_BACKEND"
        ):
            validate_verification_evidence(backend="unknown", records=())
        with self.assertRaisesRegex(
            VerificationBoundaryError, "VERIFICATION_DISPATCH_TYPE"
        ):
            validate_verification_evidence(
                backend="direct_rule", records=(object(),)
            )
        with self.assertRaisesRegex(
            VerificationBoundaryError, "VERIFICATION_DISPATCH_TYPE"
        ):
            validate_verification_evidence(
                backend="dynarmic_a32", records=(object(),)
            )


if __name__ == "__main__":
    unittest.main()
