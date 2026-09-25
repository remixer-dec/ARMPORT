from __future__ import annotations

import unittest

from tools.reconcile_static_inventory import reconcile_inventory


def _armport(rva: int, size: int, *, status: str = "accepted"):
    return {
        "schema_version": 1,
        "section_index": 7,
        "section": ".text",
        "section_offset": rva - 0x1000,
        "rva": rva,
        "size": size,
        "symbol": "sample",
        "boundary_source": "next_entry_point",
        "seed_sources": ["direct_call"],
        "start_evidence_trusted": True,
        "inventory_status": status,
        "decode_status": "complete" if status == "accepted" else "rejected",
        "entry_mode": "arm",
        "entry_mode_status": "proved",
        "rejection_reason": None if status == "accepted" else "sample failure",
    }


def _reference(rva: int, size: int):
    return {
        "rva": rva,
        "size": size,
        "reported_mode": "arm",
        "source": "exidx",
        "symbol": "",
    }


class StaticInventoryReconciliationTests(unittest.TestCase):
    def test_additional_start_refines_reference_boundary(self) -> None:
        corrected, report = reconcile_inventory(
            [_armport(0x1000, 8), _armport(0x1008, 8, status="rejected")],
            [_reference(0x1000, 16)],
        )

        self.assertEqual(report["status"], "reconciled")
        self.assertEqual(report["counts"]["corrected_functions"], 2)
        self.assertEqual(report["counts"]["armport_rejected_retained"], 1)
        self.assertEqual(
            corrected[0]["reconciliation"],
            "reference_range_refined_by_additional_start",
        )
        self.assertEqual(
            corrected[1]["reconciliation"], "armport_additional_start"
        )

    def test_zero_size_reference_end_marker_is_not_a_function(self) -> None:
        _corrected, report = reconcile_inventory(
            [_armport(0x1000, 8)],
            [_reference(0x1000, 8), _reference(0x1008, 0)],
        )

        self.assertEqual(report["status"], "reconciled")
        self.assertEqual(
            report["counts"]["reference_nonfunction_markers_excluded"], 1
        )
        self.assertEqual(report["counts"]["reference_starts_missing_from_armport"], 0)

    def test_unexplained_reference_function_is_a_conflict(self) -> None:
        _corrected, report = reconcile_inventory(
            [_armport(0x1000, 8)],
            [_reference(0x1000, 8), _reference(0x2000, 8)],
        )

        self.assertEqual(report["status"], "conflict")
        self.assertIn(
            "REFERENCE_FUNCTION_STARTS_MISSING_FROM_ARMPORT",
            report["conflict_codes"],
        )


if __name__ == "__main__":
    unittest.main()
