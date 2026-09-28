from __future__ import annotations

import unittest

from tools.reconcile_static_inventory import (
    build_exact_pc_denominator,
    reconcile_inventory,
)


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

    def test_only_ledger_proved_shared_tail_duplicates_are_canonicalized(self) -> None:
        first = _accepted_packet(0, 8, instruction_offset=4)
        second = _accepted_packet(4, 4, instruction_offset=0)
        corrected = [
            {"section_index": 7, "section_offset": 0, "inventory_ordinal": 0},
            {"section_index": 7, "section_offset": 4, "inventory_ordinal": 1},
        ]
        sections = {7: {"name": ".text", "address": 0x1000, "size": 8}}

        records, report = build_exact_pc_denominator(
            [first, second],
            corrected,
            sections,
            shared_tail_index={7: ((4, 8),)},
        )

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["inventory_ordinal"], 0)
        self.assertEqual(
            report["shared_tail_canonicalization"],
            {
                "policy": "lowest_inventory_ordinal_within_proved_shared_tail",
                "duplicate_pcs": 1,
                "additional_claims": 1,
            },
        )
        self.assertEqual(report["historical_accepted_packet_exact_pcs"], 1)

    def test_duplicate_pc_without_shared_tail_proof_fails(self) -> None:
        first = _accepted_packet(0, 8, instruction_offset=4)
        second = _accepted_packet(4, 4, instruction_offset=0)
        corrected = [
            {"section_index": 7, "section_offset": 0, "inventory_ordinal": 0},
            {"section_index": 7, "section_offset": 4, "inventory_ordinal": 1},
        ]
        sections = {7: {"name": ".text", "address": 0x1000, "size": 8}}

        with self.assertRaisesRegex(ValueError, "outside a proved shared tail"):
            build_exact_pc_denominator(
                [first, second],
                corrected,
                sections,
                shared_tail_index={7: ((0, 4),)},
            )


def _accepted_packet(start: int, size: int, *, instruction_offset: int):
    item = _armport(0x1000 + start, size)
    item["_raw"] = {
        "instructions": [{"offset": instruction_offset, "size": 4}],
    }
    item["_evidence"] = {"regions": []}
    return item


if __name__ == "__main__":
    unittest.main()
