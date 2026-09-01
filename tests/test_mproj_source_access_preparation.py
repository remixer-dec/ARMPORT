from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from armport.mproj_emulator import MprojUnicornBoundaryRunner
from armport.mproj_unicorn_resources import UnicornMeasurements


class MprojSourceAccessPreparationTests(unittest.TestCase):
    @staticmethod
    def _runner() -> MprojUnicornBoundaryRunner:
        runner = MprojUnicornBoundaryRunner.__new__(MprojUnicornBoundaryRunner)
        runner.measurements = UnicornMeasurements()
        runner._corrected_source_effects_cache = {}
        runner._prepared_source_accesses_cache = {}
        runner._prepared_source_access_owners = {}
        runner._prepared_source_accesses_by_offset = {}
        runner._prepared_source_accesses_by_fault = {}
        runner._persisted_source_access_equations = {}
        runner.corrected_source_effects = lambda unit: ()
        return runner

    def test_preparation_indexes_all_ordered_events_once(self) -> None:
        accesses = tuple(
            {
                "fault_id": str(ordinal),
                "cache_instruction_offset": offset,
                "cache_event_subordinal": ordinal,
                "source_effect_id": f"effect-{ordinal}",
                "source_address": {"base": "r0", "displacement": ordinal * 4},
            }
            for ordinal, offset in ((0, 12), (1, 12), (2, 16))
        )
        unit = SimpleNamespace(
            unit_id="unit", normalized_effects=(), memory_accesses=accesses
        )
        runner = self._runner()

        def equation(**kwargs):
            return {"coefficients": {"r0": 1}, "constant": 0}

        with patch(
            "armport.mproj_emulator.source_entry_address_equation",
            side_effect=equation,
        ) as build_equation:
            first = runner.prepared_source_accesses_at_offset(unit, 12)
            second = runner.prepared_source_accesses_at_offset(unit, 12)

        self.assertEqual([item["fault_id"] for item in first], ["0", "1"])
        self.assertEqual(first, second)
        self.assertIsNot(first, second)
        self.assertEqual(build_equation.call_count, len(accesses))
        self.assertEqual(
            runner.measurements.counts["source_access_descriptors_prepared"],
            len(accesses),
        )

        mutable = runner.corrected_source_access(unit, accesses[0])
        mutable["source_address"]["displacement"] = 99
        self.assertEqual(first[0]["source_address"]["displacement"], 0)

    def test_preparation_preserves_unsupported_address_descriptor(self) -> None:
        access = {
            "cache_instruction_offset": 20,
            "source_effect_id": "effect",
            "source_address": "unsupported",
        }
        unit = SimpleNamespace(
            unit_id="near-miss", normalized_effects=(), memory_accesses=(access,)
        )
        runner = self._runner()

        prepared = runner.prepared_source_accesses(unit)

        self.assertEqual(prepared[0], access)
        self.assertNotIn("source_entry_address_equation", prepared[0])


if __name__ == "__main__":
    unittest.main()
