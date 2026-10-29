from __future__ import annotations

import unittest
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from armport.errors import InputError
from armport.sr_qualify_int import (
    SUPPORT_INTEGER_BINDING,
    _emit_integer_progress,
    select_complete_campaign_shards,
)


class SrIntegerQualificationProgressTests(unittest.TestCase):
    def test_invalid_late_shard_fails_before_any_device_work(self) -> None:
        from armport.sr_qualify_int import run_integer_qualification

        for invalid_pc in (0x1500, 0x01000000):
            cases = tuple(SimpleNamespace(guest_pc=pc, it_condition_code=None,
                template_instance=SimpleNamespace(encoding=bytes(4)))
                for pc in (0x10001000, invalid_pc))
            plan = SimpleNamespace(cases=cases)
            with tempfile.TemporaryDirectory() as tmp, \
                    patch('armport.sr_qualify_int.census_bindings_for', return_value={}), \
                    patch('armport.sr_qualify_int.canonical_census_bindings', return_value=()), \
                    patch('armport.sr_qualify_int.build_integer_qualification_plan', return_value=plan), \
                    patch('armport.sr_qualify_int.shard_integer_cases', return_value=((cases[0],), (cases[1],))), \
                    patch('armport.sr_qualify_int.SrOracleHttpClient') as client, \
                    patch('armport.sr_qualify_int.build_native_vector_generator') as build:
                output = Path(tmp) / 'campaign'
                with self.assertRaisesRegex(InputError, 'device-reproducible ranges'):
                    run_integer_qualification(endpoint='http://worker:49321', token='token',
                        censuses=[], cache_dir=Path(tmp)/'cache', output_dir=output, phase='campaign')
                client.assert_not_called()
                build.assert_not_called()
                self.assertFalse(output.exists())

    def test_cache_canary_preserves_complete_campaign_shards(self) -> None:
        shards = (
            tuple(SimpleNamespace(instance_id=value) for value in (1, 2)),
            tuple(SimpleNamespace(instance_id=value) for value in (3, 4)),
            tuple(SimpleNamespace(instance_id=value) for value in (5, 6)),
        )
        selected, ordinals = select_complete_campaign_shards(shards, (2, 5))
        self.assertEqual(ordinals, (1, 3))
        self.assertEqual(
            tuple(tuple(case.instance_id for case in shard) for shard in selected),
            ((1, 2), (5, 6)),
        )
        with self.assertRaisesRegex(InputError, "absent from campaign shards"):
            select_complete_campaign_shards(shards, (7,))

    def test_support_image_has_frozen_worker_binding(self) -> None:
        self.assertEqual(
            SUPPORT_INTEGER_BINDING.to_record(),
            {
                "census_identity": "sr-0.4-census-support-v1-accepted",
                "library": "libsr_guest_support.so",
                "qualification_class": "accepted",
                "accepted_pc_count": 278,
                "fallback_pc_count": 0,
            },
        )

    def test_progress_callback_receives_compact_event(self) -> None:
        events: list[dict[str, object]] = []
        _emit_integer_progress(
            events.append,
            stage="sr-a5-integer-campaign",
            phase="execute",
            progress=25.0,
            items_completed=10,
            items_total=40,
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["progress"], 25.0)
        self.assertEqual(events[0]["items_completed"], 10)

    def test_progress_callback_failure_is_best_effort(self) -> None:
        def fail(_event: object) -> None:
            raise OSError("logger unavailable")

        _emit_integer_progress(
            fail,
            stage="sr-a5-integer-campaign",
            phase="execute",
            progress=25.0,
        )


if __name__ == "__main__":
    unittest.main()
