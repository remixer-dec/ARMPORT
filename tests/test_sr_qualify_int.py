from __future__ import annotations

import unittest

from armport.sr_qualify_int import _emit_integer_progress


class SrIntegerQualificationProgressTests(unittest.TestCase):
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
