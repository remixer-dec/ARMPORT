from __future__ import annotations

import unittest
from unittest.mock import patch

from armport.progress_reporting import ProgressReporter, make_progress_payload


class _Response:
    status = 200

    def close(self) -> None:
        pass


class ProgressReporterTests(unittest.TestCase):
    def test_sr_title_has_measured_item_position(self) -> None:
        result = make_progress_payload({"stage": "sr-a9-f-tier-publication", "phase": "exact-PC publication",
                                        "items_completed": 128, "items_total": 1024, "progress": 51.25})
        self.assertEqual(result["stage"], "sr-a9-f-tier-publication [128/1024]")
        self.assertEqual(result["progress"], 51.25)

    def test_sr_function_title_uses_outer_cohort_not_inner_batches(self) -> None:
        result = make_progress_payload({"stage": "sr-b3-pilot", "phase": "coverage",
                                        "stage_current": 76, "stage_total": 300,
                                        "items_completed": 200, "items_total": 4096,
                                        "progress": 4.8, "total_progress_all_tasks": 25})
        self.assertEqual(result["stage"], "sr-b3-pilot [76/300]")
        self.assertEqual(result["progress"], 4.8)
        self.assertEqual(result["total_progress_all_tasks"], 25)

    def test_non_sr_and_already_numbered_titles_are_not_changed(self) -> None:
        for stage in ("mproj-unit-campaign", "sr-b3-pilot [76/300]"):
            self.assertEqual(make_progress_payload({"stage": stage, "phase": "forward",
                                                   "items_completed": 4, "items_total": 10})["stage"], stage)

    def test_sr_planning_counts_one_plan_not_fake_execution_items(self) -> None:
        result = make_progress_payload({"stage": "sr-a8-control", "phase": "planning", "progress": 0})
        self.assertEqual(result["stage"], "sr-a8-control [0/1]")
        variant = make_progress_payload({"stage": "sr-c5r-link-kit", "phase": "build",
                                         "items_completed": 2, "items_total": 3})
        self.assertEqual(variant["stage"], "sr-c5r-link-kit [2/3]")

    def test_default_server_uses_remote_progress_host_first(self) -> None:
        calls: list[str] = []

        def opener(request, *, timeout):
            calls.append(request.full_url)
            return _Response()

        with patch.dict("os.environ", {}, clear=True):
            reporter = ProgressReporter(opener=opener)
            self.assertTrue(reporter.report(stage="stage", phase="phase"))

        self.assertEqual(
            calls,
            [
                "http://192.168.64.1:8765/health",
                "http://192.168.64.1:8765/progress",
            ],
        )

    def test_transient_health_failure_is_retried_after_cooldown(self) -> None:
        now = [0.0]
        calls: list[str] = []

        def opener(request, *, timeout):
            calls.append(request.full_url.rsplit("/", 1)[-1])
            if calls.count("health") == 1:
                raise OSError("temporary logger outage")
            return _Response()

        reporter = ProgressReporter(
            server="http://logger.invalid:8765",
            clock=lambda: now[0],
            opener=opener,
        )
        self.assertFalse(reporter.report(stage="stage", phase="phase"))
        now[0] = 29.0
        self.assertFalse(reporter.report(stage="stage", phase="phase"))
        self.assertEqual(calls, ["health"])
        now[0] = 30.0
        self.assertTrue(reporter.report(stage="stage", phase="phase"))
        self.assertEqual(calls, ["health", "health", "progress"])


if __name__ == "__main__":
    unittest.main()
