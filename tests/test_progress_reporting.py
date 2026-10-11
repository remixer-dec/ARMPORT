from __future__ import annotations

import unittest
import json
import tempfile
from pathlib import Path
from unittest.mock import patch

from armport.progress_reporting import ProgressReporter, make_progress_payload


class _Response:
    status = 200

    def close(self) -> None:
        pass


class ProgressReporterTests(unittest.TestCase):
    def _campaign_payload(self, event, **context_values):
        captured = []
        def opener(request, *, timeout):
            if request.data:
                captured.append(json.loads(request.data))
            return _Response()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'context.json'
            context = dict(campaign='O2', task='native build',
                completed_stages=2, total_stages=8, stage_started_at=2,
                remaining_stages_seconds=40)
            context.update(context_values)
            path.write_text(json.dumps(context))
            with patch.dict('os.environ', {'ARMPORT_PROGRESS_CONTEXT':str(path)}):
                reporter = ProgressReporter(script_name='sr-c5', clock=lambda:12, opener=opener)
                self.assertTrue(reporter.report(event))
        return captured[-1]

    def test_campaign_keeps_label_and_distinct_overall_progress_with_work_counts(self):
        payload = self._campaign_payload(dict(stage='sr-c5', phase='objects',
            items_completed=25, items_total=100))
        self.assertEqual(payload['script_name'], 'O2')
        self.assertEqual(payload['stage'], 'O2 [2/8 stages complete]')
        self.assertEqual(payload['progress'], 25)
        self.assertEqual(payload['total_progress_all_tasks'], 28.125)
        self.assertIn('[25/100 items]', payload['phase'])
        self.assertEqual(payload['eta'], 70)

    def test_campaign_unknown_rate_is_pending_instead_of_fake_eta(self):
        payload = self._campaign_payload(dict(stage='sr-c5', phase='remote-link', progress=0))
        self.assertIn('ETA pending', payload['phase'])
        self.assertEqual(payload['eta'], 0)
        self.assertEqual(payload['total_progress_all_tasks'], 25)

    def test_campaign_completed_current_stage_has_only_future_stage_eta(self):
        payload = self._campaign_payload(dict(progress=100, eta=123))
        self.assertEqual(payload['eta'], 40)
        self.assertEqual(payload['total_progress_all_tasks'], 37.5)

    def test_campaign_subtasks_do_not_complete_the_whole_stage_early(self):
        intervals={'frontend':(0,1/3),'product':(1/3,1/3),'diagnostic':(2/3,1/3)}
        left=self._campaign_payload(dict(phase='frontend',progress=100), phase_ranges=intervals)
        right=self._campaign_payload(dict(phase='product',progress=0), phase_ranges=intervals)
        self.assertEqual(left['total_progress_all_tasks'],right['total_progress_all_tasks'])
        self.assertLess(left['total_progress_all_tasks'],37.5)

    def test_completed_campaign_reports_full_stage_count(self):
        payload=self._campaign_payload(dict(progress=100,eta=0),completed_stages=8,
            remaining_stages_seconds=0)
        self.assertEqual(payload['stage'],'O2 [8/8 stages complete]')
        self.assertEqual(payload['total_progress_all_tasks'],100)
        self.assertEqual(payload['eta'],0)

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
