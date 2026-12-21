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
                reporter = ProgressReporter(script_name='sr-c5', server='http://logger.invalid',
                    clock=lambda:12, opener=opener)
                self.assertTrue(reporter.report(event))
        return captured[-1]

    def test_campaign_keeps_label_and_distinct_overall_progress_with_work_counts(self):
        payload = self._campaign_payload(dict(stage='sr-c5', phase='objects',
            items_completed=25, items_total=100))
        self.assertEqual(payload['script_name'], 'O2')
        self.assertEqual(payload['stage'], 'sr-c5')
        self.assertEqual(payload['progress'], 25)
        self.assertEqual(payload['total_progress_all_tasks'], 28.125)
        self.assertEqual(payload['phase'], 'objects')
        self.assertEqual(payload['eta'], 70)

    def test_campaign_unknown_rate_is_pending_instead_of_fake_eta(self):
        payload = self._campaign_payload(dict(stage='sr-c5', phase='remote-link', progress=0))
        self.assertEqual(payload['phase'], 'remote-link')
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

    def test_aggregate_subtasks_keep_parent_progress_and_eta_across_boundaries(self):
        intervals={'proof':(0,.25),'emit':(.25,.75)}
        left=self._campaign_payload(dict(phase='proof',progress=100),
            phase_ranges=intervals,aggregate_progress=True,remaining_stages_seconds=0)
        right=self._campaign_payload(dict(phase='emit',progress=0),
            phase_ranges=intervals,aggregate_progress=True,remaining_stages_seconds=0)
        self.assertEqual(left['progress'],right['progress'])
        self.assertGreater(left['eta'],0)
        self.assertEqual(left['phase'], 'proof')

    def test_named_leaf_in_aggregate_campaign_shows_its_own_progress(self):
        # B2 (stage 1 of 19 in opt-qualify) at 40% must not display 40%/19.
        payload=self._campaign_payload(dict(stage='sr-b2-structural-verifier',
            phase='load functions', progress=40, eta_scope='phase'),
            completed_stages=0, total_stages=19, aggregate_progress=True)
        self.assertEqual(payload['stage'], 'sr-b2-structural-verifier')
        self.assertEqual(payload['progress'], 40)
        self.assertEqual(payload['phase'], 'load functions · step 1/19')
        self.assertAlmostEqual(payload['total_progress_all_tasks'], 40/19)

    def test_phase_eta_is_not_extrapolated_from_aggregate_stage_weights(self):
        payload = self._campaign_payload(dict(phase='source decoding', progress=49.9,
            eta_scope='phase', eta=7), aggregate_progress=True,
            initial_progress=.25, remaining_stages_seconds=3600)
        self.assertEqual(payload['eta'], 7)
        self.assertGreater(payload['total_progress_all_tasks'], 25)

    def test_unknown_phase_eta_stays_pending_during_repeated_discovery_rounds(self):
        payload = self._campaign_payload(dict(phase='discovery', progress=49.99,
            eta_scope='phase'), aggregate_progress=True, remaining_stages_seconds=3600)
        self.assertEqual(payload['eta'], 0)

    def test_logger_outage_still_updates_local_heartbeat_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            context=dict(campaign='test',task='replay',completed_stages=1,total_stages=4,
                stage_started_at=1,event_path=str(root/'event.json'))
            (root/'context.json').write_text(json.dumps(context))
            def unavailable(*args,**kwargs):raise OSError('offline')
            reporter=ProgressReporter(server='http://offline.invalid',opener=unavailable)
            self.assertFalse(reporter.report(progress=60,_context_path=str(root/'context.json')))
            self.assertEqual(json.loads((root/'event.json').read_text())['event']['progress'],60)

    def test_failed_aggregate_keeps_work_count_and_clears_future_eta(self):
        payload=self._campaign_payload(dict(phase='FAILED; worker rejected',progress=40),
            aggregate_progress=True)
        self.assertEqual(payload['progress'],30)
        self.assertEqual(payload['eta'],0)
        self.assertEqual(payload['phase'], 'FAILED')

    def test_resumed_aggregate_does_not_invent_a_rate_from_prior_work(self):
        payload=self._campaign_payload(dict(progress=0),aggregate_progress=True,
            initial_progress=.25,remaining_stages_seconds=0)
        self.assertEqual(payload['progress'],25)
        self.assertEqual(payload['phase'], '')
        self.assertEqual(payload['eta'],0)

    def test_completed_campaign_reports_full_stage_count(self):
        payload=self._campaign_payload(dict(progress=100,eta=0),completed_stages=8,
            remaining_stages_seconds=0)
        self.assertEqual(payload['stage'],'native build')
        self.assertEqual(payload['total_progress_all_tasks'],100)
        self.assertEqual(payload['eta'],0)

    def test_sr_title_has_measured_item_position(self) -> None:
        result = make_progress_payload({"stage": "sr-a9-f-tier-publication", "phase": "exact-PC publication",
                                        "items_completed": 128, "items_total": 1024, "progress": 51.25})
        self.assertEqual(result["stage"], "sr-a9-f-tier-publication")
        self.assertEqual(result["progress"], 51.25)

    def test_sr_function_title_uses_outer_cohort_not_inner_batches(self) -> None:
        result = make_progress_payload({"stage": "sr-b3-pilot", "phase": "coverage",
                                        "stage_current": 76, "stage_total": 300,
                                        "items_completed": 200, "items_total": 4096,
                                        "progress": 4.8, "total_progress_all_tasks": 25})
        self.assertEqual(result["stage"], "sr-b3-pilot")
        self.assertEqual(result["progress"], 4.8)
        self.assertEqual(result["total_progress_all_tasks"], 25)

    def test_titles_drop_per_function_counts_and_diagnostic_suffixes(self) -> None:
        result = make_progress_payload({
            "stage": "B1 construction; cache static=0/4; linked reused=0",
            "phase": "coverage function [7/28 items]; ETA pending",
            "progress": 25,
        })
        self.assertEqual(result["stage"], "B1 construction")
        self.assertEqual(result["phase"], "coverage function")

    def test_sr_planning_counts_one_plan_not_fake_execution_items(self) -> None:
        result = make_progress_payload({"stage": "sr-a8-control", "phase": "planning", "progress": 0})
        self.assertEqual(result["stage"], "sr-a8-control")
        variant = make_progress_payload({"stage": "sr-c5r-link-kit", "phase": "build",
                                         "items_completed": 2, "items_total": 3})
        self.assertEqual(variant["stage"], "sr-c5r-link-kit")

    def _configured_calls(self, environment: dict[str, str], env_file: str | None) -> list[str]:
        calls: list[str] = []

        def opener(request, *, timeout):
            calls.append(request.full_url)
            return _Response()

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            if env_file is not None:
                path.write_text(env_file)
            with patch.dict("os.environ", environment, clear=True), patch(
                "armport.progress_reporting._ENV_FILE", path
            ):
                reporter = ProgressReporter(opener=opener)
                reporter.report(stage="stage", phase="phase")
        return calls

    def test_unconfigured_server_disables_reporting(self) -> None:
        self.assertEqual(self._configured_calls({}, None), [])
        self.assertEqual(self._configured_calls({}, "ARMPORT_TOKEN=x\n"), [])

    def test_server_comes_from_environment_before_env_file(self) -> None:
        self.assertEqual(
            self._configured_calls({}, "LOG_SERVER='http://file.invalid:8765/'\n"),
            ["http://file.invalid:8765/health", "http://file.invalid:8765/progress"],
        )
        self.assertEqual(
            self._configured_calls(
                {"LOG_SERVER": "http://env.invalid"}, "LOG_SERVER=http://file.invalid\n"
            ),
            ["http://env.invalid/health", "http://env.invalid/progress"],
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
