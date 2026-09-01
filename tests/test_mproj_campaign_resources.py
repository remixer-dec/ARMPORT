from __future__ import annotations

import sys
import threading
import unittest
from contextlib import redirect_stdout
import io
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from armport.io import read_json, write_json
from tools.mproj_unit_campaign_run import (
    MprojInsufficientCampaignMemory,
    MprojWorkerProcessError,
    _run_command,
    _run_phase,
    _resource_summary,
)
from tools.mproj_unit_shard_materialize import (
    deterministic_cost_balanced_membership,
)
from armport.mproj_integration_stages import _campaign_progress_event


class MprojCampaignResourceTests(unittest.TestCase):
    def test_eta_uses_live_units_before_shards_finish_and_resets_on_retry(self) -> None:
        now = [0.0]
        observations = iter(((10, 2), (20, 4), (30, 1), (40, 2)))
        output = io.StringIO()
        with TemporaryDirectory() as directory:
            root = Path(directory)
            progress_path = root / "forward/shard-00/attempts/attempt-1/progress.json"
            write_json(progress_path, {"units_completed": 0, "units_total": 10})

            def tick(futures, **_kwargs):
                observation = next(observations, None)
                if observation is None:
                    return set(futures), set()
                now[0], completed = observation
                write_json(progress_path, {"units_completed": completed, "units_total": 10})
                return set(), set(futures)

            with (
                patch("tools.mproj_unit_campaign_run._execute_shard", return_value=(0, False)),
                patch("tools.mproj_unit_campaign_run.wait", side_effect=tick),
                patch("tools.mproj_unit_campaign_run.time.monotonic", side_effect=lambda: now[0]),
                patch("tools.mproj_unit_campaign_run._resource_summary", return_value={"measured_shards": 0}),
                redirect_stdout(output),
            ):
                _run_phase(phase="forward", shard_indices=[0], workers=1, arguments={
                    "output": root, "shard_work": {0: 100}, "shard_units": {0: 10},
                })
        lines = [line for line in output.getvalue().splitlines() if line.startswith("stage=")]
        self.assertIn("shards=0/1", lines[1])
        self.assertEqual(_campaign_progress_event(lines[1])["eta_seconds"], 40)
        self.assertEqual(_campaign_progress_event(lines[2])["eta_seconds"], 30)
        self.assertIsNone(_campaign_progress_event(lines[3])["eta_seconds"])
        self.assertEqual(_campaign_progress_event(lines[4])["eta_seconds"], 80)

    def test_large_cohort_keeps_execution_bounded_by_worker_limit(self) -> None:
        active = 0
        peak = 0
        lock = threading.Lock()
        barrier = threading.Barrier(4)

        def fake_execute(**arguments):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            barrier.wait(timeout=5)
            with lock:
                active -= 1
            return arguments["shard_index"], False

        empty_summary = {
            "measured_shards": 0,
            "peak_process_group_rss_bytes": 0,
            "suggested_worker_limit": 4,
        }
        with TemporaryDirectory() as directory, patch(
            "tools.mproj_unit_campaign_run._execute_shard",
            side_effect=fake_execute,
        ), patch(
            "tools.mproj_unit_campaign_run._resource_summary",
            return_value=empty_summary,
        ), redirect_stdout(io.StringIO()):
            summary = _run_phase(
                phase="forward",
                shard_indices=list(range(64)),
                workers=4,
                arguments={"output": Path(directory)},
            )
        self.assertEqual(summary["items_completed"], 64)
        self.assertEqual(peak, 4)

    def test_static_cost_partition_is_deterministic_and_balanced(self) -> None:
        records = [
            {"source_instructions": [None] * cost}
            for cost in (9, 8, 7, 6, 5, 4)
        ]
        first, costs = deterministic_cost_balanced_membership(records, 3)
        second, _ = deterministic_cost_balanced_membership(records, 3)
        totals = [sum(cost for cost, shard in zip(costs, first) if shard == index) for index in range(3)]
        self.assertEqual(first, second)
        self.assertLessEqual(max(totals) - min(totals), 2)

    def test_progress_event_is_bounded_and_identity_free(self) -> None:
        event = _campaign_progress_event(
            "stage=campaign.forward status=running items=3/7 progress=42.9% "
            "work=50.0% work_items=20/40 cores=2/4 retries=1 "
            "cache_hits=9 cache_misses=2 eta=12s\n"
        )
        self.assertEqual(event["items_completed"], 3)
        self.assertEqual(event["work_total"], 40)
        self.assertEqual(event["eta_seconds"], 12)
        self.assertNotIn("unit_id", event)
        self.assertNotIn("digest", event)
        static_event = _campaign_progress_event(
            "stage=static-plan.build status=running items=64/1806 "
            "work_items=64/1806 cores=1/1 retries=0 cache_hits=0 "
            "cache_misses=0 cache_rejected=0\n"
        )
        self.assertEqual(static_event["stage"], "static-plan.build")
        self.assertEqual(static_event["items_completed"], 64)

    def test_resource_summary_honors_effective_core_limit(self) -> None:
        gib = 1024**3
        with TemporaryDirectory() as directory:
            root = Path(directory)
            shard = root / "shard-00"
            shard.mkdir()
            (shard / "resource-usage.json").write_text(
                '{"peak_process_group_rss_bytes": 1073741824, "attempts": []}\n'
            )
            with patch(
                "tools.mproj_unit_campaign_run.effective_cpu_limit",
                return_value=2,
            ), patch(
                "tools.mproj_unit_campaign_run._cgroup_memory_value",
                side_effect=lambda name: 16 * gib if name == "memory.max" else 0,
            ):
                summary = _resource_summary(root, workers=7)
        self.assertEqual(summary["configured_workers"], 7)
        self.assertEqual(summary["suggested_worker_limit"], 2)

    def test_command_records_process_group_peak_memory(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            report = root / "resource.json"
            _run_command(
                [
                    sys.executable,
                    "-c",
                    "import time; value = bytearray(16 * 1024 * 1024); time.sleep(.7)",
                ],
                log=root / "stdout.log",
                stderr=root / "stderr.log",
                resource_report=report,
            )
            record = read_json(report)
            self.assertEqual(record["returncode"], 0)
            self.assertFalse(record["resource_exhausted"])
            self.assertGreater(record["peak_process_group_rss_bytes"], 8 * 1024**2)
            self.assertGreaterEqual(record["process_group_cpu_seconds"], 0.0)
            self.assertGreaterEqual(record["peak_sampled_cpu_cores"], 0.0)
            self.assertEqual(len(record["attempts"]), 1)

    def test_resource_kill_drains_pool_then_retries_serially(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            calls = {0: 0, 1: 0, 2: 0}
            lock = threading.Lock()

            def fake_execute(**arguments):
                index = arguments["shard_index"]
                with lock:
                    calls[index] += 1
                    attempt = calls[index]
                    if index == 1 and attempt == 2:
                        self.assertTrue(all(count >= 1 for count in calls.values()))
                if index == 1 and attempt == 1:
                    raise MprojWorkerProcessError(
                        returncode=-9,
                        resource_exhausted=True,
                    )
                return index, False

            empty_summary = {
                "measured_shards": 0,
                "peak_process_group_rss_bytes": 0,
                "suggested_worker_limit": 1,
            }
            with patch(
                "tools.mproj_unit_campaign_run._execute_shard",
                side_effect=fake_execute,
            ), patch(
                "tools.mproj_unit_campaign_run._resource_summary",
                return_value=empty_summary,
            ):
                _run_phase(
                    phase="reverse",
                    shard_indices=[0, 1, 2],
                    workers=2,
                    arguments={"output": root},
                )
            self.assertEqual(calls, {0: 1, 1: 2, 2: 1})

    def test_dispatches_largest_frozen_work_first(self) -> None:
        order = []

        def fake_execute(**arguments):
            order.append(arguments["shard_index"])
            return arguments["shard_index"], False

        empty_summary = {
            "measured_shards": 0,
            "peak_process_group_rss_bytes": 0,
            "suggested_worker_limit": 1,
        }
        with TemporaryDirectory() as directory, patch(
            "tools.mproj_unit_campaign_run._execute_shard",
            side_effect=fake_execute,
        ), patch(
            "tools.mproj_unit_campaign_run._resource_summary",
            return_value=empty_summary,
        ):
            _run_phase(
                phase="forward",
                shard_indices=[0, 1, 2],
                workers=1,
                arguments={
                    "output": Path(directory),
                    "shard_work": {0: 1, 1: 9, 2: 5},
                },
            )
        self.assertEqual(order, [1, 2, 0])

    def test_repeated_confirmed_oom_stops_as_insufficient_memory(self) -> None:
        calls = 0

        def fake_execute(**_arguments):
            nonlocal calls
            calls += 1
            raise MprojWorkerProcessError(returncode=-9, resource_exhausted=True)

        empty_summary = {
            "measured_shards": 0,
            "peak_process_group_rss_bytes": 0,
            "suggested_worker_limit": 1,
        }
        with TemporaryDirectory() as directory, patch(
            "tools.mproj_unit_campaign_run._execute_shard",
            side_effect=fake_execute,
        ), patch(
            "tools.mproj_unit_campaign_run._resource_summary",
            return_value=empty_summary,
        ):
            with self.assertRaises(MprojInsufficientCampaignMemory):
                _run_phase(
                    phase="forward",
                    shard_indices=[0],
                    workers=1,
                    arguments={
                        "output": Path(directory),
                        "max_resource_attempts": 3,
                    },
                )
        self.assertEqual(calls, 3)


if __name__ == "__main__":
    unittest.main()
