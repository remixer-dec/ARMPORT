from __future__ import annotations

import sys
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from armport.io import read_json
from tools.mproj_unit_campaign_run import (
    MprojWorkerProcessError,
    _run_command,
    _run_phase,
)


class MprojCampaignResourceTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
