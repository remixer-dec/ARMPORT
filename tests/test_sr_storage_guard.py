"""Storage admission is independent of evidence and cache identity."""

import tempfile
import json
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

from tools.sr_storage_guard import MIB, run_guarded, storage_ready


class StorageGuardTests(TestCase):
    def test_boundary_and_budget(self):
        self.assertTrue(storage_ready(768 * MIB, 512 * MIB, 256 * MIB))
        self.assertFalse(storage_ready(768 * MIB - 1, 512 * MIB, 256 * MIB))
        self.assertTrue(storage_ready(512 * MIB, 512 * MIB))

    def test_refusal_never_launches_or_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            with patch("tools.sr_storage_guard.shutil.disk_usage") as usage, \
                 patch("tools.sr_storage_guard.subprocess.Popen") as spawn:
                usage.return_value.free = 513 * MIB
                result = run_guarded(["unused"], path=path, output=path / "guard",
                                     reserve_mib=512, budget_mib=2)
            self.assertEqual(result, 75)
            spawn.assert_not_called()
            self.assertFalse((path / "guard").exists())

    def test_existing_namespace_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            with self.assertRaisesRegex(ValueError, "already exists"):
                run_guarded(["unused"], path=path, output=path,
                            reserve_mib=512, budget_mib=0)

    def test_mid_run_reserve_stops_group_and_preserves_summary(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            with patch("tools.sr_storage_guard.shutil.disk_usage") as usage, \
                 patch("tools.sr_storage_guard.subprocess.Popen") as spawn, \
                 patch("tools.sr_storage_guard.stop_group") as stop:
                usage.side_effect = [Mock(free=800 * MIB), Mock(free=511 * MIB)]
                result = run_guarded(["unused"], path=path, output=path / "guard",
                                     reserve_mib=512, budget_mib=100)
            self.assertEqual(result, 75)
            stop.assert_called_once_with(spawn.return_value)
            report = json.loads((path / "guard/storage-summary.json").read_text())
            self.assertEqual(report["reason"], "STORAGE_RESERVE")
            self.assertEqual(report["minimum_free_mib"], 511)
            self.assertEqual(spawn.call_args.kwargs["env"]["TMPDIR"],
                             str(path / "guard/temporary"))

    def test_child_failure_is_not_reported_as_success(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            with patch("tools.sr_storage_guard.shutil.disk_usage") as usage, \
                 patch("tools.sr_storage_guard.subprocess.Popen") as spawn:
                usage.return_value.free = 800 * MIB
                spawn.return_value.poll.return_value = 2
                result = run_guarded(["unused"], path=path, output=path / "guard",
                                     reserve_mib=512, budget_mib=100)
            self.assertEqual(result, 2)
            report = json.loads((path / "guard/storage-summary.json").read_text())
            self.assertEqual(report["reason"], "CHILD_FAILED")

    def test_guard_never_posts_remote_progress(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            with patch("armport.progress_reporting.ProgressReporter") as reporter, \
                 patch("tools.sr_storage_guard.shutil.disk_usage") as usage, \
                 patch("tools.sr_storage_guard.subprocess.Popen") as spawn, \
                 patch("tools.sr_storage_guard.time.sleep"):
                usage.return_value.free = 800 * MIB
                spawn.return_value.poll.side_effect = [None, None, 0]
                self.assertEqual(run_guarded(["unused"], path=path, output=path / "guard",
                                            reserve_mib=512, budget_mib=100), 0)
            reporter.assert_not_called()
