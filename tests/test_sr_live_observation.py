"""Exercise on-device E4 snapshots without an ADB client or a live game."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class SrLiveSnapshotTests(unittest.TestCase):
    def run_snapshot(self, lines, running="100", elapsed=20, budget=180,
                     first_pid="100", started="1000", expected_exit=0):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            out = root / "capture"
            out.mkdir()
            for name, value in (("first-pid.txt", first_pid), ("start-epoch.txt", started),
                                ("stamp.txt", "10-06 06:00:00.000")):
                (out / name).write_text(value + "\n")
            logs = root / "logs"
            logs.write_text("\n".join(lines) + "\n")
            binaries = root / "bin"
            binaries.mkdir()
            scripts = {
                "logcat": 'cat "$MOCK_LOGS"',
                "pidof": 'if test -e "$MOCK_STOP"; then exit 1; fi; printf "%s\\n" "$MOCK_RUNNING"',
                "am": 'touch "$MOCK_STOP"',
                "date": f"echo {1000 + elapsed}",
            }
            for name, body in scripts.items():
                path = binaries / name
                path.write_text("#!/bin/sh\n" + body + "\n")
                path.chmod(0o755)
            env = dict(os.environ, PATH=str(binaries) + os.pathsep + os.environ["PATH"],
                       MOCK_LOGS=str(logs), MOCK_RUNNING=running, MOCK_STOP=str(root / "stopped"))
            result = subprocess.run(["bash", "native/sr_export/snapshot-game-android.sh", str(out), str(budget)],
                                    env=env, text=True, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, expected_exit, result.stderr)
            checkpoint = out / "live-checkpoint.txt"
            return result.stdout, checkpoint.read_text() if checkpoint.exists() else "", (root / "stopped").exists()

    @staticmethod
    def line(pid, thread, message):
        return f"10-06 06:00:01.000 {pid} {thread} E {message}"

    def test_first_anr_precedes_later_app_trap_with_interleaved_reporters(self):
        lines = [self.line(9, 10, "ActivityManager: ANR in com.taleworlds.mbwarband"),
                 self.line(9, 11, "ActivityManager: ANR in other.package"),
                 self.line(9, 10, "ActivityManager: PID: 100"),
                 self.line(100, 100, "armport-sr: SR-REPORT fatal reason=SR_WINDOW_RANGE")]
        output, checkpoint, stopped = self.run_snapshot(lines)
        self.assertIn("FIRST_ANR", output)
        self.assertIn("FIRST_ANR", checkpoint)
        self.assertTrue(stopped)

    def test_other_pid_and_superseded_anr_do_not_stop_this_game(self):
        lines = [self.line(9, 10, "ActivityManager: ANR in com.taleworlds.mbwarband"),
                 self.line(9, 10, "ActivityManager: PID: 101"),
                 self.line(9, 10, "ActivityManager: ANR in com.taleworlds.mbwarband"),
                 self.line(9, 10, "ActivityManager: ANR in other.package"),
                 self.line(9, 10, "ActivityManager: PID: 100"),
                 self.line(101, 101, "AndroidRuntime: FATAL EXCEPTION")]
        output, checkpoint, stopped = self.run_snapshot(lines)
        self.assertIn("CONTINUE", output)
        self.assertEqual(checkpoint, "")
        self.assertFalse(stopped)

    def test_first_app_trap_precedes_later_anr(self):
        lines = [self.line(100, 100, "armport-sr: SR-REPORT fatal reason=SR_RET_MISMATCH"),
                 self.line(9, 10, "ActivityManager: ANR in com.taleworlds.mbwarband"),
                 self.line(9, 10, "ActivityManager: PID: 100")]
        output, _, stopped = self.run_snapshot(lines)
        self.assertIn("FIRST_RUNTIME_FAILURE", output)
        self.assertTrue(stopped)

    def test_first_process_exit_and_launch_relative_budget_stop(self):
        output, _, stopped = self.run_snapshot([], running="101")
        self.assertIn("FIRST_PROCESS_EXITED", output)
        self.assertTrue(stopped)

    def test_malformed_context_does_not_mutate_device_and_clock_reversal_stops(self):
        for values in ({"first_pid": "100:101"}, {"started": ""}, {"budget": "invalid"}):
            _, checkpoint, stopped = self.run_snapshot([], expected_exit=2, **values)
            self.assertEqual(checkpoint, "")
            self.assertFalse(stopped)
        output, _, stopped = self.run_snapshot([], elapsed=-1)
        self.assertIn("LIVE_CLOCK_INVALID", output)
        self.assertTrue(stopped)
        output, checkpoint, stopped = self.run_snapshot([], elapsed=180)
        self.assertIn("BOUNDED_OBSERVATION_COMPLETE", output)
        self.assertIn("elapsed_seconds=180", checkpoint)
        self.assertTrue(stopped)
