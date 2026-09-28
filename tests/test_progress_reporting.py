from __future__ import annotations

import unittest
from unittest.mock import patch

from armport.progress_reporting import ProgressReporter


class _Response:
    status = 200

    def close(self) -> None:
        pass


class ProgressReporterTests(unittest.TestCase):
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
                "http://192.168.172.208:8765/health",
                "http://192.168.172.208:8765/progress",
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
