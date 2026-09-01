from __future__ import annotations

import signal
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from armport.mproj_integration_scheduler import (
    DEFAULT_ESTIMATED_WORKER_BYTES,
    InsufficientIntegrationMemory,
    confirmed_worker_oom,
    effective_cpu_limit,
    integration_resource_budget,
    parse_cpu_set,
    reduced_worker_limit,
)


class MprojIntegrationSchedulerTests(unittest.TestCase):
    def test_effective_cpu_limit_uses_affinity_cpuset_quota_and_config(self) -> None:
        with TemporaryDirectory() as temporary:
            cgroup = Path(temporary)
            (cgroup / "cpuset.cpus.effective").write_text("0-3,8-9\n")
            (cgroup / "cpu.max").write_text("250000 100000\n")
            self.assertEqual(parse_cpu_set("0-3,8-9"), 6)
            self.assertEqual(
                effective_cpu_limit(
                    configured_maximum=7,
                    cgroup_root=cgroup,
                    host_cpu_count=64,
                    affinity_cpu_count=8,
                ),
                2,
            )

    def test_resource_budget_applies_headroom_and_reserve(self) -> None:
        gib = 1024**3
        with TemporaryDirectory() as temporary:
            cgroup = Path(temporary)
            (cgroup / "memory.max").write_text(str(16 * gib))
            budget = integration_resource_budget(
                configured_maximum_workers=7,
                estimated_worker_bytes=3 * gib,
                memory_reserve_bytes=2 * gib,
                memory_headroom_percent=12.5,
                cgroup_root=cgroup,
                host_cpu_count=8,
                affinity_cpu_count=8,
                process_limit_bytes=64 * gib,
                physical_memory_bytes=64 * gib,
            )
        self.assertEqual(budget.effective_cores, 7)
        self.assertEqual(budget.memory_limit_bytes, 16 * gib)
        self.assertEqual(budget.usable_memory_bytes, 12 * gib)
        self.assertEqual(budget.worker_limit, 4)

    def test_resource_budget_rejects_unsafe_single_worker(self) -> None:
        gib = 1024**3
        with TemporaryDirectory() as temporary:
            cgroup = Path(temporary)
            (cgroup / "memory.max").write_text(str(4 * gib))
            with self.assertRaises(InsufficientIntegrationMemory):
                integration_resource_budget(
                    configured_maximum_workers=4,
                    estimated_worker_bytes=2 * gib,
                    memory_reserve_bytes=2 * gib,
                    memory_headroom_percent=25,
                    cgroup_root=cgroup,
                    host_cpu_count=4,
                    affinity_cpu_count=4,
                    process_limit_bytes=8 * gib,
                    physical_memory_bytes=8 * gib,
                )

    def test_resource_budget_uses_conservative_default_worker_memory(self) -> None:
        with TemporaryDirectory() as temporary:
            cgroup = Path(temporary)
            (cgroup / "memory.max").write_text(
                str(DEFAULT_ESTIMATED_WORKER_BYTES - 1)
            )
            with self.assertRaises(InsufficientIntegrationMemory):
                integration_resource_budget(
                    configured_maximum_workers=4,
                    estimated_worker_bytes=None,
                    memory_reserve_bytes=0,
                    memory_headroom_percent=0,
                    cgroup_root=cgroup,
                    host_cpu_count=4,
                    affinity_cpu_count=4,
                    process_limit_bytes=8 * 1024**3,
                    physical_memory_bytes=8 * 1024**3,
                )

    def test_oom_requires_kill_and_correlated_signal(self) -> None:
        self.assertTrue(
            confirmed_worker_oom(
                returncode=-signal.SIGKILL,
                oom_kills_before=3,
                oom_kills_after=4,
            )
        )
        self.assertFalse(
            confirmed_worker_oom(
                returncode=1,
                oom_kills_before=3,
                oom_kills_after=4,
            )
        )
        self.assertFalse(
            confirmed_worker_oom(
                returncode=-signal.SIGKILL,
                oom_kills_before=3,
                oom_kills_after=3,
            )
        )
        self.assertTrue(
            confirmed_worker_oom(
                returncode=128 + signal.SIGKILL,
                oom_kills_before=None,
                oom_kills_after=None,
                structured_reason="OOMKilled",
            )
        )
        self.assertEqual(reduced_worker_limit(7), 3)
        self.assertEqual(reduced_worker_limit(1), 1)


if __name__ == "__main__":
    unittest.main()
