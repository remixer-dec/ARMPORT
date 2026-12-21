from __future__ import annotations

import unittest

from armport.errors import InputError
from armport.sr_env import (
    ARM32_SCHEMA,
    DEVICE_RANGE_GRANULE,
    DEVICE_RANGE_SEGMENTS,
    GENYMOTION_SCHEMA,
    REMOTE_SCHEMA,
    build_sr_environment_report,
    probe_aarch64_baseline,
    probe_remote_build_over_ssh,
    probe_virtual_reservation,
)


class SrEnvironmentProbeTests(unittest.TestCase):
    def test_local_armv8_baseline_rejects_lse_and_flagm(self) -> None:
        result = probe_aarch64_baseline()
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["cases"]["armv8_baseline"], "accepted")
        self.assertEqual(result["cases"]["lse_ldadd"], "rejected")
        self.assertEqual(result["cases"]["flagm_cfinv"], "rejected")

    def test_local_window_plus_guard_reservation_succeeds(self) -> None:
        result = probe_virtual_reservation()
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["size_bytes"], (1 << 32) + 0x10000)

    def test_missing_external_environments_are_explicit_gaps(self) -> None:
        report = build_sr_environment_report()
        self.assertEqual(report["status"], "environment_gaps")
        self.assertEqual(
            report["gate"]["decision"], "BLOCKED_CONTRACT_INPUTS_UNVERIFIED"
        )
        self.assertIsNone(report["contract_inputs"]["initial_fpscr"])
        self.assertEqual(
            report["contract_inputs"]["device_reproducible_range"]["status"],
            "unverified",
        )

    def test_complete_external_evidence_closes_sr_0_1(self) -> None:
        report = build_sr_environment_report(
            remote_evidence=self._remote(),
            genymotion_evidence=self._genymotion(),
            arm32_evidence=self._arm32(),
        )
        self.assertEqual(report["status"], "ready")
        self.assertEqual(report["gate"]["decision"], "READY_FOR_SR_0_2")
        self.assertEqual(report["contract_inputs"]["initial_fpscr"], 0x40000000)

    def test_obb_observations_are_informational_only(self) -> None:
        arm32 = self._arm32()
        arm32["obb_present"] = None
        genymotion = self._genymotion()
        genymotion["obb_present"] = False
        report = build_sr_environment_report(
            remote_evidence=self._remote(),
            genymotion_evidence=genymotion,
            arm32_evidence=arm32,
        )
        self.assertEqual(report["status"], "ready")
        self.assertEqual(report["gate"]["decision"], "READY_FOR_SR_0_2")
        self.assertEqual(report["gate"]["environment_gaps"], [])
        self.assertEqual(report["environments"]["game_data"]["status"], "not_applicable")
        self.assertIs(report["environments"]["game_data"]["obb_required"], False)

    def test_partial_device_range_cannot_claim_ready(self) -> None:
        arm32 = self._arm32()
        arm32["device_reproducible_range"]["regions_checked"] -= 1
        with self.assertRaisesRegex(InputError, "complete fresh process"):
            build_sr_environment_report(
                remote_evidence=self._remote(),
                genymotion_evidence=self._genymotion(),
                arm32_evidence=arm32,
            )

    def test_range_collision_stops_before_contract_freeze(self) -> None:
        arm32 = self._arm32()
        arm32["status"] = "failed"
        arm32["reason_codes"] = ["DEVICE_RANGE_COLLISION"]
        arm32["device_reproducible_range"]["status"] = "not_mappable"
        arm32["device_reproducible_range"]["unmappable_region_count"] = 1
        arm32["device_reproducible_range"]["unmappable_region_samples"] = [
            {"start": DEVICE_RANGE_SEGMENTS[0][0], "errno": 17}
        ]
        arm32["device_reproducible_range"]["reservation_errno"] = 17
        report = build_sr_environment_report(
            remote_evidence=self._remote(),
            genymotion_evidence=self._genymotion(),
            arm32_evidence=arm32,
        )
        self.assertEqual(
            report["gate"]["decision"], "FAILED_DEVICE_RANGE_NOT_MAPPABLE"
        )

    def test_device_range_segments_reject_host_process_gap(self) -> None:
        arm32 = self._arm32()
        arm32["status"] = "failed"
        arm32["reason_codes"] = ["DEVICE_RANGE_COLLISION"]
        arm32["device_reproducible_range"]["status"] = "not_mappable"
        arm32["device_reproducible_range"]["reservation_errno"] = 0
        arm32["device_reproducible_range"]["unmappable_region_count"] = 1
        arm32["device_reproducible_range"]["unmappable_region_samples"] = [
            {"start": 0x024E_0000, "errno": 0}
        ]
        with self.assertRaisesRegex(InputError, "failure samples"):
            build_sr_environment_report(arm32_evidence=arm32)

    def test_remote_probe_requires_all_pinned_tools_and_bounds_versions(self) -> None:
        revision = "ab" * 20
        lines = {
            "architecture": "aarch64",
            "ndk_root": "/workspace/android-ndk-r23",
            "ndk_revision": "23.2.8568313",
            "ndk_major": "23",
            "armv7a_clang_path": "/ndk/armv7a-clang",
            "armv7a_clang_version": f"clang 14 ({revision})",
            "aarch64_clang_path": "/ndk/aarch64-clang",
            "aarch64_clang_version": f"clang 14 ({revision})",
            "lld_path": "/ndk/ld.lld",
            "lld_version": "LLD 14",
            "apksigner_path": "/sdk/build-tools/35.0.0/apksigner",
            "apksigner_version": "ignored",
            "zipalign_path": "/sdk/build-tools/35.0.2/zipalign",
            "zipalign_version": "ignored",
        }

        def runner(*_args: object, **_kwargs: object):
            import subprocess

            payload = "".join(f"{key}\t{value}\n" for key, value in lines.items())
            return subprocess.CompletedProcess([], 0, payload.encode(), b"")

        result = probe_remote_build_over_ssh(
            host="remote.test",
            port=2222,
            identity_file=None,
            ndk_root="/workspace/android-ndk-r23",
            command_runner=runner,
        )
        self.assertEqual(result["status"], "ready")
        self.assertNotIn(revision, result["tools"]["armv7a_clang"]["version"])
        self.assertEqual(
            result["tools"]["zipalign"]["version"],
            "Android build-tools 35.0.2",
        )

    @staticmethod
    def _remote() -> dict[str, object]:
        return {
            "schema": REMOTE_SCHEMA,
            "status": "ready",
            "reason_codes": [],
            "architecture": "aarch64",
            "ndk": {"root": "/workspace/android-ndk-r23", "revision": "23.2", "major": 23},
            "tools": {
                name: {"available": True, "path": f"/tools/{name}", "version": "test"}
                for name in ("armv7a_clang", "aarch64_clang", "lld", "apksigner", "zipalign")
            },
        }

    @staticmethod
    def _genymotion() -> dict[str, object]:
        return {
            "schema": GENYMOTION_SCHEMA,
            "status": "ready",
            "reason_codes": [],
            "api_level": 35,
            "page_size": 4096,
            "abi_list": ["arm64-v8a"],
            "uname_machine": "aarch64",
            "native_probe": {
                "abi": "aarch64",
                "window_reservation_succeeded": True,
                "x18_in_use": False,
                "integer_loop_iterations_per_second": 1000000,
            },
            "obb_present": True,
        }

    @staticmethod
    def _arm32() -> dict[str, object]:
        return {
            "schema": ARM32_SCHEMA,
            "status": "ready",
            "reason_codes": [],
            "cpu_part": "0xc07",
            "cpu_features": ["neon", "vfpv3"],
            "initial_fpscr": 0x40000000,
            "fresh_process": True,
            "device_reproducible_range": {
                "segments": [
                    {"start": start, "end": end}
                    for start, end in DEVICE_RANGE_SEGMENTS
                ],
                "granule": DEVICE_RANGE_GRANULE,
                "mapping_mode": "verified_hint",
                "status": "fully_mappable",
                "regions_checked": sum(
                    (end - start) // DEVICE_RANGE_GRANULE
                    for start, end in DEVICE_RANGE_SEGMENTS
                ),
                "reservation_errno": 0,
                "unmappable_region_count": 0,
                "unmappable_region_samples": [],
            },
            "obb_present": True,
        }


if __name__ == "__main__":
    unittest.main()
