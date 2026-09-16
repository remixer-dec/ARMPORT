from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from dataclasses import replace
from pathlib import Path

from armport.dynarmic_bridge import (
    BRIDGE_CONTRACT_VERSION,
    PROTOCOL_SCHEMA_VERSION,
    BridgeLimits,
    DynarmicBridge,
    DynarmicBridgeError,
    DynarmicRequest,
    SourceLocation,
    response_disposition,
    validate_handshake,
    validate_response,
)

from tools.dynarmic_bridge_setup import SetupError, validate_setup


FIXTURE = Path(__file__).parent / "fixtures" / "dynarmic_bridge_fixture.py"


def _request(*, status: str = "ok") -> DynarmicRequest:
    return DynarmicRequest(
        operation="execute_a32",
        request_label="task7b-fixture",
        source_artifact={"artifact_identity": "fixture-source-artifact"},
        source_bytes=b"\x01\x00\xa0\xe3",
        source_locations=(SourceLocation("source-0", 0, "arm", 32),),
        pilot_profile="compat32",
        payload={"fixture_status": status},
    )


class DynarmicBridgeTests(unittest.TestCase):
    def test_framed_handshake_and_request_are_deterministic(self) -> None:
        bridge = DynarmicBridge([sys.executable, str(FIXTURE)])
        try:
            self.assertEqual(
                bridge.capability(operation="execute_a32", pilot_profile="compat32")[0],
                "supported",
            )
            first = bridge.request(_request())
            second = bridge.request(_request())
            self.assertEqual(first, second)
            self.assertEqual(response_disposition(first), "ok")
            self.assertEqual(bridge.handshake.helper_build, "fixture-bridge-build-v1")
        finally:
            bridge.close()

    def test_wire_mapping_is_decoded_at_the_bridge_boundary(self) -> None:
        request = _request().to_dict()
        with DynarmicBridge([sys.executable, str(FIXTURE)]) as bridge:
            response = bridge.request(request)
            self.assertEqual(response_disposition(response), "ok")

    def test_unsupported_is_a_decline_and_not_a_failure(self) -> None:
        with DynarmicBridge([sys.executable, str(FIXTURE)]) as bridge:
            response = bridge.request(_request(status="unsupported"))
            self.assertEqual(response_disposition(response), "declined")
            self.assertEqual(response["payload"]["reason_code"], "FIXTURE_UNSUPPORTED")

    def test_invalid_request_and_internal_error_are_failed(self) -> None:
        with DynarmicBridge([sys.executable, str(FIXTURE)]) as bridge:
            for fixture_status in ("invalid_request", "internal_error"):
                with self.subTest(fixture_status=fixture_status):
                    response = bridge.request(_request(status=fixture_status))
                    self.assertEqual(response_disposition(response), "failed")

    def test_execution_fault_is_typed_and_not_relabelled_as_unsupported(self) -> None:
        with DynarmicBridge([sys.executable, str(FIXTURE)]) as bridge:
            response = bridge.request(_request(status="execution_fault"))
            self.assertEqual(response_disposition(response), "execution_fault")
            self.assertEqual(response["payload"]["fault"]["kind"], "fixture_fault")

    def test_trailing_bytes_are_rejected(self) -> None:
        with DynarmicBridge([sys.executable, str(FIXTURE)]) as bridge:
            with self.assertRaisesRegex(DynarmicBridgeError, "BRIDGE_TRAILING_OUTPUT"):
                bridge.request(_request(status="trailing"))

    def test_timeout_terminates_only_the_helper_and_next_request_starts_clean(self) -> None:
        with DynarmicBridge([sys.executable, str(FIXTURE)]) as bridge:
            request = replace(
                _request(status="sleep"),
                limits=BridgeLimits(wall_time_ms=20),
            )
            with self.assertRaisesRegex(DynarmicBridgeError, "BRIDGE_HELPER_TIMEOUT"):
                bridge.request(request)
            self.assertEqual(response_disposition(bridge.request(_request())), "ok")

    def test_missing_helper_is_unavailable_without_import_probe(self) -> None:
        with DynarmicBridge("definitely-not-a-dynarmic-helper") as bridge:
            status, reason, label = bridge.capability(
                operation="execute_a32", pilot_profile="compat32"
            )
            self.assertEqual(status, "unavailable")
            self.assertEqual(reason, "BRIDGE_HELPER_UNAVAILABLE")
            self.assertTrue(label)

    def test_capability_declines_unadvertised_operation_or_profile(self) -> None:
        with DynarmicBridge([sys.executable, str(FIXTURE)]) as bridge:
            self.assertEqual(
                bridge.capability(operation="translate_a32", pilot_profile="wide_data64")[0],
                "declined",
            )

    def test_limits_are_positive_and_request_cannot_exceed_helper(self) -> None:
        with self.assertRaises(ValueError):
            BridgeLimits(source_bytes=0)
        with DynarmicBridge([sys.executable, str(FIXTURE)]) as bridge:
            request = _request()
            oversized = DynarmicRequest(
                operation=request.operation,
                request_label=request.request_label,
                source_artifact=request.source_artifact,
                source_bytes=request.source_bytes,
                source_locations=request.source_locations,
                pilot_profile=request.pilot_profile,
                limits=BridgeLimits(source_bytes=5000),
            )
            with self.assertRaisesRegex(DynarmicBridgeError, "BRIDGE_LIMIT_EXCEEDS_HELPER"):
                bridge.request(oversized)

    def test_wire_validation_rejects_unknown_or_incomplete_fields(self) -> None:
        with self.assertRaisesRegex(DynarmicBridgeError, "BRIDGE_HANDSHAKE_MISSING_FIELD"):
            validate_handshake({})
        request = _request()
        with self.assertRaisesRegex(DynarmicBridgeError, "BRIDGE_RESPONSE_MALFORMED"):
            validate_response(
                {
                    "protocol_schema_version": PROTOCOL_SCHEMA_VERSION,
                    "contract_version": BRIDGE_CONTRACT_VERSION,
                    "operation": request.operation,
                    "request_label": request.request_label,
                    "status": "ok",
                },
                request=request,
            )

    def test_default_armport_import_and_routes_do_not_probe_bridge(self) -> None:
        code = (
            "import sys; import armport; import armport.translate; "
            "assert 'armport.dynarmic_bridge' not in sys.modules"
        )
        environment = dict(os.environ)
        environment["PYTHONPATH"] = str(Path(__file__).parents[1] / "src")
        completed = subprocess.run(
            [sys.executable, "-c", code],
            env=environment,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_native_setup_accepts_the_user_approved_supplied_snapshot(self) -> None:
        lock = Path(__file__).parents[1] / "native" / "dynarmic_bridge" / "dynarmic.lock.json"
        source = Path(__file__).parents[1] / "samples" / "repos" / "dynarmic"
        result = validate_setup(lock, source, 1)
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["dependency_mode"], "bundled-snapshot")

    def test_native_setup_accepts_only_matching_approved_revision(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as temporary:
            lock = Path(temporary) / "lock.json"
            lock.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "protocol_schema_version": 1,
                        "contract_version": "dynarmic-bridge-v1",
                        "approval_status": "approved",
                        "source": {"revision": "not-the-checkout"},
                        "build": {"dependency_mode": "bundled"},
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(SetupError, "DYNARMIC_SOURCE_REVISION_MISMATCH"):
                validate_setup(lock, Path(__file__).parents[1] / "samples" / "repos" / "dynarmic", 1)

    def test_native_setup_accepts_cloud_archive_without_git_using_attestations(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "dynarmic"
            (source / "externals" / "fmt").mkdir(parents=True)
            (source / "CMakeLists.txt").write_text("project(archive)", encoding="utf-8")
            (source / "DYNARMIC_SOURCE_REVISION").write_text("archive-revision-v1\n", encoding="utf-8")
            (source / "DYNARMIC_SUBMODULE_REVISIONS.json").write_text(
                json.dumps({"externals/fmt": "fmt-revision-v1"}), encoding="utf-8"
            )
            lock = root / "lock.json"
            lock.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "protocol_schema_version": 1,
                        "contract_version": "dynarmic-bridge-v1",
                        "approval_status": "approved",
                        "source": {
                            "revision": "archive-revision-v1",
                            "revision_attestation_file": "DYNARMIC_SOURCE_REVISION",
                            "submodules": {
                                "status": "approved",
                                "revisions": {"externals/fmt": "fmt-revision-v1"},
                                "revision_attestation_file": "DYNARMIC_SUBMODULE_REVISIONS.json",
                            },
                        },
                        "build": {"dependency_mode": "bundled"},
                    }
                ),
                encoding="utf-8",
            )
            result = validate_setup(lock, source, 1)
            self.assertEqual(result["status"], "ready")
            self.assertEqual(result["submodule_count"], 1)


if __name__ == "__main__":
    unittest.main()
