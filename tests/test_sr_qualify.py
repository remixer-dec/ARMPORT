from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import armport.sr_qualify as sr_qualify
from armport.errors import InputError
from armport.sr_device_oracle import (
    SR_ORACLE_OK,
    SrOracleBatchResult,
    SrOracleInstanceResult,
    SrOracleObservation,
)
from armport.cli import build_parser
from armport.sr_qualify import (
    PILOT_CENSUS_BINDING,
    SR_ORACLE_FULL_OUTPUT_BYTES,
    SrOracleCensusBinding,
    SrOracleHttpClient,
    SrQualificationCase,
    SrQualificationRun,
    compare_observations,
    observation_digest,
    qualify_with_oracle_client,
    qualify_oracle_result,
    publish_qualification_run,
    require_same_oracle_worker_session,
    _waiver_applies,
)
from armport.sr_target_exec import (
    NativeTargetExecutor,
    SrObservation,
    assemble_template,
    build_native_executor,
)
from armport.sr_template_core import (
    TemplateContext,
    TemplateInstance,
    TemplateRegistry,
    emit_identity,
)
from armport.sr_vectors import (
    SR_VECTOR_GENERATOR_VERSION,
    NativeVectorGenerator,
    build_native_vector_generator,
)


def _observation(**changes) -> SrObservation:
    value = SrObservation(
        core=tuple(range(16)),
        nzcv=3,
        fpscr=0x60000000,
        q_flag=1,
        ge_bits=7,
        vectors=bytes(range(256)),
        outcome=1,
        signal_number=0,
        trap_code=0,
        instance_id=0,
        fault_guest_address=0xFFFFFFFF,
        guest_pc=0x14001004,
    )
    return replace(value, **changes)


class SrQualificationTests(unittest.TestCase):
    def test_misaligned_multi_waiver_requires_device_sigbus_at_unaligned_address(self) -> None:
        case = SrQualificationCase(
            1, 0x00100000, 7, 16,
            TemplateInstance(
                "A32", bytes.fromhex("d000c0e1"), None,
                {"isa": "A32", "base_mnemonic": "ldrd"}, "fixture.so",
            ),
            {"isa": "A32", "base_mnemonic": "ldrd"}, 1, 0,
        )
        differences = (
            sr_qualify.SrObservationDifference("r0-r15", (), ()),
            sr_qualify.SrObservationDifference("fault_address", 1, 2),
        )
        record = {
            "reference": {
                "outcome": 3,
                "signal_number": 7,
                "fault_guest_address": 0x28002001,
            }
        }
        self.assertTrue(_waiver_applies(
            "misaligned_multi_register", case, differences, (record,)
        ))
        aligned = {"reference": {**record["reference"], "fault_guest_address": 0x28002000}}
        self.assertFalse(_waiver_applies(
            "misaligned_multi_register", case, differences, (aligned,)
        ))

    def test_publisher_accepts_only_an_empty_precreated_namespace(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "run"
            root.mkdir()
            run = sr_qualify.SrQualificationRun(
                ledger={
                    "forms": [],
                    "summary": {
                        "forms": 0,
                        "instances": 0,
                        "exact_pc": {
                            "accepted_numerator": 0,
                            "accepted_denominator": 0,
                            "fallback_held_out": 0,
                        },
                    },
                },
                mismatches=(),
                status_counts={},
                host_seconds=0.0,
            )
            report = publish_qualification_run(
                root,
                run,
                cache_hits=0,
                cache_misses=0,
                oracle_seconds=0.0,
                precreated_output=True,
            )
            self.assertEqual(report["decision"], "PASS")
            with self.assertRaisesRegex(InputError, "not empty"):
                publish_qualification_run(
                    root,
                    run,
                    cache_hits=0,
                    cache_misses=0,
                    oracle_seconds=0.0,
                    precreated_output=True,
                )

    def test_census_binding_is_exact_and_fail_closed(self) -> None:
        self.assertEqual(
            PILOT_CENSUS_BINDING.to_record(),
            {
                "census_identity": "sr-0.4-census-fmodex-v2-accepted",
                "library": "libfmodex.so",
                "qualification_class": "accepted",
                "accepted_pc_count": 98_016,
                "fallback_pc_count": 0,
            },
        )
        with self.assertRaisesRegex(InputError, "census binding is invalid"):
            SrOracleCensusBinding("other", "lib.so", 1, fallback_pc_count=1)

    def test_oracle_client_rejects_stale_execution_semantics(self) -> None:
        capabilities = {
            "job_submission_available": True,
            "vector_generator_version": SR_VECTOR_GENERATOR_VERSION,
        }
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(SrOracleHttpClient, "_request", return_value=capabilities):
                with self.assertRaisesRegex(InputError, "execution-semantics capability is stale"):
                    SrOracleHttpClient("http://device", "token", Path(temporary))

    def test_oracle_client_rejects_stale_reservation_retry_policy(self) -> None:
        capabilities = {
            "job_submission_available": True,
            "vector_generator_version": SR_VECTOR_GENERATOR_VERSION,
            "execution_semantics_version": sr_qualify.SR_ORACLE_EXECUTION_SEMANTICS_VERSION,
            "worker_session_generation": 1,
            "limits": {"max_address_reservation_attempts": 1},
        }
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(SrOracleHttpClient, "_request", return_value=capabilities):
                with self.assertRaisesRegex(InputError, "retry policy is stale"):
                    SrOracleHttpClient("http://device", "token", Path(temporary))

    def test_oracle_client_rejects_unknown_cache_read_policy(self) -> None:
        capabilities = {
            "job_submission_available": True,
            "vector_generator_version": SR_VECTOR_GENERATOR_VERSION,
            "execution_semantics_version": sr_qualify.SR_ORACLE_EXECUTION_SEMANTICS_VERSION,
            "worker_session_generation": 1,
            "limits": {"max_address_reservation_attempts": 3},
        }
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(SrOracleHttpClient, "_request", return_value=capabilities):
                with self.assertRaisesRegex(InputError, "cache-read policy is invalid"):
                    SrOracleHttpClient(
                        "http://device", "token", Path(temporary),
                        cache_read_policy="unknown",
                    )

    def test_oracle_client_exposes_bounded_concurrency(self) -> None:
        capabilities = {
            "job_submission_available": True,
            "vector_generator_version": SR_VECTOR_GENERATOR_VERSION,
            "execution_semantics_version": sr_qualify.SR_ORACLE_EXECUTION_SEMANTICS_VERSION,
            "worker_session_generation": 1,
            "limits": {
                "max_address_reservation_attempts": 3,
                "max_concurrency": 4,
            },
        }
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(SrOracleHttpClient, "_request", return_value=capabilities):
                client = SrOracleHttpClient("http://device", "token", Path(temporary))
            self.assertEqual(client.max_concurrency, 4)
            client.capabilities["limits"]["max_concurrency"] = 0
            with self.assertRaisesRegex(InputError, "advertised concurrency is invalid"):
                _ = client.max_concurrency

    def test_oracle_clients_require_one_worker_session(self) -> None:
        first = type("Client", (), {
            "endpoint": "http://device",
            "capabilities": {
                "provider_identity": "worker",
                "capability_identity": "semantic-revision",
                "worker_session_generation": 7,
            },
        })()
        second = type("Client", (), {
            "endpoint": "http://device",
            "capabilities": {
                "provider_identity": "worker",
                "capability_identity": "semantic-revision",
                "worker_session_generation": 8,
            },
        })()
        self.assertEqual(require_same_oracle_worker_session((first,))[3], 7)
        with self.assertRaisesRegex(InputError, "one worker session"):
            require_same_oracle_worker_session((first, second))

    def test_fresh_cache_policy_bypasses_reads_and_appends_recovery(self) -> None:
        capabilities = {
            "job_submission_available": True,
            "vector_generator_version": SR_VECTOR_GENERATOR_VERSION,
            "execution_semantics_version": sr_qualify.SR_ORACLE_EXECUTION_SEMANTICS_VERSION,
            "oracle_abi_version": 1,
            "provider_identity": "worker",
            "capability_identity": "revision-4",
            "worker_session_generation": 1,
            "limits": {"max_address_reservation_attempts": 3},
        }
        instance = TemplateInstance(
            "A32", bytes.fromhex("0000a0e1"), None,
            {"isa": "A32", "base_mnemonic": "nop"}, "fixture.so",
        )
        case = SrQualificationCase(
            instance_id=1,
            guest_pc=0x00100000,
            vector_seed=7,
            vector_count=16,
            template_instance=instance,
            form_key=instance.form_key,
            accepted_pc_count=1,
            fallback_pc_count=0,
        )
        result = SrOracleBatchResult(
            status=SR_ORACLE_OK,
            elapsed_nanoseconds=1,
            vector_runs=32,
            failure_instance_id=0,
            instances=(SrOracleInstanceResult(1, 0, 16, 0, bytes(32)),),
            observations=(),
        )
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(SrOracleHttpClient, "_request", return_value=capabilities):
                client = SrOracleHttpClient(
                    "http://device", "token", Path(temporary),
                    cache_read_policy="fresh",
                )
            with (
                patch.object(client, "_load_cache") as load,
                patch.object(client, "_submit", return_value=b"fresh") as submit,
                patch.object(client, "_append_cache") as append,
                patch("armport.sr_qualify.parse_oracle_output", return_value=result),
            ):
                observed, cache_hit, _ = client.execute(
                    (case,), (), full_observations=False, run_label="fresh-canary",
                )
        self.assertIs(observed, result)
        self.assertFalse(cache_hit)
        load.assert_not_called()
        submit.assert_called_once()
        append.assert_called_once()

    def test_cache_only_policy_stops_without_submitting_device_work(self) -> None:
        capabilities = {
            "job_submission_available": False,
            "vector_generator_version": SR_VECTOR_GENERATOR_VERSION,
            "execution_semantics_version": sr_qualify.SR_ORACLE_EXECUTION_SEMANTICS_VERSION,
            "oracle_abi_version": 1,
            "provider_identity": "worker",
            "capability_identity": "revision-4",
            "worker_session_generation": 1,
            "limits": {"max_address_reservation_attempts": 3},
        }
        instance = TemplateInstance(
            "A32", bytes.fromhex("0000a0e1"), None,
            {"isa": "A32", "base_mnemonic": "nop"}, "fixture.so",
        )
        case = SrQualificationCase(
            1, 0x00100000, 7, 16, instance, instance.form_key, 1, 0,
        )
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(SrOracleHttpClient, "_request", return_value=capabilities):
                client = SrOracleHttpClient(
                    "http://device", "token", Path(temporary),
                    cache_read_policy="cache-only",
                )
            with (
                patch.object(client, "_load_cache", return_value=None) as load,
                patch.object(client, "_submit") as submit,
            ):
                with self.assertRaisesRegex(InputError, "required device result is missing"):
                    client.execute((case,), (), full_observations=False, run_label="host-only")
        load.assert_called_once()
        submit.assert_not_called()

    def test_cache_only_policy_returns_an_existing_record(self) -> None:
        capabilities = {
            "job_submission_available": False,
            "vector_generator_version": SR_VECTOR_GENERATOR_VERSION,
            "execution_semantics_version": sr_qualify.SR_ORACLE_EXECUTION_SEMANTICS_VERSION,
            "oracle_abi_version": 1,
            "provider_identity": "worker",
            "capability_identity": "revision-4",
            "worker_session_generation": 1,
            "limits": {"max_address_reservation_attempts": 3},
        }
        instance = TemplateInstance(
            "A32", bytes.fromhex("0000a0e1"), None,
            {"isa": "A32", "base_mnemonic": "nop"}, "fixture.so",
        )
        case = SrQualificationCase(
            1, 0x00100000, 7, 16, instance, instance.form_key, 1, 0,
        )
        result = SrOracleBatchResult(
            status=SR_ORACLE_OK,
            elapsed_nanoseconds=1,
            vector_runs=16,
            failure_instance_id=0,
            instances=(SrOracleInstanceResult(1, 0, 16, 0, bytes(32)),),
            observations=(),
        )
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(SrOracleHttpClient, "_request", return_value=capabilities):
                client = SrOracleHttpClient(
                    "http://device", "token", Path(temporary),
                    cache_read_policy="cache-only",
                )
            with (
                patch.object(client, "_load_cache", return_value=result) as load,
                patch.object(client, "_submit") as submit,
            ):
                observed, cache_hit, elapsed = client.execute(
                    (case,), (), full_observations=False, run_label="host-only",
                )
        self.assertIs(observed, result)
        self.assertTrue(cache_hit)
        self.assertEqual(elapsed, 0.0)
        load.assert_called_once()
        submit.assert_not_called()

    def test_cache_only_uses_authenticated_product_capability_boundary(self) -> None:
        product_bindings = [
            dict(item) for item in sr_qualify._CACHE_IDENTITY_PRODUCT_BINDINGS
        ]
        support_binding = {
            "census_identity": "sr-0.4-census-support-v1-accepted",
            "library": "libsr_guest_support.so",
            "qualification_class": "accepted",
            "accepted_pc_count": 278,
            "fallback_pc_count": 0,
        }
        body = {
            "job_submission_available": True,
            "vector_generator_version": SR_VECTOR_GENERATOR_VERSION,
            "execution_semantics_version": sr_qualify.SR_ORACLE_EXECUTION_SEMANTICS_VERSION,
            "oracle_abi_version": 1,
            "provider_identity": "worker",
            "limits": {
                "max_address_reservation_attempts": 3,
                "max_concurrency": 4,
            },
            "census_bindings": product_bindings + [support_binding],
        }
        identity_body = {
            **body,
            "limits": {**body["limits"], "max_concurrency": 2},
        }
        capabilities = {
            **body,
            "capability_identity": sr_qualify.stable_digest(identity_body),
            "worker_session_generation": 1,
        }
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(SrOracleHttpClient, "_request", return_value=capabilities):
                client = SrOracleHttpClient(
                    "http://device", "token", Path(temporary),
                    cache_read_policy="cache-only",
                )
        product_body = {**identity_body, "census_bindings": product_bindings}
        self.assertEqual(
            client.cache_capability_identity,
            sr_qualify.stable_digest(product_body),
        )
        self.assertEqual(
            client.cache_capability_identities,
            (
                capabilities["capability_identity"],
                sr_qualify.stable_digest(product_body),
            ),
        )

        capabilities["capability_identity"] = "tampered"
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(SrOracleHttpClient, "_request", return_value=capabilities):
                with self.assertRaisesRegex(InputError, "identity body differs"):
                    SrOracleHttpClient(
                        "http://device", "token", Path(temporary),
                        cache_read_policy="cache-only",
                    )

    def test_unadvertised_census_binding_is_registered_at_runtime(self) -> None:
        binding = SrOracleCensusBinding("sr-0.4-census-UnrealEngine3-ab-accepted",
                                        "libUnrealEngine3.so", 5)
        body = {
            "job_submission_available": True,
            "vector_generator_version": SR_VECTOR_GENERATOR_VERSION,
            "execution_semantics_version": sr_qualify.SR_ORACLE_EXECUTION_SEMANTICS_VERSION,
            "limits": {"max_address_reservation_attempts": 3, "max_concurrency": 4},
            "capability_identity": "identity", "worker_session_generation": 1,
            "census_bindings": [],
        }
        registered = {**body, "census_bindings": [binding.to_record()]}
        calls = []

        def request(method, path, value=None, **_):
            calls.append((method, path))
            if method == "POST":
                self.assertEqual(value, {"schema_version": 1, "census_binding": binding.to_record()})
                return {"admitted": True}
            return registered if len(calls) > 1 else body
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(SrOracleHttpClient, "_request", side_effect=request):
                SrOracleHttpClient("http://device", "token", Path(temporary), census_binding=binding)
        self.assertEqual(calls, [("GET", "/v1/sr-oracle/capabilities"),
                                 ("POST", "/v1/sr-oracle/census-bindings"),
                                 ("GET", "/v1/sr-oracle/capabilities")])

    def test_cache_only_reads_fresh_live_identity_before_compatible_identity(self) -> None:
        product_bindings = [
            dict(item) for item in sr_qualify._CACHE_IDENTITY_PRODUCT_BINDINGS
        ]
        support_binding = {
            "census_identity": "sr-0.4-census-support-v1-accepted",
            "library": "libsr_guest_support.so",
            "qualification_class": "accepted",
            "accepted_pc_count": 278,
            "fallback_pc_count": 0,
        }
        body = {
            "job_submission_available": True,
            "vector_generator_version": SR_VECTOR_GENERATOR_VERSION,
            "execution_semantics_version": sr_qualify.SR_ORACLE_EXECUTION_SEMANTICS_VERSION,
            "oracle_abi_version": 1,
            "provider_identity": "worker",
            "limits": {
                "max_address_reservation_attempts": 3,
                "max_concurrency": 4,
            },
            "census_bindings": product_bindings + [support_binding],
        }
        identity_body = {
            **body,
            "limits": {**body["limits"], "max_concurrency": 2},
        }
        capabilities = {
            **body,
            "capability_identity": sr_qualify.stable_digest(identity_body),
            "worker_session_generation": 1,
        }
        instance = TemplateInstance(
            "A32", bytes.fromhex("0000a0e1"), None,
            {"isa": "A32", "base_mnemonic": "nop"}, "fixture.so",
        )
        case = SrQualificationCase(
            1, 0x00100000, 7, 16, instance, instance.form_key, 1, 0,
        )
        result = SrOracleBatchResult(
            status=SR_ORACLE_OK,
            elapsed_nanoseconds=1,
            vector_runs=16,
            failure_instance_id=0,
            instances=(SrOracleInstanceResult(1, 0, 16, 0, bytes(32)),),
            observations=(),
        )
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(SrOracleHttpClient, "_request", return_value=capabilities):
                client = SrOracleHttpClient(
                    "http://device", "token", Path(temporary),
                    cache_read_policy="cache-only",
                )
            with (
                patch.object(client, "_load_cache", return_value=result) as load,
                patch.object(client, "_submit") as submit,
            ):
                observed, hit, elapsed = client.execute(
                    (case,), (), full_observations=False, run_label="fresh-live",
                )
        self.assertIs(observed, result)
        self.assertTrue(hit)
        self.assertEqual(elapsed, 0.0)
        load.assert_called_once()
        submit.assert_not_called()

    def test_cache_only_falls_back_to_compatible_identity(self) -> None:
        product_bindings = [
            dict(item) for item in sr_qualify._CACHE_IDENTITY_PRODUCT_BINDINGS
        ]
        support_binding = {
            "census_identity": "sr-0.4-census-support-v1-accepted",
            "library": "libsr_guest_support.so",
            "qualification_class": "accepted",
            "accepted_pc_count": 278,
            "fallback_pc_count": 0,
        }
        body = {
            "job_submission_available": True,
            "vector_generator_version": SR_VECTOR_GENERATOR_VERSION,
            "execution_semantics_version": sr_qualify.SR_ORACLE_EXECUTION_SEMANTICS_VERSION,
            "oracle_abi_version": 1,
            "provider_identity": "worker",
            "limits": {
                "max_address_reservation_attempts": 3,
                "max_concurrency": 4,
            },
            "census_bindings": product_bindings + [support_binding],
        }
        identity_body = {
            **body,
            "limits": {**body["limits"], "max_concurrency": 2},
        }
        capabilities = {
            **body,
            "capability_identity": sr_qualify.stable_digest(identity_body),
            "worker_session_generation": 1,
        }
        instance = TemplateInstance(
            "A32", bytes.fromhex("0000a0e1"), None,
            {"isa": "A32", "base_mnemonic": "nop"}, "fixture.so",
        )
        case = SrQualificationCase(
            1, 0x00100000, 7, 16, instance, instance.form_key, 1, 0,
        )
        result = SrOracleBatchResult(
            status=SR_ORACLE_OK,
            elapsed_nanoseconds=1,
            vector_runs=16,
            failure_instance_id=0,
            instances=(SrOracleInstanceResult(1, 0, 16, 0, bytes(32)),),
            observations=(),
        )
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(SrOracleHttpClient, "_request", return_value=capabilities):
                client = SrOracleHttpClient(
                    "http://device", "token", Path(temporary),
                    cache_read_policy="cache-only",
                )
            with (
                patch.object(client, "_load_cache", side_effect=(None, result)) as load,
                patch.object(client, "_submit") as submit,
            ):
                observed, hit, elapsed = client.execute(
                    (case,), (), full_observations=False, run_label="compatible",
                )
        self.assertIs(observed, result)
        self.assertTrue(hit)
        self.assertEqual(elapsed, 0.0)
        self.assertEqual(load.call_count, 2)
        submit.assert_not_called()

    def test_full_observation_request_is_transport_bounded(self) -> None:
        capabilities = {
            "job_submission_available": True,
            "vector_generator_version": SR_VECTOR_GENERATOR_VERSION,
            "execution_semantics_version": sr_qualify.SR_ORACLE_EXECUTION_SEMANTICS_VERSION,
            "oracle_abi_version": 1,
            "provider_identity": "worker",
            "capability_identity": "revision-4",
            "worker_session_generation": 1,
            "limits": {"max_address_reservation_attempts": 3},
        }
        case = SrQualificationCase(
            1, 0x00100000, 7, 16,
            TemplateInstance(
                "A32", bytes.fromhex("0000a0e1"), None,
                {"isa": "A32", "base_mnemonic": "nop"}, "fixture.so",
            ),
            {"isa": "A32", "base_mnemonic": "nop"}, 1, 0,
        )
        result = SrOracleBatchResult(
            SR_ORACLE_OK, 1, 32, 0,
            (SrOracleInstanceResult(1, 0, 16, 0, bytes(32)),),
            tuple(SrOracleObservation(1, index, _observation()) for index in range(16)),
        )
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(SrOracleHttpClient, "_request", return_value=capabilities):
                client = SrOracleHttpClient("http://device", "token", Path(temporary))
            with (
                patch("armport.sr_qualify.encode_oracle_batch", return_value=b"batch") as encode,
                patch.object(client, "_submit", return_value=b"result"),
                patch("armport.sr_qualify.parse_oracle_output", return_value=result),
            ):
                client.execute((case,), (), full_observations=True, run_label="full")
        self.assertEqual(encode.call_args.kwargs["max_output_bytes"], SR_ORACLE_FULL_OUTPUT_BYTES)

    def test_full_cache_reads_legacy_key_without_transport_limit(self) -> None:
        capabilities = {
            "job_submission_available": True,
            "vector_generator_version": SR_VECTOR_GENERATOR_VERSION,
            "execution_semantics_version": sr_qualify.SR_ORACLE_EXECUTION_SEMANTICS_VERSION,
            "oracle_abi_version": 1,
            "provider_identity": "worker",
            "capability_identity": "revision-4",
            "worker_session_generation": 1,
            "limits": {
                "max_address_reservation_attempts": 3,
                "max_output_bytes": 4_186_112,
            },
        }
        case = SrQualificationCase(
            1, 0x00100000, 7, 16,
            TemplateInstance(
                "A32", bytes.fromhex("0000a0e1"), None,
                {"isa": "A32", "base_mnemonic": "nop"}, "fixture.so",
            ),
            {"isa": "A32", "base_mnemonic": "nop"}, 1, 0,
        )
        result = SrOracleBatchResult(
            SR_ORACLE_OK, 1, 32, 0,
            (SrOracleInstanceResult(1, 0, 16, 0, bytes(32)),),
            tuple(SrOracleObservation(1, index, _observation()) for index in range(16)),
        )
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(SrOracleHttpClient, "_request", return_value=capabilities):
                client = SrOracleHttpClient(
                    "http://device", "token", Path(temporary),
                    cache_read_policy="cache-only",
                )
            with (
                patch.object(client, "_load_cache", side_effect=(None, result)) as load,
                patch.object(client, "_submit") as submit,
            ):
                observed, hit, elapsed = client.execute(
                    (case,), (), full_observations=True, run_label="legacy-full",
                )
        self.assertIs(observed, result)
        self.assertTrue(hit)
        self.assertEqual(elapsed, 0.0)
        self.assertEqual(load.call_count, 2)
        submit.assert_not_called()

    def test_first_digest_mismatch_is_the_only_full_evidence_request(self) -> None:
        cases = tuple(
            SrQualificationCase(
                identifier, 0x00100000 + identifier * 4, identifier, 16,
                TemplateInstance(
                    "A32", bytes.fromhex("0000a0e1"), None,
                    {"isa": "A32", "base_mnemonic": "nop"}, "fixture.so",
                ),
                {"isa": "A32", "base_mnemonic": "nop"}, 1, 0,
            )
            for identifier in (1, 2)
        )
        digest = SrOracleBatchResult(
            SR_ORACLE_OK, 1, 34, 0,
            tuple(SrOracleInstanceResult(c.instance_id, 0, 16, 0, bytes(32)) for c in cases),
            (),
        )
        full = SrOracleBatchResult(
            SR_ORACLE_OK, 1, 17, 0,
            (SrOracleInstanceResult(1, 0, 16, 0, bytes(32)),),
            tuple(SrOracleObservation(1, index, _observation()) for index in range(16)),
        )
        pending = SrQualificationRun(
            ledger={"forms": [{"instances": [
                {"instance_id": 1, "status": "needs_full_observations"},
                {"instance_id": 2, "status": "needs_full_observations"},
            ]}]},
            mismatches=(), status_counts={"needs_full_observations": 2}, host_seconds=1.0,
        )
        stopped = SrQualificationRun(
            ledger={"forms": []}, mismatches=(), status_counts={"mismatch": 1}, host_seconds=1.0,
        )

        class Client:
            def __init__(self) -> None:
                self.calls = []

            def execute(self, selected, pages, *, full_observations, run_label):
                self.calls.append((tuple(c.instance_id for c in selected), full_observations))
                return (full if full_observations else digest), False, 1.0

        client = Client()
        with patch(
            "armport.sr_qualify.qualify_oracle_result",
            side_effect=(pending, stopped, stopped),
        ):
            execution = qualify_with_oracle_client(
                client, cases, registry=TemplateRegistry(), vector_generator=object(),
                target_executor=object(), pages=(), run_label="canary",
            )
        self.assertEqual(client.calls, [((1, 2), False), ((1,), True)])
        self.assertEqual((execution.cache_hits, execution.cache_misses), (0, 2))

    def test_waived_full_record_advances_to_next_pending_mismatch(self) -> None:
        cases = tuple(
            SrQualificationCase(
                identifier, 0x00100000 + identifier * 4, identifier, 2,
                TemplateInstance(
                    "A32", bytes.fromhex("d000c0e1"), None,
                    {"isa": "A32", "base_mnemonic": "ldrd"}, "fixture.so",
                ),
                {"isa": "A32", "base_mnemonic": "ldrd"}, 1, 0,
            )
            for identifier in (1, 2)
        )
        digest = SrOracleBatchResult(
            SR_ORACLE_OK, 1, 6, 0,
            tuple(SrOracleInstanceResult(c.instance_id, 0, 2, 0, bytes(32)) for c in cases),
            (),
        )
        pending = SrQualificationRun(
            {"forms": [{"instances": [
                {"instance_id": 1, "status": "needs_full_observations"},
                {"instance_id": 2, "status": "needs_full_observations"},
            ]}]}, (), {"needs_full_observations": 2}, 1.0,
        )
        waived = SrQualificationRun({"forms": []}, (), {"waived": 1}, 1.0)
        stopped = SrQualificationRun({"forms": []}, (), {"mismatch": 1}, 1.0)
        final = SrQualificationRun({"forms": []}, (), {"waived": 1, "mismatch": 1}, 1.0)

        class Client:
            def __init__(self) -> None:
                self.calls = []

            def execute(self, selected, pages, *, full_observations, run_label):
                ids = tuple(c.instance_id for c in selected)
                self.calls.append((ids, full_observations))
                if not full_observations:
                    return digest, False, 1.0
                identifier = ids[0]
                return SrOracleBatchResult(
                    SR_ORACLE_OK, 1, 3, 0,
                    (SrOracleInstanceResult(identifier, 0, 2, 0, bytes(32)),),
                    tuple(SrOracleObservation(identifier, i, _observation()) for i in range(2)),
                ), False, 1.0

        client = Client()
        with patch(
            "armport.sr_qualify.qualify_oracle_result",
            side_effect=(pending, waived, stopped, final),
        ):
            execution = qualify_with_oracle_client(
                client, cases, registry=TemplateRegistry(), vector_generator=object(),
                target_executor=object(), pages=(), run_label="canary",
                waivers={1: "misaligned_multi_register"},
            )
        self.assertEqual(
            client.calls,
            [((1, 2), False), ((1,), True), ((2,), True)],
        )
        self.assertEqual((execution.cache_hits, execution.cache_misses), (0, 3))

    def test_oracle_binding_requires_every_vector_replay(self) -> None:
        instance = TemplateInstance(
            "A32", bytes.fromhex("0000a0e1"), None,
            {"isa": "A32", "base_mnemonic": "nop"}, "fixture.so",
        )
        case = SrQualificationCase(
            instance_id=1,
            guest_pc=0x00100000,
            vector_seed=7,
            vector_count=16,
            template_instance=instance,
            form_key=instance.form_key,
            accepted_pc_count=1,
            fallback_pc_count=0,
        )
        complete = SrOracleBatchResult(
            status=SR_ORACLE_OK,
            elapsed_nanoseconds=1,
            vector_runs=32,
            failure_instance_id=0,
            instances=(SrOracleInstanceResult(1, 0, 16, 0, bytes(32)),),
            observations=(),
        )
        sr_qualify._validate_oracle_binding((case,), complete, require_full=False)
        with self.assertRaisesRegex(InputError, "nondeterminism runs are incomplete"):
            sr_qualify._validate_oracle_binding(
                (case,), replace(complete, vector_runs=17), require_full=False
            )

    def test_oracle_job_uses_one_blocking_wait(self) -> None:
        class Client(SrOracleHttpClient):
            def __init__(self) -> None:
                self.capabilities = {
                    "provider_identity": "worker",
                    "capability_identity": "revision-2",
                    "worker_session_generation": 1,
                }
                self.calls: list[tuple[str, str]] = []
                self.request_identity = ""

            def _request(self, method, path, value=None, *, timeout=20.0, connect_timeout=3.0):
                self.calls.append((method, path))
                if method == "POST" and path == "/v1/artifacts":
                    return {}
                if method == "POST" and path == "/v1/sr-oracle/jobs":
                    self.request_identity = value["request_identity"]
                    return {
                        "job_id": "oracle-1-00000001",
                        "request_identity": self.request_identity,
                    }
                if path.endswith("/wait"):
                    return {
                        "status": "completed", "job_id": "oracle-1-00000001",
                        "request_identity": self.request_identity,
                        "output_hex": "0102", "output_bytes": 2,
                    }
                raise AssertionError((method, path))

        client = Client()
        output = client._submit(b"batch", "test-run", "cache-key")
        self.assertEqual(output, b"\x01\x02")
        self.assertEqual(sum(path.endswith("/wait") for _, path in client.calls), 1)
        self.assertFalse(any(method == "GET" and "/jobs/" in path for method, path in client.calls))

    def test_oracle_transport_waits_for_guard_and_preserves_request(self) -> None:
        client = object.__new__(SrOracleHttpClient)
        clock = [0.0]
        sleeps = []
        value = {"timeout_ms": 305000}

        def sleep(seconds):
            sleeps.append(seconds)
            clock[0] += seconds

        with patch.object(sr_qualify.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(sr_qualify.time, "sleep", side_effect=sleep), \
                patch.object(client, "_request", side_effect=[
                    sr_qualify._SrOracleTransportError("disconnected") for _ in range(5)
                ] + [{"status": "completed"}]) as request:
            result = client._request_idempotent("POST", "/jobs/retained/wait", value, timeout=315)
        self.assertEqual(result, {"status": "completed"})
        self.assertEqual(sleeps, [1, 2, 4, 5, 5])
        self.assertEqual(request.call_count, 6)
        for call in request.call_args_list:
            self.assertEqual(call.args, ("POST", "/jobs/retained/wait", value))
            self.assertIs(call.args[2], value)
            self.assertEqual(call.kwargs["timeout"], 315)
            self.assertGreater(call.kwargs["connect_timeout"], 0)
            self.assertLessEqual(call.kwargs["connect_timeout"], 3)

    def test_oracle_transport_recovery_expires_without_busy_retry(self) -> None:
        client = object.__new__(SrOracleHttpClient)
        clock = [0.0]
        sleeps = []

        def sleep(seconds):
            sleeps.append(seconds)
            clock[0] += seconds

        with patch.object(sr_qualify.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(sr_qualify.time, "sleep", side_effect=sleep), \
                patch.object(client, "_request", side_effect=
                    sr_qualify._SrOracleTransportError("disconnected")) as request:
            with self.assertRaisesRegex(sr_qualify._SrOracleTransportError, "disconnected"):
                client._request_idempotent("GET", "/capabilities")
        self.assertEqual(clock[0], sr_qualify.SR_ORACLE_TRANSPORT_RECOVERY_SECONDS)
        self.assertLess(request.call_count, 65)
        self.assertTrue(all(0 < seconds <= 5 for seconds in sleeps))

    def test_oracle_job_wait_does_not_retry_protocol_failure(self) -> None:
        class Client(SrOracleHttpClient):
            def __init__(self) -> None:
                self.capabilities = {
                    "provider_identity": "worker",
                    "capability_identity": "revision-2",
                    "worker_session_generation": 1,
                }
                self.wait_calls = 0
                self.request_identity = ""

            def _request(self, method, path, value=None, *, timeout=20.0, connect_timeout=3.0):
                if method == "POST" and path == "/v1/artifacts":
                    return {}
                if method == "POST" and path == "/v1/sr-oracle/jobs":
                    self.request_identity = value["request_identity"]
                    return {
                        "job_id": "oracle-1-00000001",
                        "request_identity": self.request_identity,
                    }
                self.wait_calls += 1
                raise InputError("protocol failure")

        client = Client()
        with self.assertRaisesRegex(InputError, "protocol failure"):
            client._submit(b"batch", "test-run", "cache-key")
        self.assertEqual(client.wait_calls, 1)

    def test_oracle_child_failure_keeps_bounded_signal_diagnostic(self) -> None:
        client = object.__new__(SrOracleHttpClient)
        client.capabilities = {
            "provider_identity": "worker", "capability_identity": "revision-2",
            "worker_session_generation": 1,
        }
        identity = None

        def request(method, path, value=None, **kwargs):
            nonlocal identity
            if path == "/v1/artifacts":
                return {}
            if path == "/v1/sr-oracle/jobs":
                identity = value["request_identity"]
                return {"job_id": "oracle-1-00000001", "request_identity": identity}
            return {
                "status": "failed", "job_id": "oracle-1-00000001",
                "request_identity": identity, "reason_code": "WORKER_EXECUTION_FAILURE",
                "short_label": "oracle child signal=11",
            }

        with patch.object(client, "_request_idempotent", side_effect=request) as requests:
            with self.assertRaisesRegex(InputError, r"WORKER_EXECUTION_FAILURE \(oracle child signal=11\)"):
                client._submit(b"batch", "source-diagnostic", "unused")
        self.assertEqual(requests.call_count, 3)

    def test_oracle_job_recovers_lost_blocking_wait_response_by_identity(self) -> None:
        class Client(SrOracleHttpClient):
            def __init__(self) -> None:
                self.capabilities = {
                    "provider_identity": "worker",
                    "capability_identity": "revision-2",
                    "worker_session_generation": 1,
                }
                self.wait_calls = 0
                self.request_identity = ""

            def _request(self, method, path, value=None, *, timeout=20.0, connect_timeout=3.0):
                if path == "/v1/artifacts":
                    return {}
                if path == "/v1/sr-oracle/jobs":
                    self.request_identity = value["request_identity"]
                    return {
                        "job_id": "oracle-1-00000001",
                        "request_identity": self.request_identity,
                    }
                self.wait_calls += 1
                if self.wait_calls == 1:
                    raise sr_qualify._SrOracleTransportError("lost response")
                return {
                    "status": "completed", "job_id": "oracle-1-00000001",
                    "request_identity": self.request_identity,
                    "output_hex": "0102", "output_bytes": 2,
                }

        client = Client()
        self.assertEqual(client._submit(b"batch", "test-run", "cache-key"), b"\x01\x02")
        self.assertEqual(client.wait_calls, 2)

    def test_oracle_job_recovers_lost_submission_response_by_identity(self) -> None:
        class Client(SrOracleHttpClient):
            def __init__(self) -> None:
                self.capabilities = {
                    "provider_identity": "worker",
                    "capability_identity": "revision-2",
                    "worker_session_generation": 1,
                }
                self.submit_calls = 0
                self.request_identity = ""

            def _request(self, method, path, value=None, *, timeout=20.0, connect_timeout=3.0):
                if path == "/v1/artifacts":
                    return {}
                if path == "/v1/sr-oracle/jobs":
                    self.submit_calls += 1
                    self.request_identity = value["request_identity"]
                    if self.submit_calls == 1:
                        raise sr_qualify._SrOracleTransportError("lost response")
                    return {
                        "job_id": "oracle-1-00000001",
                        "request_identity": self.request_identity,
                    }
                return {
                    "status": "completed", "job_id": "oracle-1-00000001",
                    "request_identity": self.request_identity,
                    "output_hex": "0102", "output_bytes": 2,
                }

        client = Client()
        self.assertEqual(client._submit(b"batch", "test-run", "cache-key"), b"\x01\x02")
        self.assertEqual(client.submit_calls, 2)

    def test_oracle_job_rejects_cross_session_submission_response(self) -> None:
        class Client(SrOracleHttpClient):
            def __init__(self) -> None:
                self.capabilities = {
                    "provider_identity": "worker",
                    "capability_identity": "revision-2",
                    "worker_session_generation": 1,
                }

            def _request(self, method, path, value=None, *, timeout=20.0, connect_timeout=3.0):
                if method == "POST" and path == "/v1/artifacts":
                    return {}
                if method == "POST" and path == "/v1/sr-oracle/jobs":
                    return {
                        "job_id": "oracle-2-00000001",
                        "request_identity": "wrong-session-request",
                    }
                raise AssertionError((method, path))

        with self.assertRaisesRegex(InputError, "submission binding is invalid"):
            Client()._submit(b"batch", "test-run", "cache-key")

    def test_qualify_pilot_cli_is_explicit_about_cache_and_output(self) -> None:
        arguments = build_parser().parse_args([
            "sr", "qualify-pilot", "--endpoint", "http://device:49321",
            "--census", "instances.jsonl.gz", "--cache", "cache", "-o", "run",
        ])
        self.assertEqual((arguments.command, arguments.sr_command), ("sr", "qualify-pilot"))
        self.assertEqual(arguments.cache, Path("cache"))

    def test_comparator_covers_state_control_memory_and_fault(self) -> None:
        baseline = _observation(memory_delta=((0x28000000, 0xA5),))
        self.assertEqual(compare_observations(baseline, baseline), ())
        changed = replace(
            baseline,
            core=baseline.core[:-1] + (0x14002000,),
            fpscr=baseline.fpscr | 1,
            memory_delta=((0x28000000, 0x5A),),
            outcome=3,
            signal_number=11,
            fault_guest_address=0,
        )
        fields = {item.field for item in compare_observations(baseline, changed)}
        self.assertTrue({"r0-r15", "fpscr", "memory_delta", "control_outcome",
                         "fault_kind", "fault_address"} <= fields)

    def test_nonfault_signal_scaffolding_is_not_architectural(self) -> None:
        reference = _observation(signal_number=4, fault_guest_address=0x14001004)
        target = _observation(signal_number=0, fault_guest_address=0xFFFFFFFF)
        self.assertEqual(compare_observations(reference, target), ())

    def test_identity_template_qualifies_and_ledger_is_deterministic(self) -> None:
        instance = TemplateInstance(
            "A32", bytes.fromhex("0000a0e1"), None,
            {"isa": "A32", "base_mnemonic": "nop"}, "fixture.so",
        )
        case = SrQualificationCase(
            instance_id=1,
            guest_pc=0x00100000,
            vector_seed=7,
            vector_count=16,
            template_instance=instance,
            form_key=instance.form_key,
            accepted_pc_count=3,
            fallback_pc_count=0,
        )
        registry = TemplateRegistry()
        registry.register("nop", emit_identity)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            vectors = NativeVectorGenerator(
                build_native_vector_generator(root / "vectors.so")
            )
            executor = NativeTargetExecutor(build_native_executor(root / "exec.so"))
            states = vectors.generate(case.vector_instance(), case.vector_seed, 0, 16)
            host = executor.execute(
                assemble_template(emit_identity(instance, TemplateContext.create(1))),
                states,
                guest_pc=case.guest_pc,
                guest_instruction_size=4,
            )
            digest = observation_digest(1, host)
            oracle = SrOracleBatchResult(
                status=SR_ORACLE_OK,
                elapsed_nanoseconds=1,
                vector_runs=32,
                failure_instance_id=0,
                instances=(SrOracleInstanceResult(1, 0, 16, 0, digest),),
                observations=tuple(
                    SrOracleObservation(1, index, observation)
                    for index, observation in enumerate(host)
                ),
            )
            first = qualify_oracle_result(
                (case,), oracle, registry=registry, vector_generator=vectors,
                target_executor=executor, pages=(),
            )
            second = qualify_oracle_result(
                (case,), oracle, registry=registry, vector_generator=vectors,
                target_executor=executor, pages=(),
            )
            class CachedSource:
                def execute(self, *args, **kwargs):
                    return oracle, True, 0.0
            # A reference-cache hit must never cache target qualification.
            # Execute an actually changed native template against identical
            # source bytes, vectors and cached source observations.
            changed_registry=TemplateRegistry()
            changed_registry.register('nop',lambda i,c: replace(
                emit_identity(i,c),lines=('add w0, w0, #1',)))
            changed=qualify_with_oracle_client(CachedSource(),(case,),
                registry=changed_registry,vector_generator=vectors,
                target_executor=executor,pages=(),run_label='changed-target-cached-source')
        self.assertEqual(first.ledger, second.ledger)
        self.assertEqual(first.status_counts, {"qualified": 1})
        self.assertEqual(first.ledger["summary"]["exact_pc"]["accepted_numerator"], 3)
        self.assertEqual(changed.cache_hits,1)
        self.assertEqual(changed.run.status_counts,{'mismatch':1})
        self.assertEqual(changed.run.ledger['summary']['exact_pc']['accepted_numerator'],0)


if __name__ == "__main__":
    unittest.main()
