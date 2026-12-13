from __future__ import annotations

import tempfile
import hashlib
import threading
import struct
import unittest
from pathlib import Path
from unittest.mock import patch

from armport.errors import InputError
from armport.io import stable_digest

from armport.sr_target_exec import SrObservation
from armport.sr_verify_fn import (
    SR_FUNCTION_INTERCEPT_FUNCTION,
    SR_FUNCTION_INTERCEPT_SENTINEL,
    SR_FUNCTION_GUARD_CONTENT,
    SR_FUNCTION_PAGE_EXECUTE,
    SR_FUNCTION_PAGE_READ,
    SrFunctionBatch,
    SrFunctionBatchResult,
    SrFunctionHttpClient,
    SrFunctionTransportError,
    SrFunctionCandidate,
    SrFunctionEvent,
    SrFunctionIntercept,
    SrFunctionPage,
    SrFunctionVectorResult,
    add_target_fault_guards,
    admit_s_tier_candidates,
    compare_function_results,
    encode_function_batch,
    function_evidence_record,
    pilot_promotion_report,
    prerequisite_report,
    publish_d_tier,
    select_stratified_pilot,
    update_function_batch_coordinates,
    validate_function_plan,
    measure_function_campaign_exact_pc_gate,
)
import armport.sr_verify_fn as fn_module
from armport.sr_b3 import RETURN_SENTINEL, build_real_batch


def observation(
    *, r0: int = 1, outcome: int = 6,
    fault_guest_address: int = 0xFFFFFFFF,
) -> SrObservation:
    return SrObservation(
        core=(r0,) + (0,) * 15,
        nzcv=0,
        fpscr=0x60000000,
        q_flag=0,
        ge_bits=0,
        vectors=bytes(256),
        outcome=outcome,
        signal_number=0,
        trap_code=0,
        instance_id=1,
        fault_guest_address=fault_guest_address,
        guest_pc=0x14001004,
    )


class SrFunctionVerificationTests(unittest.TestCase):
    def test_result_acknowledgments_overlap_useful_work_with_bounded_leases(self):
        from armport.sr_verify_fn import ResultAcknowledgements
        release, entered, third_submitted = (threading.Event() for _ in range(3))
        observed = []
        def acknowledge(job, binding):
            observed.append((job, binding))
            entered.set()
            if not release.wait(3):
                raise RuntimeError('test acknowledgment timeout')
        acknowledger = ResultAcknowledgements(acknowledge, 2)
        thread = None
        try:
            acknowledger.submit('first', {'nonce': 'one'})
            self.assertTrue(entered.wait(2))
            acknowledger.submit('second', {'nonce': 'two'})
            self.assertEqual(acknowledger.snapshot()['pending'], 2)
            def submit_third():
                acknowledger.submit('third', {'nonce': 'three'})
                third_submitted.set()
            thread = threading.Thread(target=submit_third)
            thread.start()
            self.assertFalse(third_submitted.wait(0.05))
            release.set()
            self.assertTrue(third_submitted.wait(2))
        finally:
            release.set()
            if thread is not None:
                thread.join(3)
            acknowledger.drain()
        self.assertEqual(acknowledger.snapshot(), dict(pending=0, submitted=3,
            completed=3, peak_pending=2, failed=0))
        self.assertCountEqual(observed, [('first', {'nonce': 'one'}),
            ('second', {'nonce': 'two'}), ('third', {'nonce': 'three'})])

    def test_result_acknowledgment_errors_survive_drain_and_prevent_more_submissions(self):
        from armport.sr_verify_fn import ResultAcknowledgements
        def reject(job, binding):
            raise InputError('recovery binding rejected')
        acknowledger = ResultAcknowledgements(reject, 1)
        acknowledger.submit('first', {})
        with self.assertRaisesRegex(InputError, 'recovery binding rejected'):
            acknowledger.drain()
        with self.assertRaisesRegex(InputError, 'recovery binding rejected'):
            acknowledger.submit('later', {})
        self.assertEqual(acknowledger.snapshot()['submitted'], 1)

    def test_resident_artifact_reference_bypasses_reconstruction_without_reusing_execution(self):
        from collections import Counter, OrderedDict
        client = self._binary_transport_client()
        client._resident_artifacts = OrderedDict()
        client._artifact_routes = Counter()
        client.control_timeout_seconds = 3.0
        data = encode_function_batch(self._batch())
        identity = hashlib.sha256(data).hexdigest()
        client._retain_artifact_base(data, identity)
        # Both image allocation permits are occupied; reference-only requests
        # still reach submission. Each carries its own fresh request binding.
        self.assertTrue(client._artifact_upload_slots.acquire(blocking=False))
        self.assertTrue(client._artifact_upload_slots.acquire(blocking=False))
        submissions = []
        with patch.object(client, '_artifact_transfer', side_effect=AssertionError('recomputed resident artifact')), \
                patch.object(client, '_request_recoverable', side_effect=lambda *a, **k: submissions.append(a) or {'job_id':'fresh'}):
            for label in ('fresh-forward', 'fresh-reverse'):
                client._submit_function_artifact(data, identity, dict(run_label=label))
        self.assertEqual(len(submissions), 2)
        self.assertNotEqual(submissions[0][2], submissions[1][2])
        for method, path, body in submissions:
            self.assertEqual((method, path), ('POST', '/v1/sr-function/jobs'))
            self.assertIn(body['run_label'], ('fresh-forward', 'fresh-reverse'))
        self.assertEqual(client._artifact_routes['resident_reference'], 2)
        self.assertFalse(client._artifact_upload_slots.acquire(blocking=False))
        client._artifact_upload_slots.release()
        client._artifact_upload_slots.release()
        for i in range(100):
            client._retain_artifact_base(data, str(i))
        self.assertEqual(len(client._resident_artifacts), 64)
        self.assertNotIn(identity, client._resident_artifacts)

    def test_full_image_submission_skips_empty_envelope_and_preserves_exact_artifact(self):
        from collections import OrderedDict
        client = self._binary_transport_client()
        client.control_timeout_seconds = 3.0
        client._resident_artifacts = OrderedDict()
        data = encode_function_batch(self._batch())
        identity = hashlib.sha256(data).hexdigest()
        binding = dict(run_label='fresh-full-image', artifact_admission_nonce='one-request')
        request = client._request
        submitted = []
        def submit(method, path, value=None, **kwargs):
            if path.endswith('/jobs'):
                submitted.append(value)
                self.assertEqual(client.artifacts[identity], data)
                return dict(job_id='fresh')
            return request(method, path, value, **kwargs)
        with patch.object(client, '_request', side_effect=submit):
            result = client._submit_function_artifact(data, identity, binding)
        self.assertEqual(result, dict(job_id='fresh'))
        self.assertEqual(submitted, [binding])
        self.assertFalse(any(path.endswith('/submissions') for path, _ in client.calls))
        self.assertEqual(sum(path.endswith('/begin') for path, _ in client.calls), 1)

    def test_resident_submission_rejects_unknown_errors_without_reconstruction(self):
        from collections import Counter, OrderedDict
        client = self._binary_transport_client()
        client._resident_artifacts, client._artifact_routes = OrderedDict(), Counter()
        data = encode_function_batch(self._batch())
        identity = hashlib.sha256(data).hexdigest()
        client._retain_artifact_base(data, identity)
        with patch.object(client, '_request_recoverable', side_effect=InputError('unknown rejection')), \
             patch.object(client, '_artifact_transfer', side_effect=AssertionError('retried unknown error')):
            with self.assertRaisesRegex(InputError, 'unknown rejection'):
                client._submit_function_artifact(data, identity, dict(run_label='fresh'))

    def test_noreturn_batches_require_advertised_worker_before_cache_or_upload(self):
        from tools.sr_function_dynamic_boundary_canary import boundary_batch
        client = object.__new__(SrFunctionHttpClient)
        client.cache_read_policy = 'fresh'
        client.capabilities = {}
        for kind in (5, 6):
            raw = encode_function_batch(boundary_batch(0, kind, False, False, True))
            with self.assertRaisesRegex(InputError, 'noreturn boundaries require an updated worker'):
                client.execute(raw, run_label='noreturn-negative')
        client.capabilities = {'function_boundary_profiles': {'noreturn_version': 1},
                               'limits': {'max_batch_bytes': 0, 'max_output_bytes': 0}}
        with self.assertRaisesRegex(InputError, 'batch exceeds worker capability'):
                client.execute(raw, run_label='noreturn-positive-admission')

    def _binary_transport_client(self):
        class Client(SrFunctionHttpClient):
            def __init__(self):
                self.capabilities = {'artifact_upload':{'max_chunk_bytes':1024},
                    'function_transport':{'binary_chunk_version':1,'artifact_copy_version':1}}
                self._artifact_upload_slots = threading.BoundedSemaphore(2)
                self._campaign_stopped = threading.Event()
                self._artifact_base_lock = threading.Lock()
                self._artifact_base = None
                self.artifacts, self.uploads, self.calls = {}, {}, []
                self.lose_copy = None
                self.evict_base = False
                self.invalid_copy = False

            def _request(self, method, path, value=None, **kwargs):
                self.calls.append((path,len(value) if isinstance(value,bytes) else 0))
                if path.endswith('/begin'):
                    identity = value['identity']
                    data = self.artifacts.get(identity)
                    if data is not None:
                        return dict(state='complete',next_offset=len(data),size_bytes=len(data))
                    data = self.uploads.setdefault(identity,bytearray())
                    return dict(state='uploading',next_offset=len(data),size_bytes=value['size_bytes'])
                if path.endswith('/copy'):
                    magic,digest,base_digest,base_offset,prefix_size,size = fn_module._ARTIFACT_COPY.unpack_from(value)
                    identity,base_identity = digest.hex(),base_digest.hex()
                    if self.evict_base:
                        self.artifacts.pop(base_identity,None)
                    if base_identity not in self.artifacts:
                        raise fn_module.SrFunctionArtifactBaseUnavailable('missing base')
                    if self.lose_copy == 'before':
                        self.lose_copy = None
                        raise SrFunctionTransportError('lost before commit')
                    data = value[84:] + self.artifacts[base_identity][base_offset:]
                    if magic != b'SRCOPY1\0' or len(value)-84 != prefix_size or len(data) != size:
                        raise InputError('bad copy framing')
                    if hashlib.sha256(data).digest() != digest:
                        raise InputError('bad copy identity')
                    self.artifacts[identity] = data
                    if self.lose_copy == 'after':
                        self.lose_copy = None
                        raise SrFunctionTransportError('lost after commit')
                    return dict(state='complete',next_offset=size if not self.invalid_copy else 3,size_bytes=size)
                if path.endswith('/chunk-binary'):
                    magic,digest,offset,size = fn_module._BINARY_CHUNK.unpack_from(value)
                    identity,content = digest.hex(),value[48:]
                    if magic != b'SRCHNK1\0' or len(content) != size:
                        raise InputError('bad chunk framing')
                elif path.endswith('/chunk'):
                    identity,offset,content = value['identity'],value['offset'],bytes.fromhex(value['content_hex'])
                else:
                    raise AssertionError(path)
                data = self.uploads[identity]
                if offset != len(data):
                    raise InputError('bad chunk offset')
                data.extend(content)
                # Header binds exact complete artifact size, including fallback.
                size = fn_module._INPUT_HEADER.unpack_from(data)[3]
                if len(data) == size:
                    if hashlib.sha256(data).hexdigest() != identity:
                        raise InputError('bad artifact identity')
                    self.artifacts[identity] = bytes(data)
                return dict(state='complete' if len(data)==size else 'uploading',next_offset=len(data),size_bytes=size)
        return Client()

    def test_binary_upload_and_copy_reconstruct_exact_bytes_without_cache_identity_changes(self):
        first = encode_function_batch(self._batch())
        second = encode_function_batch(fn_module.replace(self._batch(),vector_seed=99))
        client = self._binary_transport_client()
        for data in (first,second):
            client._upload_artifact(data,hashlib.sha256(data).hexdigest(),None)
            self.assertEqual(client.artifacts[hashlib.sha256(data).hexdigest()],data)
        copies = [size for path,size in client.calls if path.endswith('/copy')]
        self.assertEqual(len(copies),1)
        self.assertLess(copies[0],len(second)//10)

    def test_two_upload_slots_allow_eight_concurrent_device_waits(self):
        from concurrent.futures import ThreadPoolExecutor
        import time

        class WaitReached(Exception):
            pass

        data = encode_function_batch(self._batch())
        waits = threading.Barrier(8, timeout=5)
        upload_pair = threading.Barrier(2, timeout=5)
        lock = threading.Lock()
        active_uploads = peak_uploads = 0

        def upload(*args, **kwargs):
            nonlocal active_uploads, peak_uploads
            with lock:
                active_uploads += 1
                peak_uploads = max(peak_uploads, active_uploads)
            try:
                upload_pair.wait()
                time.sleep(0.002)
            finally:
                with lock:
                    active_uploads -= 1

        def submission(method, path, body, **kwargs):
            self.assertEqual(path, '/v1/sr-function/jobs')
            return dict(request_identity=body['request_identity'], job_id=body['run_label'])

        def wait(*args, **kwargs):
            waits.wait()  # Holding an upload permit here would strand six peers.
            raise WaitReached()

        with tempfile.TemporaryDirectory() as raw:
            client = object.__new__(SrFunctionHttpClient)
            client.cache_dir = Path(raw)
            client.cache_read_policy = 'fresh'
            client.capabilities = dict(provider_identity='fixture', capability_identity='fixture',
                worker_session_generation=1, limits=dict(max_batch_bytes=len(data),
                    max_output_bytes=fn_module.SR_FUNCTION_MAX_OUTPUT_BYTES,
                    max_wall_time_ms=300000))
            client._artifact_upload_slots = threading.BoundedSemaphore(2)
            client._campaign_stopped = threading.Event()
            with patch.object(client, '_upload_artifact_admitted', side_effect=upload), \
                    patch.object(client, '_request_recoverable', side_effect=submission), \
                    patch.object(client, '_wait_for_function_job', side_effect=wait), \
                    ThreadPoolExecutor(max_workers=8) as executor:
                futures = [executor.submit(client.execute, data, run_label=f'parallel-{i}')
                           for i in range(8)]
                for future in futures:
                    with self.assertRaises(WaitReached):
                        future.result(timeout=10)
            self.assertEqual(list(client.cache_dir.rglob('*')), [])
        self.assertEqual(peak_uploads, 2)

    def test_copy_recovery_before_and_after_commit_uses_original_begin_contract(self):
        for loss in ('before','after'):
            with self.subTest(loss=loss):
                client = self._binary_transport_client()
                first = encode_function_batch(self._batch())
                second = encode_function_batch(fn_module.replace(self._batch(),vector_seed=100))
                client._upload_artifact(first,hashlib.sha256(first).hexdigest(),None)
                client.lose_copy = loss
                with patch.object(client,'_transport_recovery'):
                    client._upload_artifact(second,hashlib.sha256(second).hexdigest(),None)
                self.assertEqual(client.artifacts[hashlib.sha256(second).hexdigest()],second)
                self.assertEqual(sum(p.endswith('/copy') for p,_ in client.calls),2 if loss=='before' else 1)

    def test_evicted_base_and_changed_image_content_fall_back_to_exact_binary_upload(self):
        first = encode_function_batch(self._batch())
        for kind in ('evicted','changed'):
            with self.subTest(kind=kind):
                client = self._binary_transport_client()
                client._upload_artifact(first,hashlib.sha256(first).hexdigest(),None)
                client.calls.clear()
                second = bytearray(encode_function_batch(fn_module.replace(self._batch(),vector_seed=101)))
                if kind=='changed':second[-1] ^= 1
                else:client.evict_base = True
                data = bytes(second)
                client._upload_artifact(data,hashlib.sha256(data).hexdigest(),None)
                self.assertEqual(client.artifacts[hashlib.sha256(data).hexdigest()],data)
                self.assertTrue(any(p.endswith('/chunk-binary') for p,_ in client.calls))
                self.assertEqual(sum(p.endswith('/copy') for p,_ in client.calls),int(kind=='evicted'))

    def test_copy_binding_error_is_not_retried_or_downgraded(self):
        client = self._binary_transport_client()
        first = encode_function_batch(self._batch())
        second = encode_function_batch(fn_module.replace(self._batch(),vector_seed=102))
        client._upload_artifact(first,hashlib.sha256(first).hexdigest(),None)
        client.calls.clear();client.invalid_copy = True
        with self.assertRaisesRegex(InputError,'copied artifact binding differs'):
            client._upload_artifact(second,hashlib.sha256(second).hexdigest(),None)
        self.assertEqual(sum(p.endswith('/copy') for p,_ in client.calls),1)
        self.assertFalse(any(p.endswith('/chunk-binary') for p,_ in client.calls))

    def _batch(self) -> SrFunctionBatch:
        return SrFunctionBatch(
            function_id=1,
            function_entry=0x14001000,
            function_low=0x14001000,
            function_high=0x14002000,
            return_sentinel=0x10000,
            vector_seed=7,
            first_vector_index=0,
            vector_count=16,
            pages=(
                SrFunctionPage(0x10000, bytes(4096), permissions=SR_FUNCTION_PAGE_READ | SR_FUNCTION_PAGE_EXECUTE),
                SrFunctionPage(0x14001000, bytes(4096), permissions=SR_FUNCTION_PAGE_READ | SR_FUNCTION_PAGE_EXECUTE),
                SrFunctionPage(0x18010000, None, size=4096),
                SrFunctionPage(0x28000000, None, size=4096),
            ),
            intercepts=(
                SrFunctionIntercept(0x10000, 1, SR_FUNCTION_INTERCEPT_SENTINEL, 0x10000),
                SrFunctionIntercept(0x14001800, 1, SR_FUNCTION_INTERCEPT_FUNCTION, 0x14001800),
            ),
            call_returns=(0x14001008,),
            stack_low=0x18010000,
            stack_high=0x18011000,
            heap_low=0x28000000,
            heap_high=0x28001000,
        )

    def test_batch_encoding_is_deterministic_and_generated_memory_is_compact(self) -> None:
        batch = self._batch()
        first = encode_function_batch(batch)
        second = encode_function_batch(batch)
        self.assertEqual(first, second)
        self.assertLess(len(first), 3 * 4096)

    def test_batch_encoding_reuses_identical_page_content(self) -> None:
        original = self._batch()
        duplicate = SrFunctionPage(
            0x14002000, original.pages[1].contents,
            permissions=SR_FUNCTION_PAGE_READ | SR_FUNCTION_PAGE_EXECUTE,
        )
        batch = fn_module.replace(
            original,
            pages=tuple(sorted((*original.pages, duplicate), key=lambda item: item.guest_address)),
        )
        encoded = encode_function_batch(batch)
        self.assertLess(len(encoded), len(encode_function_batch(original)) + 4096)
        offsets = tuple(
            fn_module._PAGE.unpack_from(
                encoded,
                fn_module.SR_FUNCTION_INPUT_HEADER_BYTES + index * fn_module._PAGE.size,
            )[3]
            for index in range(len(batch.pages))
        )
        self.assertEqual(offsets[0], offsets[1])
        self.assertEqual(offsets[1], offsets[2])
        self.assertEqual(
            offsets[3:],
            (fn_module.SR_FUNCTION_GENERATED_CONTENT,) * 2,
        )

    def test_encoded_batch_coordinates_update_in_constant_space(self) -> None:
        encoded = bytearray(encode_function_batch(self._batch()))
        body = bytes(encoded[fn_module.SR_FUNCTION_INPUT_HEADER_BYTES:])
        update_function_batch_coordinates(
            encoded, vector_seed=91, first_vector_index=17, vector_count=3,
        )
        header = fn_module._INPUT_HEADER.unpack_from(encoded)
        self.assertEqual((header[12], header[16], header[17]), (3, 91, 17))
        self.assertEqual(
            bytes(encoded[fn_module.SR_FUNCTION_INPUT_HEADER_BYTES:]), body,
        )

    def test_additive_fixture_changes_only_flag_and_old_worker_rejects_before_upload(self) -> None:
        batch = self._batch()
        legacy = encode_function_batch(batch)
        bounded = encode_function_batch(fn_module.replace(batch, input_profile="bounded-object-v1"))
        self.assertEqual(legacy[:16], bounded[:16])
        self.assertEqual(legacy[20:], bounded[20:])
        self.assertEqual(struct.unpack_from('<I', legacy, 16)[0], 0)
        self.assertEqual(struct.unpack_from('<I', bounded, 16)[0], 1)
        with self.assertRaisesRegex(InputError, 'unsupported input profile'):
            fn_module.replace(batch, input_profile="unknown")
        client = self._binary_transport_client()
        client.cache_read_policy = 'fresh'
        with self.assertRaisesRegex(InputError, 'updated worker'):
            client.execute(bounded, run_label="bounded-fixture-test")
        self.assertEqual(client.calls, [])
        unknown = bytearray(bounded)
        struct.pack_into('<I', unknown, 16, 3)
        with self.assertRaisesRegex(InputError, 'unsupported input profile'):
            client.execute(unknown, run_label="unknown-fixture-test")

    def test_source_observation_probes_change_only_the_declared_flags(self):
        batch = self._batch()
        contract = fn_module.SrObservationContract(
            entry_nzcv={batch.function_entry & ~1: 0b1101}, fpscr_mask=0xfffffffe)
        self.assertEqual(fn_module.observation_perturbations(contract, batch.function_entry),
                         ((2, 0), (0, 1), (2, 1)))
        self.assertEqual(fn_module.observation_perturbations(contract, batch.function_entry + 8),
                         ((0, 1),))
        original = encode_function_batch(batch)
        probe = encode_function_batch(fn_module.replace(batch, entry_nzcv_xor=2, entry_fpscr_xor=1))
        self.assertEqual(original[:120], probe[:120])
        self.assertEqual(original[128:], probe[128:])
        self.assertEqual(struct.unpack_from("<II", probe, 120), (2, 1))
        with self.assertRaisesRegex(InputError, "invalid entry observation perturbation"):
            fn_module.replace(batch, entry_fpscr_xor=1 << 22)
        client = self._binary_transport_client()
        client.cache_read_policy = "fresh"
        with self.assertRaisesRegex(InputError, "observation canary requires an updated worker"):
            client.execute(probe, run_label="observation-probe")
        self.assertEqual(client.calls, [])

    def test_bounded_stack_argument_fixture_requires_its_advertised_capability(self):
        from dataclasses import replace
        original = encode_function_batch(replace(self._batch(),input_profile='bounded-object-v1'))
        raw = encode_function_batch(replace(self._batch(),input_profile='bounded-arguments-v1'))
        self.assertEqual(raw[:16],original[:16])
        self.assertEqual(raw[20:],original[20:])
        self.assertEqual(struct.unpack_from('<I',raw,16)[0],2)
        client = self._binary_transport_client();client.cache_read_policy='fresh'
        client.capabilities['function_input_profiles'] = {'bounded_object_version':1}
        with patch.object(client,'_upload_artifact') as upload:
            with self.assertRaisesRegex(InputError,'bounded stack arguments require an updated worker'):
                client.execute(raw,run_label='bounded-arguments-negative')
            upload.assert_not_called()


    def test_target_faults_add_general_arm32_host_escape_guards(self) -> None:
        batch = fn_module.replace(self._batch(), vector_count=3)
        discovery = SrFunctionBatchResult(
            status=0,
            elapsed_nanoseconds=1,
            vector_runs=3,
            failure_vector_index=0,
            results=(
                SrFunctionVectorResult(
                    0, 0, (), observation(
                        outcome=3, fault_guest_address=0xE9DB_C7B0,
                    ),
                ),
                # Sparse source reservation requires a guard even when the
                # undeclared page is inside a normal guest-image range.
                SrFunctionVectorResult(
                    1, 0, (), observation(
                        outcome=3, fault_guest_address=0x0020_0120,
                    ),
                ),
                # An address in a declared page also needs no guard.
                SrFunctionVectorResult(
                    2, 0, (), observation(
                        outcome=3, fault_guest_address=0x1801_0020,
                    ),
                ),
            ),
        )
        guarded = add_target_fault_guards(batch, discovery)
        added = tuple(page for page in guarded.pages if page.guard)
        self.assertEqual(
            tuple((page.guest_address, page.byte_count, page.permissions) for page in added),
            ((0x0020_0000, 4096, 0), (0xE9DB_C000, 4096, 0)),
        )
        encoded = encode_function_batch(guarded)
        record_index = guarded.pages.index(added[0])
        record = fn_module._PAGE.unpack_from(
            encoded,
            fn_module.SR_FUNCTION_INPUT_HEADER_BYTES +
            record_index * fn_module.SR_FUNCTION_PAGE_BYTES,
        )
        self.assertEqual(record[3], SR_FUNCTION_GUARD_CONTENT)

        with self.assertRaisesRegex(Exception, "guard must be inaccessible"):
            SrFunctionPage(
                0xE000_0000, None, size=4096,
                permissions=SR_FUNCTION_PAGE_READ, guard=True,
            )

    def test_batch_rejects_missing_sentinel_and_page_overlap(self) -> None:
        with self.assertRaisesRegex(Exception, "overlap"):
            SrFunctionBatch(
                function_id=1, function_entry=0x14001000,
                function_low=0x14001000, function_high=0x14002000,
                return_sentinel=0x10000, vector_seed=1,
                first_vector_index=0, vector_count=1,
                pages=(
                    SrFunctionPage(0x18010000, None, size=4096),
                    SrFunctionPage(0x18010000, None, size=4096),
                ),
                intercepts=(), call_returns=(),
                stack_low=0x18010000, stack_high=0x18011000,
                heap_low=0x28000000, heap_high=0x28001000,
            )

    def test_real_batch_accepts_canonical_arm_and_thumb_isa_labels(self) -> None:
        candidate = SrFunctionCandidate("lib.so", "f", 0x14001000, 1, 4, 1)
        template = self._batch()
        for label, expected in (("A32", 0x14001000), ("arm", 0x14001000),
                                ("T32", 0x14001001), ("thumb", 0x14001001),
                                ("thumb1", 0x14001001), ("thumb2", 0x14001001)):
            batch = build_real_batch(
                candidate,
                {"source_isa": label, "instructions": ()},
                pages=template.pages,
                intercepts=(SrFunctionIntercept(
                    RETURN_SENTINEL, 1, SR_FUNCTION_INTERCEPT_SENTINEL,
                    RETURN_SENTINEL,
                ),),
                vector_seed=1,
            )
            self.assertEqual(batch.function_entry, expected)
        with self.assertRaisesRegex(Exception, "packet ISA"):
            build_real_batch(
                candidate,
                {"source_isa": "unknown", "instructions": ()},
                pages=template.pages,
                intercepts=(SrFunctionIntercept(
                    RETURN_SENTINEL, 1, SR_FUNCTION_INTERCEPT_SENTINEL,
                    RETURN_SENTINEL,
                ),),
                vector_seed=1,
            )

    def test_comparison_reports_event_and_final_state_separately(self) -> None:
        event = SrFunctionEvent(
            vector_index=3,
            event_index=0,
            kind="call",
            target=0x14002000,
            resume_address=0x14001008,
            arguments=(1, 2, 3, 4),
            sp=0x18010FC0,
            nzcv=4,
            stack=bytes(64),
        )
        changed = SrFunctionEvent(
            vector_index=3,
            event_index=0,
            kind="call",
            target=0x14002004,
            resume_address=0x14001008,
            arguments=(1, 2, 3, 4),
            sp=0x18010FC0,
            nzcv=4,
            stack=bytes(64),
        )
        reference = SrFunctionVectorResult(3, 0, (event,), observation())
        target = SrFunctionVectorResult(3, 0, (changed,), observation(r0=2))
        differences = compare_function_results(reference, target)
        self.assertEqual({item.field for item in differences}, {"target", "final.r0-r15"})
        self.assertEqual({item.event_index for item in differences}, {0, None})

    def test_cutoff_output_exposes_only_a_well_formed_event_prefix(self) -> None:
        from armport.sr_verify_fn import (_EVENT, _OUTPUT_HEADER, SR_FUNCTION_ABI_VERSION,
                                          SR_FUNCTION_OUTPUT_MAGIC, parse_function_output)
        def output(status, events, failure=7):
            body = b"".join(_EVENT.pack(vector, index, 1, 0x14002000, 0x14001008, 1, 2, 3, 4,
                                        0x18010FC0, 4, bytes(64), 0, 0) for vector, index in events)
            size = 96 + len(body)
            return _OUTPUT_HEADER.pack(SR_FUNCTION_OUTPUT_MAGIC, SR_FUNCTION_ABI_VERSION, 96, size,
                                       status, 0, len(events), 0, 0, 96, 96, size, failure, 0, 0, 0,
                                       0, *(0,) * 6) + body
        parsed = parse_function_output(output(6, ((7, 0), (7, 1))))
        self.assertEqual((parsed.status, parsed.vector_runs, len(parsed.partial_events)), (6, 0, 2))
        self.assertEqual(parse_function_output(output(6, ())).partial_events, ())
        # Near misses: a prefix with another status, another vector or a gap.
        for status, events in ((0, ((7, 0),)), (7, ((7, 0),)), (6, ((8, 0),)), (6, ((7, 1),))):
            with self.subTest(status=status, events=events), self.assertRaises(InputError):
                parse_function_output(output(status, events))

    def test_cutoff_prefixes_compare_up_to_the_shorter_cutoff(self) -> None:
        from armport.sr_verify_fn import (SrFunctionBatchResult, compare_cutoff_prefixes,
                                          compare_function_batches, cutoff_prefix_length)
        def event(index, target=0x14002000):
            return SrFunctionEvent(vector_index=7, event_index=index, kind="call", target=target,
                                   resume_address=0x14001008, arguments=(1, 2, 3, 4),
                                   sp=0x18010FC0, nzcv=4, stack=bytes(64))
        def cutoff(*events, vector=7):
            return SrFunctionBatchResult(6, 0, 0, vector, (), events)
        long, short = cutoff(event(0), event(1), event(2)), cutoff(event(0), event(1))
        self.assertEqual(compare_cutoff_prefixes(long, short), ())
        self.assertEqual(cutoff_prefix_length(long, short), 2)
        self.assertEqual(compare_function_batches(long, short), 0)
        changed = cutoff(event(0), event(1, target=0x14002004))
        self.assertEqual([(item.event_index, item.field) for item in compare_cutoff_prefixes(long, changed)],
                         [(1, "target")])
        self.assertEqual(compare_function_batches(long, changed), 1)
        # Events past the shorter cutoff are outside the comparable prefix.
        self.assertEqual(compare_cutoff_prefixes(cutoff(event(0), event(1), event(2, target=1)), short), ())
        # A cutoff never matches a completed run or a cutoff of another vector.
        self.assertEqual(compare_function_batches(long, SrFunctionBatchResult(0, 0, 1, 0, ())), 1)
        self.assertEqual(compare_function_batches(long, cutoff(event(0), vector=8)), 1)

    def test_pilot_represents_shape_strata_and_is_deterministic(self) -> None:
        candidates = []
        for index in range(400):
            candidates.append(SrFunctionCandidate(
                library="a" if index % 2 else "b",
                function_id=f"f{index}",
                entry=0x1000 + index * 4,
                exact_pcs=index + 1,
                code_size=(16, 64, 256, 1024, 20000)[index % 5],
                basic_blocks=1 + index % 20,
                has_switch=index % 17 == 0,
                has_fp=index % 19 == 0,
                has_indirect=index % 23 == 0,
                has_exclusive=index % 29 == 0,
                owns_eh=index % 31 == 0,
                has_synthetic_call_loop=index % 37 == 0,
            ))
        first = select_stratified_pilot(candidates)
        second = select_stratified_pilot(tuple(reversed(candidates)))
        self.assertEqual(first, second)
        self.assertEqual(len(first), 300)
        strata = {value for item in first for value in item.strata}
        self.assertTrue({
            "size_tiny", "size_small", "size_medium", "size_large", "size_giant",
            "switch", "fp", "indirect", "exclusive", "eh", "synthetic_call_loop",
        } <= strata)
        self.assertEqual({item.library for item in first}, {"a", "b"})
        promotion = pilot_promotion_report(first, candidates)
        self.assertEqual(promotion["exact_pc"]["denominator"], sum(range(1, 401)))
        self.assertGreater(promotion["exact_pc"]["numerator"], 0)
        self.assertEqual(promotion["functions"], {"selected": 300, "total": 400})

    def test_pilot_small_cohort_keeps_every_shape_and_exact_pc(self):
        candidates = tuple(SrFunctionCandidate(
            library='fixture.so', function_id=f'f{index}', entry=0x1000+4*index,
            exact_pcs=1, code_size=4, basic_blocks=1, has_fp=index == 1,
            has_indirect=index == 2, exact_pc_values=(0x1000+4*index,),
        ) for index in range(3))
        selected = select_stratified_pilot(candidates)
        self.assertEqual(selected, candidates)
        self.assertEqual(selected, select_stratified_pilot(tuple(reversed(candidates))))
        self.assertEqual(pilot_promotion_report(selected, candidates)['exact_pc'],
                         dict(numerator=3, denominator=3, ratio=1.0))
        for invalid in (0, -1, True, 1.5):
            with self.subTest(count=invalid), self.assertRaises(InputError):
                select_stratified_pilot(candidates, count=invalid)
        with self.assertRaises(InputError):
            select_stratified_pilot(())
        with self.assertRaisesRegex(InputError, 'duplicate candidate'):
            select_stratified_pilot(candidates + candidates[:1])

    def test_synthetic_call_loop_shape_uses_source_proofs_and_local_back_edges(self):
        from armport.sr_verify_fn import synthetic_call_in_loop
        for kind in ('a32_mov_lr_pc_branch_call', 'a32_mov_lr_pc_indirect_load_call'):
            packet = dict(extraction_evidence=dict(direct_call_idioms=[
                dict(kind=kind, branch_instruction_offset=20)]), instructions=[
                dict(offset=32, mnemonic='bne', operands=[dict(type='target', label='.Lsrc_0008')])])
            self.assertTrue(synthetic_call_in_loop(packet))
            # Forward branches and back edges after the call do not cover it.
            for label in ('.Lsrc_0040', '.Lsrc_0018', 'external_symbol'):
                packet['instructions'][0]['operands'][0]['label'] = label
                self.assertFalse(synthetic_call_in_loop(packet))
            packet['instructions'][0]['operands'][0]['label'] = '.Lsrc_0008'
            packet['extraction_evidence']['direct_call_idioms'] = []
            self.assertFalse(synthetic_call_in_loop(packet))

    def test_pilot_exact_pc_weight_uses_union_not_shared_tail_copies(self) -> None:
        first = SrFunctionCandidate(
            "lib.so", "first", 0x1000, 3, 12, 1,
            exact_pc_values=(0x1000, 0x1004, 0x1008),
        )
        second = SrFunctionCandidate(
            "lib.so", "second", 0x1008, 2, 8, 1,
            exact_pc_values=(0x1008, 0x100C),
        )
        report = pilot_promotion_report((first,), (first, second))
        self.assertEqual(report["exact_pc"], {
            "numerator": 3, "denominator": 4, "ratio": 0.75,
        })
        self.assertEqual(report["mapped_pc_copies"], {
            "numerator": 3, "denominator": 5,
        })

    def test_pilot_rejects_partial_exact_pc_sets(self) -> None:
        exact = SrFunctionCandidate(
            "lib.so", "exact", 0x1000, 1, 4, 1,
            exact_pc_values=(0x1000,),
        )
        missing = SrFunctionCandidate("lib.so", "missing", 0x1004, 1, 4, 1)
        with self.assertRaisesRegex(Exception, "sets are incomplete"):
            pilot_promotion_report((exact,), (exact, missing))

    def test_s_tier_admission_binds_complete_candidate_record(self) -> None:
        candidate = SrFunctionCandidate(
            "lib.so", "f", 0x1000, 2, 8, 1,
            exact_pc_values=(0x1000, 0x1004),
        )
        record = {
            "library": "lib.so", "function_id": "f", "entry": 0x1000,
            "exact_pcs": 2, "structural_status": "PASS",
            "byte_identity_status": "PASS",
        }
        self.assertEqual(admit_s_tier_candidates((candidate,), (record,)), (candidate,))
        with self.assertRaisesRegex(Exception, "binding differs"):
            admit_s_tier_candidates((candidate,), ({**record, "exact_pcs": 1},))

    def test_d_tier_requires_comparison_and_coverage_contract(self) -> None:
        candidate = SrFunctionCandidate("lib.so", "f", 0x1000, 9, 32, 10)
        admitted = function_evidence_record(
            candidate,
            vectors=64,
            compared_vectors=64,
            covered_blocks=8,
            total_blocks=10,
            differences=(),
            uncovered_blocks=(0x1010, 0x1020),
        )
        rejected = function_evidence_record(
            candidate,
            vectors=64,
            compared_vectors=63,
            covered_blocks=10,
            total_blocks=10,
            differences=(),
        )
        self.assertEqual(admitted["decision"], "PASS")
        self.assertEqual(admitted["reason"], "passed_with_explicit_uncovered_blocks")
        self.assertEqual(rejected["decision"], "FAIL")
        with tempfile.TemporaryDirectory() as temporary:
            summary = publish_d_tier((admitted,), Path(temporary) / "pass")
            self.assertEqual((summary["functions"], summary["exact_pcs"]), (1, 9))
            with self.assertRaisesRegex(Exception, "every predeclared"):
                publish_d_tier((rejected,), Path(temporary) / "fail")

    def test_prerequisite_report_names_categories_without_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            present = root / "s-tier"
            present.write_text("x")
            report = prerequisite_report(
                s_tier=present,
                f_tier=root / "f-tier",
                images=(root / "one.srimg", root / "two.srimg"),
                boundary_objects=root / "boundary",
                target_runner=root / "target",
            )
        self.assertEqual(report["decision"], "BLOCKED")
        self.assertEqual(report["present_inputs"], 1)
        self.assertNotIn("hash", str(report).lower())

    def test_upload_recovers_lost_response_before_or_after_every_chunk_commit(self) -> None:
        data = b"0123456789ab"
        for failed_offset in (0, 4, 8):
            for committed_before_failure in (False, True):
                with self.subTest(offset=failed_offset, committed=committed_before_failure):
                    class Client(SrFunctionHttpClient):
                        def __init__(self):
                            self.capabilities = {"artifact_upload": {"max_chunk_bytes": 4}}
                            self._artifact_upload_slots = threading.BoundedSemaphore(2)
                            self._campaign_stopped = threading.Event()
                            self.received = bytearray()
                            self.failed = False
                            self.begins = 0

                        def _request(self, method, path, value=None, **kwargs):
                            if path.endswith("/begin"):
                                self.begins += 1
                                return {"state": "complete" if len(self.received) == len(data) else "uploading",
                                        "size_bytes": len(data), "next_offset": len(self.received)}
                            # A completed upload no longer accepts chunks.
                            self.assert_open = len(self.received) < len(data)
                            if not self.assert_open:
                                raise InputError("upload no longer exists")
                            chunk = bytes.fromhex(value["content_hex"])
                            fail = value["offset"] == failed_offset and not self.failed
                            if fail:
                                self.failed = True
                            if not fail or committed_before_failure:
                                if value["offset"] != len(self.received):
                                    raise InputError("duplicate or skipped bytes")
                                self.received.extend(chunk)
                            if fail:
                                raise SrFunctionTransportError("lost response")
                            return {"state": "complete" if len(self.received) == len(data) else "uploading",
                                    "next_offset": len(self.received)}

                    client = Client()
                    with patch.object(client, "_transport_recovery"):
                        client._upload_artifact(data, "opaque-identity", None)
                    self.assertEqual(client.received, data)
                    self.assertEqual(client.begins, 2)

    def test_upload_recovery_rejects_unproved_offsets_and_artifact_binding(self) -> None:
        valid = {"state": "uploading", "size_bytes": 8, "next_offset": 0}
        invalid = ({**valid, "next_offset": 3}, {**valid, "next_offset": True},
                   {**valid, "size_bytes": 7}, {**valid, "state": "complete"})
        for recovered in invalid:
            client = object.__new__(SrFunctionHttpClient)
            client.capabilities = {"artifact_upload": {"max_chunk_bytes": 4}}
            client._artifact_upload_slots = threading.BoundedSemaphore(2)
            client._campaign_stopped = threading.Event()
            with patch.object(client, "_request", side_effect=(valid, SrFunctionTransportError("lost"), recovered)), patch.object(client, "_transport_recovery"):
                with self.assertRaisesRegex(InputError, "recovered upload binding differs"):
                    client._upload_artifact(b"01234567", "identity", None)

    def test_submission_and_wait_recovery_use_identical_requests(self) -> None:
        for path in ("/v1/sr-function/jobs", "/v1/sr-function/jobs/job-1/wait"):
            client = object.__new__(SrFunctionHttpClient)
            body = {"request_identity": "same-request"}
            with patch.object(client, "_request", side_effect=(SrFunctionTransportError("lost"), {"state": "completed"})) as request, patch.object(client, "_transport_recovery"):
                self.assertEqual(client._request_recoverable("POST", path, body), {"state": "completed"})
            self.assertEqual(request.call_args_list[0].args, request.call_args_list[1].args)
            self.assertEqual([call.kwargs['connect_timeout'] for call in request.call_args_list],[3.0,6.0])
            self.assertEqual(request.call_args_list[0].kwargs['timeout'],request.call_args_list[1].kwargs['timeout'])

    def test_artifact_capacity_backpressure_preserves_request_and_has_separate_deadline(self):
        from unittest.mock import Mock
        capacity = fn_module.SrFunctionArtifactCapacityUnavailable('temporary artifact pressure')
        client = object.__new__(SrFunctionHttpClient)
        client._campaign_stopped = Mock()
        client._campaign_stopped.is_set.return_value = False
        client._campaign_stopped.wait.return_value = False
        body = b'exact-original-envelope'
        path = '/v1/sr-function/submissions'
        with patch.object(client, '_request', side_effect=(capacity, capacity, {'job_id':'one'})) as request:
            self.assertEqual(client._request_recoverable('POST', path, body), {'job_id':'one'})
        self.assertEqual(request.call_count, 3)
        self.assertTrue(all(c.args == ('POST', path, body) for c in request.call_args_list))
        self.assertEqual([c.kwargs['connect_timeout'] for c in request.call_args_list], [3.0]*3)
        self.assertEqual([c.args[0] for c in client._campaign_stopped.wait.call_args_list], [0.05,0.1])
        with patch.object(client, '_request', side_effect=capacity) as request, \
                patch.object(fn_module.time, 'monotonic', side_effect=(0.0,121.0)):
            with self.assertRaises(fn_module.SrFunctionArtifactCapacityUnavailable):
                client._request_recoverable('POST', path, body)
            self.assertEqual(request.call_count, 2)
        client._campaign_stopped.wait.return_value = True
        with patch.object(client, '_request', side_effect=capacity):
            with self.assertRaisesRegex(SrFunctionTransportError, 'stopped during admission'):
                client._request_recoverable('POST', path, body)

    def test_remote_admission_shrinks_once_per_completion_and_regrows(self):
        limit = fn_module.RemoteAdmissionLimit(8)
        for _ in range(6):
            limit.started()
        # A burst of simultaneous rejections is one memory state: one reduction,
        # never below what the worker currently holds.
        self.assertTrue(limit.pressure())
        self.assertTrue(limit.pressure())
        self.assertEqual(limit.current(), 6)
        limit.finished(True)
        self.assertTrue(limit.pressure())
        self.assertEqual(limit.current(), 5)  # min(limit-1, on_worker=5)
        limit.finished(True)                  # each completion allows one more step
        limit.pressure()
        self.assertEqual(limit.current(), 4)
        for _ in range(4):
            limit.finished(True)
        self.assertEqual(limit.on_worker, 0)
        self.assertFalse(limit.pressure())     # nothing left that could free memory
        self.assertEqual(limit.current(), 1)
        for expected in (2, 3):
            for _ in range(expected - 1):
                limit.started(); limit.finished(True)
            self.assertEqual(limit.current(), expected)
        limit.started(); limit.finished(False)  # failures never regrow
        self.assertEqual(limit.current(), 3)
        snapshot = limit.snapshot()
        self.assertEqual((snapshot['maximum'], snapshot['minimum_observed'], snapshot['on_worker']), (8, 1, 0))
        with self.assertRaises(InputError):
            fn_module.RemoteAdmissionLimit(0)

    def test_memory_pressure_waits_while_jobs_run_and_fails_only_when_alone(self):
        from unittest.mock import Mock
        pressure = fn_module.SrFunctionArtifactCapacityUnavailable('worker memory pressure')
        path = '/v1/sr-function/submissions'
        client = object.__new__(SrFunctionHttpClient)
        client._campaign_stopped = Mock()
        client._campaign_stopped.is_set.return_value = False
        client._campaign_stopped.wait.return_value = False
        admission = client.enable_remote_admission(8)
        self.assertIs(client.enable_remote_admission(8), admission)
        for _ in range(3):
            admission.started()
        # Busy worker: 40 s of rejections exceeds the fixed 30 s bound but is
        # still admitted, because running jobs can release memory.
        clock = iter([0.0, 10.0, 20.0, 40.0, 40.0])
        with patch.object(client, '_request', side_effect=(pressure,)*4 + ({'job_id':'one'},)) as request, \
                patch.object(fn_module.time, 'monotonic', side_effect=lambda: next(clock)):
            self.assertEqual(client._request_recoverable('POST', path, b'body'), {'job_id':'one'})
        self.assertEqual(request.call_count, 5)
        self.assertEqual(admission.current(), 3)
        # A completion restarts the busy wait; without progress it expires.
        clock = iter([0.0, 200.0, 331.0, 331.0])
        with patch.object(client, '_request', side_effect=pressure), \
                patch.object(fn_module.time, 'monotonic', side_effect=lambda: next(clock)):
            with self.assertRaisesRegex(fn_module.SrFunctionArtifactCapacityUnavailable, 'did not recover'):
                client._request_recoverable('POST', path, b'body')
        # Alone on the worker: the bounded wait (longer than the 60 s admission
        # lease of an abandoned request) applies, even after a busy phase.
        for _ in range(3):
            admission.finished(True)
        clock = iter([0.0, 121.0, 121.0])
        with patch.object(client, '_request', side_effect=pressure) as request, \
                patch.object(fn_module.time, 'monotonic', side_effect=lambda: next(clock)):
            with self.assertRaisesRegex(fn_module.SrFunctionArtifactCapacityUnavailable, 'on_worker=0'):
                client._request_recoverable('POST', path, b'body')
        self.assertEqual(request.call_count, 2)
        self.assertEqual(admission.current(), 1)

    def test_resource_failed_job_is_retried_freshly_and_bounded_when_alone(self):
        from unittest.mock import Mock
        client = object.__new__(SrFunctionHttpClient)
        client._campaign_stopped = Mock()
        client._campaign_stopped.wait.return_value = False
        client.capabilities = {'worker_session_generation': 1}
        client.check_result_acknowledgements = lambda: None
        admission = client.enable_remote_admission(8)
        failure = fn_module.SrFunctionJobResourceUnavailable('worker native resources')
        fresh = []
        def once(batch, **options):
            fresh.append(options['force_fresh'])
            if len(fresh) < 3:
                raise failure
            return __import__('types').SimpleNamespace(status=0), False, 1.0
        clock = iter([0.0, 0.0, 10.0, 20.0, 20.0])
        with patch.object(client, '_execute_once', side_effect=once), \
                patch.object(fn_module.time, 'monotonic', side_effect=lambda: next(clock)):
            self.assertEqual(client.execute(b'batch', run_label='run')[0].status, 0)
        self.assertEqual(fresh, [False, True, True])
        # Alone and never admitted: the bounded wait expires with the failure.
        clock = iter([0.0, 0.0, 60.0, 121.0])
        with patch.object(client, '_execute_once', side_effect=failure), \
                patch.object(fn_module.time, 'monotonic', side_effect=lambda: next(clock)):
            with self.assertRaises(fn_module.SrFunctionJobResourceUnavailable):
                client.execute(b'batch', run_label='run')
        self.assertEqual(admission.on_worker, 0)

    def test_failed_fresh_jobs_do_not_extend_resource_recovery_deadline(self):
        from unittest.mock import Mock
        client = object.__new__(SrFunctionHttpClient)
        client._campaign_stopped = Mock()
        client._campaign_stopped.wait.return_value = False
        client.capabilities = {'worker_session_generation': 1}
        client.check_result_acknowledgements = lambda: None
        admission = client.enable_remote_admission(8)
        failure = fn_module.SrFunctionJobResourceUnavailable('allocation failed')
        def failed_job(*args, **kwargs):
            admission.started()
            admission.finished(False)
            raise failure
        # Every retry creates and finishes a job, as in the live failure storm.
        # Those failed completions must not restart this request's timeout.
        with patch.object(client, '_execute_once', side_effect=failed_job) as once, \
                patch.object(fn_module.time, 'monotonic', side_effect=(0., 0., 60., 121.)):
            with self.assertRaises(fn_module.SrFunctionJobResourceUnavailable):
                client.execute(b'batch', run_label='bounded')
        self.assertEqual(once.call_count, 3)
        self.assertEqual(admission.progress_marker(), 0)
        admission.started(); admission.finished(True)
        self.assertEqual(admission.progress_marker(), 1)

    def test_session_recovery_uses_submitted_binding_after_peer_refresh(self):
        import io
        import json
        import urllib.error
        from armport.sr_function_transport import SUBMISSION_HEADER

        class FreshRetryReached(Exception):
            pass

        data = encode_function_batch(self._batch())
        for combined in (False, True):
            for peer_refreshed in (False, True):
                with self.subTest(combined=combined, peer_refreshed=peer_refreshed), \
                        tempfile.TemporaryDirectory() as raw:
                    client = self._binary_transport_client()
                    client.endpoint, client.token = 'http://worker', 'fixture'
                    client.control_timeout_seconds = 3.0
                    client.cache_dir, client.cache_read_policy = Path(raw), 'fresh'
                    client._session_recovery_lock = threading.Lock()
                    client.capabilities.update(provider_identity='fixture', capability_identity='fixture',
                        worker_session_generation=1, limits=dict(max_batch_bytes=len(data),
                            max_output_bytes=fn_module.SR_FUNCTION_MAX_OUTPUT_BYTES,
                            max_wall_time_ms=300000))
                    if combined:
                        client.capabilities['function_transport'].update(
                            artifact_admission_lease_version=1, combined_submission_version=1)
                    submitted = []

                    def request(method, path, value=None, **options):
                        if path.endswith('/capabilities'):
                            return dict(client.capabilities)
                        body = value
                        if isinstance(value, bytes):
                            magic, length, payload_length = SUBMISSION_HEADER.unpack_from(value)
                            self.assertEqual(magic, b'SRSUBM1\0')
                            self.assertEqual(len(value), SUBMISSION_HEADER.size + length + payload_length)
                            body = json.loads(value[SUBMISSION_HEADER.size:SUBMISSION_HEADER.size + length])
                        submitted.append(body)
                        if len(submitted) == 2:
                            raise FreshRetryReached()
                        # Another request has already recovered the same worker
                        # restart before this old request receives its rejection.
                        if peer_refreshed:
                            client.capabilities = dict(client.capabilities, worker_session_generation=2)
                        error = urllib.error.HTTPError(client.endpoint + path, 409, 'stale', {},
                            io.BytesIO(b'{"reason_code":"CAPABILITY_CHANGED"}'))
                        with error, patch.object(fn_module.urllib.request, 'urlopen', side_effect=error):
                            return client._request_raw(method, path, value)

                    expected = FreshRetryReached if peer_refreshed else fn_module.SrFunctionSessionChanged
                    with patch.object(client, '_request_recoverable', side_effect=request), \
                            patch.object(client, '_upload_artifact'), \
                            patch.object(client, '_artifact_transfer', return_value=('/patch', b'patch')), \
                            patch.object(client._campaign_stopped, 'wait', return_value=False):
                        with self.assertRaises(expected):
                            client.execute(data, run_label='session-race', force_fresh=True)
                    self.assertEqual(len(submitted), 2 if peer_refreshed else 1)
                    self.assertEqual(submitted[0]['worker_session_generation'], 1)
                    if peer_refreshed:
                        self.assertEqual(submitted[1]['worker_session_generation'], 2)
                        self.assertNotEqual(submitted[0]['run_label'], submitted[1]['run_label'])
                        self.assertEqual(submitted[0]['batch_artifact'], submitted[1]['batch_artifact'])
                    for body in submitted:
                        self.assertEqual(body['request_identity'], stable_digest(
                            {key: value for key, value in body.items() if key != 'request_identity'}))

    def test_only_proved_preallocation_artifact_pressure_is_retryable(self):
        import io
        import json
        import urllib.error
        client = object.__new__(SrFunctionHttpClient)
        client.endpoint, client.token = 'http://worker', 'fixture'
        label = 'function artifact retention capacity is full'
        for path, short_label, retryable in (
            ('/v1/sr-function/submissions', label, True),
            ('/v1/sr-function/artifacts/begin', label, True),
            ('/v1/sr-function/submissions', 'function artifact exceeds parent heap headroom', True),
            ('/v1/sr-function/submissions', 'worker heap admission budget is full', True),
            ('/v1/sr-function/jobs', 'worker heap admission budget is full', True),
            ('/v1/sr-function/jobs/owned/wait', 'worker heap admission budget is full', True),
            ('/v1/sr-function/jobs/owned/ack', 'worker heap admission budget is full', True),
            ('/v1/sr-function/jobs/owned/cancel', 'worker heap admission budget is full', False),
            ('/v1/sr-function/jobs', 'worker memory admission budget is full', True),
            ('/v1/sr-function/jobs', 'function exceeds worker memory capacity', False),
            ('/v1/sr-function/submissions', 'worker request heap allocation failed', False),
            ('/v1/sr-function/jobs/owned/wait', label, False),
            ('/v1/sr-function/jobs', label, False),
            ('/v1/sr-function/submissions', 'function job retention capacity is full', False),
            ('/v1/sr-function/submissions', 'too many incomplete function artifacts', False)):
            raw = json.dumps(dict(reason_code='RESOURCE_LIMIT', short_label=short_label)).encode()
            error = urllib.error.HTTPError('http://worker'+path, 400, 'rejected', {}, io.BytesIO(raw))
            with self.subTest(path=path, label=short_label), \
                    patch.object(fn_module.urllib.request, 'urlopen', side_effect=error):
                with self.assertRaises(InputError) as caught:
                    client._request('POST', path, {})
            self.assertEqual(isinstance(caught.exception, fn_module.SrFunctionArtifactCapacityUnavailable), retryable)

    def test_failed_campaign_cancels_only_its_owned_jobs_and_stops_recovery(self):
        client = object.__new__(SrFunctionHttpClient)
        client._active_function_jobs = {'owned-a', 'owned-b'}
        client._active_jobs_lock = threading.Lock()
        client._campaign_stopped = threading.Event()
        from unittest.mock import Mock
        client._http_transport = Mock()
        with patch.object(client, '_request', return_value={}) as request:
            self.assertEqual(client.cancel_pending_function_jobs(), {'cancel_requested':2})
        self.assertTrue(client._campaign_stopped.is_set())
        client._http_transport.abort_active.assert_called_once_with()
        self.assertEqual({call.args[1] for call in request.call_args_list},
                         {'/v1/sr-function/jobs/owned-a/cancel','/v1/sr-function/jobs/owned-b/cancel'})
        self.assertTrue(all(call.args[2] == {} and call.kwargs['timeout'] == 3.0
                            for call in request.call_args_list))
        with patch.object(client,'_request') as request:
            with self.assertRaises(SrFunctionTransportError):
                client._request_recoverable('POST','/v1/sr-function/jobs',{})
            request.assert_not_called()

    def test_job_bound_during_stop_is_cancelled_without_starting_a_wait(self):
        client = object.__new__(SrFunctionHttpClient)
        client._active_function_jobs = set()
        client._active_jobs_lock = threading.Lock()
        client._campaign_stopped = threading.Event();client._campaign_stopped.set()
        with patch.object(client,'_request_recoverable') as wait, patch.object(client,'_cancel_function_job') as cancel:
            with self.assertRaises(SrFunctionTransportError):
                client._wait_for_function_job('POST','/v1/sr-function/jobs/owned-c/wait',{},timeout=315)
        cancel.assert_called_once_with('owned-c')
        wait.assert_not_called()
        self.assertFalse(client._active_function_jobs)

    def test_transport_recovery_is_bounded_and_never_retries_protocol_rejections(self) -> None:
        client = object.__new__(SrFunctionHttpClient)
        clock = [0.0]

        def sleep(seconds):
            clock[0] += seconds

        for error, count in ((SrFunctionTransportError("offline"), 3), (InputError("CAPABILITY_CHANGED"), 1)):
            with patch.object(client, "_request", side_effect=error) as request, \
                    patch.dict(fn_module.os.environ, {"ARMPORT_WORKER_LOSS_SECONDS": "3"}), \
                    patch.object(fn_module.time, "monotonic", side_effect=lambda: clock[0]), \
                    patch.object(fn_module.time, "sleep", side_effect=sleep):
                with self.assertRaises(type(error)):
                    client._request_recoverable("POST", "/v1/sr-function/jobs", {})
                self.assertEqual(request.call_count, count)
        with patch.object(client, "_request") as request:
            with self.assertRaisesRegex(InputError, "no recovery contract"):
                client._request_recoverable("POST", "/v1/sr-function/artifacts/chunk", {})
            request.assert_not_called()

    def test_transport_error_preserves_underlying_reason(self) -> None:
        client = object.__new__(SrFunctionHttpClient)
        client.endpoint, client.token = "http://worker", "test-token"
        with patch.object(fn_module.urllib.request, "urlopen", side_effect=TimeoutError("offline")):
            with self.assertRaisesRegex(SrFunctionTransportError, "transport TimeoutError") as caught:
                client._request("GET", "/v1/sr-function/capabilities")
        self.assertIsInstance(caught.exception.__cause__, TimeoutError)

    def test_short_control_timeout_does_not_shorten_guest_wait_or_uploads(self):
        client = object.__new__(SrFunctionHttpClient)
        client.control_timeout_seconds = 3.0
        with patch.object(client,'_request',return_value={}) as request:
            client._request_recoverable('POST','/v1/sr-function/jobs',{})
            self.assertEqual(request.call_args.kwargs['timeout'],3.0)
            client._request_recoverable('POST','/v1/sr-function/jobs/function-1-00000001/wait',
                                        dict(timeout_ms=305000),timeout=315)
            self.assertEqual(request.call_args.kwargs['timeout'],315)
            self.assertEqual(request.call_args.kwargs['connect_timeout'],3.0)
        import inspect
        self.assertEqual(inspect.signature(SrFunctionHttpClient._request).parameters['timeout'].default,20.0)

    def test_dial_recovery_escalates_boundedly_without_reexecution_or_native_read_deadline_change(self):
        client = object.__new__(SrFunctionHttpClient)
        body = {'timeout_ms':305000}
        with patch.object(client,'_request',side_effect=(SrFunctionTransportError('SYN lost'),
            SrFunctionTransportError('SYN lost'),{'state':'completed'})) as request,patch.object(client,'_transport_recovery'):
            client._request_recoverable('POST','/v1/sr-function/jobs/function-1-00000001/wait',body,timeout=315)
        self.assertEqual([call.kwargs['connect_timeout'] for call in request.call_args_list],[3.0,6.0,12.0])
        self.assertTrue(all(call.args==('POST','/v1/sr-function/jobs/function-1-00000001/wait',body)
            and call.kwargs['timeout']==315 for call in request.call_args_list))

    def test_http_timing_reports_categories_without_identifiers_and_snapshot_is_independent(self):
        client = object.__new__(SrFunctionHttpClient)
        client._http_metrics_lock = threading.Lock()
        client._http_metrics = {}
        with patch.object(client,'_request_raw',side_effect=TimeoutError('network delay')):
            with self.assertRaises(TimeoutError):
                client._request('POST','/v1/sr-function/jobs/function-1-00000001/ack',{})
        snapshot = client.http_snapshot()
        self.assertEqual(set(snapshot),{'ack'})
        self.assertEqual(snapshot['ack']['error_types'],{'TimeoutError':1})
        with patch.object(client,'_request_raw',side_effect=TimeoutError('network delay')):
            with self.assertRaises(TimeoutError):
                client._request('POST','/v1/sr-function/jobs/function-1-00000001/ack',{})
        self.assertEqual(snapshot['ack']['error_types'],{'TimeoutError':1})
        client.http_snapshot(reset=True)
        self.assertEqual(client.http_snapshot(),{})

    def test_remote_client_uses_one_blocking_wait_and_no_status_poll(self) -> None:
        count = self._batch().vector_count
        results = b"".join(
            fn_module._RESULT_PREFIX.pack(index, 0, 0, 0, 0)
            + fn_module._OBSERVATION.pack(
                *(0,) * 20, bytes(256), 6, 0, 0, 0, 0xFFFFFFFF,
                0x14001004, 0, 0, 0, 0,
            ) for index in range(count)
        )
        end = fn_module.SR_FUNCTION_OUTPUT_HEADER_BYTES + len(results)
        raw_output = struct.pack(
            "<16IQ6I",
            fn_module.SR_FUNCTION_OUTPUT_MAGIC,
            fn_module.SR_FUNCTION_ABI_VERSION,
            fn_module.SR_FUNCTION_OUTPUT_HEADER_BYTES,
            end,
            0, count, 0, 0, count,
            fn_module.SR_FUNCTION_OUTPUT_HEADER_BYTES,
            end, end,
            0, 0, 0, 0,
            1,
            0, 0, 0, 0, 0, 0,
        ) + results

        class FakeClient(SrFunctionHttpClient):
            def __init__(self, cache: Path, *, lose_artifact=False, leased=False, recovery=False, binary_result=False, combined=False) -> None:
                from collections import Counter, OrderedDict
                self._artifact_upload_slots = threading.BoundedSemaphore(2)
                self._artifact_base_lock = threading.Lock()
                self._artifact_base = None
                self._resident_artifacts = OrderedDict()
                self._artifact_routes = Counter()
                self._artifact_preparation_seconds = 0.0
                self.control_timeout_seconds = 3.0
                self._campaign_stopped = threading.Event()
                self.endpoint = "http://worker"
                self.token = "token"
                self.cache_dir = cache
                self.cache_read_policy = "fresh"
                self.calls: list[tuple[str, str]] = []
                self.submitted_identities = []
                self.submitted_bodies = []
                self.admission_tokens = []
                self.lose_artifact = lose_artifact
                self.recovery = recovery
                self.binary_result = binary_result
                self.acknowledgments = []
                self.offset = 0
                self.capabilities = {
                    "provider_identity": "worker",
                    "capability_identity": "capability",
                    "worker_session_generation": 1,
                    "artifact_upload": {"max_chunk_bytes": 1024},
                    "limits": {
                        "max_batch_bytes": 1024 * 1024,
                        "max_output_bytes": fn_module.SR_FUNCTION_HTTP_OUTPUT_BYTES,
                        "max_wall_time_ms": 300000,
                        "max_concurrency": 2,
                    },
                }
                if leased:
                    self.capabilities['function_transport'] = {'artifact_admission_lease_version':1}
                if recovery:
                    self.capabilities.setdefault('function_transport',{})['result_recovery_lease_version'] = 1
                if binary_result:
                    self.capabilities.setdefault('function_transport',{})['binary_result_version'] = 1
                if combined:
                    self.capabilities.setdefault('function_transport',{})['combined_submission_version'] = 1
                    self.capabilities['function_transport']['artifact_admission_lease_version'] = 1

            def _artifact_transfer(self, batch, identity, limit):
                # This fake models an available exact immutable metadata base;
                # full-image fallback is covered by the binary upload fixture.
                if self.capabilities.get('function_transport', {}).get('combined_submission_version'):
                    return '/v1/sr-function/artifacts/patch', b'SRPATC1\0'
                return super()._artifact_transfer(batch, identity, limit)

            def _request(self, method, path, value=None, *, timeout=20.0, connect_timeout=None):
                self.calls.append((method, path))
                if path.endswith("/begin"):
                    self.admission_tokens.append(value.get('admission_nonce'))
                    self.offset = 0
                    return {"state": "uploading", "next_offset": 0}
                if path.endswith("/chunk"):
                    self.offset += len(bytes.fromhex(value["content_hex"]))
                    return {
                        "state": "complete" if self.offset == value["offset"] + len(bytes.fromhex(value["content_hex"])) and self.offset == len(encoded) else "uploading",
                        "next_offset": self.offset,
                    }
                if path == "/v1/sr-function/submissions":
                    import json
                    from armport.sr_function_transport import SUBMISSION_HEADER
                    magic, size, artifact_size = SUBMISSION_HEADER.unpack_from(value)
                    assert magic == b'SRSUBM1\0' and len(value) == 16+size+artifact_size
                    value = json.loads(value[16:16+size])
                if path in ("/v1/sr-function/jobs", "/v1/sr-function/submissions"):
                    self.submitted_bodies.append(dict(value))
                    if self.lose_artifact:
                        self.lose_artifact = False
                        raise fn_module.SrFunctionArtifactMissing('artifact reclaimed')
                    self.request_identity = value["request_identity"]
                    self.submitted_identities.append(self.request_identity)
                    return {"request_identity": self.request_identity, "job_id": "function-1-00000001"}
                if path.endswith("/wait"):
                    return {
                        "request_identity": self.request_identity,
                        "job_id": "function-1-00000001",
                        "status": "completed",
                        **({"output_binary":raw_output} if self.binary_result else {"output_hex":raw_output.hex()}),
                        "output_bytes": len(raw_output),
                    }
                if path.endswith('/ack'):
                    self.acknowledgments.append(value)
                    if not list((self.cache_dir/'accepted').glob('*/*')):
                        raise AssertionError('acknowledgment preceded validated result preservation')
                    return dict(state='acknowledged')
                raise AssertionError(path)

        encoded = encode_function_batch(self._batch())
        with tempfile.TemporaryDirectory() as temporary:
            client = FakeClient(Path(temporary))
            result, hit, _ = client.execute(encoded, run_label="canary")
            accepted = tuple((Path(temporary) / "accepted").glob("*/*"))
            self.assertEqual(len(accepted), 1)
            accepted_inode = accepted[0].stat().st_ino
            replay, replay_hit, _ = client.execute(encoded, run_label="canary")
            self.assertEqual(accepted[0].stat().st_ino, accepted_inode)
            self.assertEqual(len(set(client.submitted_identities)), 2)
            client.cache_read_policy = 'reuse'
            previous = len(client.calls)
            reused, reused_hit, seconds = client.execute(encoded,run_label='reuse',raw_result=True)
            self.assertEqual(reused,raw_output)
            self.assertTrue(reused_hit)
            self.assertEqual(seconds,0)
            self.assertEqual(len(client.calls),previous)
            client.execute(encoded,run_label='independent-reverse',force_fresh=True)
            self.assertEqual(len(set(client.submitted_identities)),3)
        self.assertEqual(result.status, 0)
        self.assertEqual(replay.status, 0)
        self.assertFalse(hit)
        self.assertFalse(replay_hit)
        self.assertEqual(sum(path.endswith("/wait") for _, path in client.calls), 3)
        self.assertFalse(any(method == "GET" and "/jobs/" in path for method, path in client.calls))

        for leased,recovery,binary_result,combined in ((False,False,False,False),(True,False,False,False),(True,True,False,False),(True,True,True,False),(True,True,True,True)):
            with self.subTest(admission_lease=leased),tempfile.TemporaryDirectory() as temporary:
                recovered = FakeClient(Path(temporary),lose_artifact=True,leased=leased,recovery=recovery,binary_result=binary_result,combined=combined)
                result,hit,_ = recovered.execute(encoded,run_label='retention-recovery')
                self.assertEqual(result.status,0)
                self.assertFalse(hit)
                self.assertEqual(len(recovered.submitted_bodies),2)
                self.assertEqual(recovered.submitted_bodies[0],recovered.submitted_bodies[1])
                if leased:
                    self.assertEqual(set(recovered.admission_tokens),
                        {recovered.submitted_bodies[0]['artifact_admission_nonce']})
                self.assertEqual(sum(path.endswith('/wait') for _,path in recovered.calls),1)
                self.assertEqual(len(recovered.acknowledgments),int(recovery))
                if combined:
                    self.assertEqual(sum(path.endswith('/submissions') for _,path in recovered.calls),1)
                    self.assertEqual(sum(path.endswith('/jobs') for _,path in recovered.calls),1)
                    recovered.execute(encoded,run_label='independent-fresh',force_fresh=True)
                    self.assertEqual(len(set(recovered.submitted_identities)),2)
                    self.assertEqual(recovered._artifact_routes['resident_reference'], 2)
                    recovered.lose_artifact = True
                    previous = len(recovered.calls)
                    recovered.execute(encoded,run_label='resident-reclaimed',force_fresh=True)
                    self.assertEqual(len(set(recovered.submitted_identities)),3)
                    self.assertEqual(recovered.submitted_bodies[-1], recovered.submitted_bodies[-2])
                    self.assertEqual([path.rsplit('/',1)[-1] for _,path in recovered.calls[previous:]],
                                     ['jobs', 'submissions', 'wait', 'ack'])
                if recovery:
                    self.assertEqual(recovered.acknowledgments[0]['result_recovery_nonce'],
                                     recovered.submitted_bodies[0]['result_recovery_nonce'])
        with tempfile.TemporaryDirectory() as temporary:
            client = FakeClient(Path(temporary), recovery=True, combined=True)
            release, entered = threading.Event(), threading.Event()
            request = client._request
            def blocked_ack(method, path, value=None, **kwargs):
                if path.endswith('/ack'):
                    entered.set()
                    if not release.wait(3):
                        raise RuntimeError('test acknowledgment timeout')
                return request(method, path, value, **kwargs)
            client._request = blocked_ack
            client.start_result_acknowledgements(2)
            try:
                client.execute(encoded, run_label='async-forward', force_fresh=True)
                self.assertTrue(entered.wait(2))
                client.execute(encoded, run_label='async-reverse', force_fresh=True)
                self.assertEqual(len(set(client.submitted_identities)), 2)
                self.assertEqual(client.result_acknowledgement_snapshot()['pending'], 2)
                self.assertEqual(len(client.acknowledgments), 0)
            finally:
                release.set()
                client.finish_result_acknowledgements()
            self.assertEqual(len(client.acknowledgments), 2)
            self.assertEqual(client.result_acknowledgement_snapshot()['pending'], 0)
            self.assertEqual(client.result_acknowledgement_snapshot()['completed'], 2)

        with tempfile.TemporaryDirectory() as temporary:
            from armport.sr_work_cache import BoundedWorkCache
            miss = FakeClient(Path(temporary))
            miss.cache_read_policy = 'reuse'
            miss.cache_store = BoundedWorkCache(Path(temporary),max_bytes=0,reserve_bytes=0)
            for _ in range(2):
                _,hit,_ = miss.execute(encoded,run_label='same-cold-label')
                self.assertFalse(hit)
            self.assertEqual(len(set(miss.submitted_identities)),2)
            self.assertEqual(list((Path(temporary)/'accepted').glob('*/*')),[])

    def test_success_requires_complete_contiguous_requested_vector_results(self) -> None:
        header = fn_module._INPUT_HEADER.unpack_from(encode_function_batch(self._batch()))
        valid = SrFunctionBatchResult(0, 0, 16, 0, tuple(
            SrFunctionVectorResult(index, 0, (), observation()) for index in range(16)
        ))
        SrFunctionHttpClient._validate_completed_batch(valid, header)
        from dataclasses import replace
        invalid = (replace(valid, vector_runs=15), replace(valid, results=valid.results[:-1]),
                   replace(valid, results=tuple(reversed(valid.results))),
                   replace(valid, results=(replace(valid.results[0], status=1),) + valid.results[1:]))
        for result in invalid:
            with self.assertRaisesRegex(InputError, "complete requested batch"):
                SrFunctionHttpClient._validate_completed_batch(result, header)

    def test_fresh_submission_nonce_obeys_worker_label_limit_without_collisions(self) -> None:
        client = object.__new__(SrFunctionHttpClient)
        client.cache_read_policy = "fresh"
        labels = [client._submission_label("long-shape-" * 20) for _ in range(2)]
        self.assertTrue(all(len(label) == 64 for label in labels))
        self.assertEqual(len(set(labels)), 2)
        client.cache_read_policy = "reuse"
        self.assertEqual(client._submission_label("a" * 64), "a" * 64)
        with self.assertRaisesRegex(InputError, "worker limit"):
            client._submission_label("a" * 65)

    def _frozen_campaign(self, candidates=None):
        if candidates is None:
            candidates = (SrFunctionCandidate("lib.so", "a", 0x1000, 2, 8, 1,
                         exact_pc_values=(0x1000, 0x1004)),
                          SrFunctionCandidate("lib.so", "b", 0x1004, 2, 8, 1,
                         exact_pc_values=(0x1004, 0x1008)))
        index = {(c.library, c.function_id): c for c in candidates}
        plan = [{"library": c.library, "function_id": c.function_id, "entry": c.entry,
                 "exact_pcs": len(c.exact_pc_values), "mapped_pc_copies": c.exact_pcs}
                for c in candidates]
        promotion = pilot_promotion_report(candidates, candidates)
        count = len(candidates)
        summary = {"decision": "READY", "scope": "all_s_tier", "cohort": {"functions": count},
                   "pilot": promotion, "artifact_identity": stable_digest({"pilot": plan, "cohort": promotion})}
        evidence = [function_evidence_record(c, vectors=1, compared_vectors=1,
                    covered_blocks=1, total_blocks=1, differences=()) for c in candidates]
        run = {"decision": "PASS", "scope": "all_s_tier", "predeclared_cohort_completed": True,
               "stop_reason": "completed", "functions_planned": count, "functions_completed": count,
               "differential_differences": 0, "cache_hits": 0, "vectors": count,
               "artifact_identity": stable_digest({"evidence": evidence})}
        return plan, summary, evidence, run, index

    def test_frozen_plan_checks_identity_current_bindings_and_full_scope(self) -> None:
        plan, summary, _, _, index = self._frozen_campaign()
        self.assertEqual(len(validate_function_plan(plan, summary, index, scope="all_s_tier")), 2)
        with self.assertRaisesRegex(InputError, "pilot is incomplete"):
            validate_function_plan(plan, summary, index)
        modified = [{**plan[0], "entry": 0x2000}, plan[1]]
        with self.assertRaisesRegex(InputError, "artifact binding"):
            validate_function_plan(modified, summary, index, scope="all_s_tier")
        summary = {**summary, "artifact_identity": stable_digest({"pilot": modified, "cohort": summary["pilot"]})}
        with self.assertRaisesRegex(InputError, "candidate binding"):
            validate_function_plan(modified, summary, index, scope="all_s_tier")

    def test_campaign_merge_validates_complete_evidence_and_counts_unique_pcs(self) -> None:
        plan, summary, evidence, run, index = self._frozen_campaign()
        first = measure_function_campaign_exact_pc_gate(plan, summary, evidence, run, index, scope="all_s_tier")
        reversed_evidence = list(reversed(evidence))
        reverse_run = {**run, "artifact_identity": stable_digest({"evidence": reversed_evidence})}
        second = measure_function_campaign_exact_pc_gate(plan, summary, reversed_evidence, reverse_run, index, scope="all_s_tier")
        self.assertEqual(first, second)
        self.assertEqual(first["exact_pc"], {"numerator": 3, "denominator": 3, "ratio": 1.0})
        self.assertEqual(first["mapped_pc_copies"], 4)

    def test_campaign_reports_ten_percent_coverage_separately_from_promotion(self) -> None:
        pcs = tuple(range(0x1000, 0x1028, 4))
        candidate = SrFunctionCandidate("lib.so", "a", pcs[0], len(pcs), 40, 10,
                                        exact_pc_values=pcs)
        plan, summary, _, run, index = self._frozen_campaign((candidate,))
        evidence = [function_evidence_record(
            candidate, vectors=1, compared_vectors=1, covered_blocks=1, total_blocks=10,
            differences=(), uncovered_blocks=pcs[1:], executed_pc_values=pcs[:1],
        )]
        run["artifact_identity"] = stable_digest({"evidence": evidence})
        gate = measure_function_campaign_exact_pc_gate(plan, summary, evidence, run, index,
                                                       scope="all_s_tier")
        self.assertEqual(gate["exact_pc"]["executed"], 1)
        self.assertEqual(gate["exact_pc"]["static_only"], 9)
        self.assertEqual(gate["exact_pc"]["executed_ratio"], 0.1)
        self.assertEqual(gate["exact_pc"]["numerator"], 10)

    def test_campaign_gate_binds_input_contract_and_fresh_replay_profile(self) -> None:
        plan, summary, evidence, run, index = self._frozen_campaign()
        contract = {"vector_generator_version": 2, "max_events_per_vector": 32768}
        run["input_contract"] = contract
        with self.assertRaisesRegex(InputError, "input contract differs"):
            measure_function_campaign_exact_pc_gate(plan, summary, evidence, run, index, scope="all_s_tier")
        for record in evidence:
            record["input_contract"] = contract
        run["artifact_identity"] = stable_digest({"evidence": evidence})
        gate = measure_function_campaign_exact_pc_gate(plan, summary, evidence, run, index, scope="all_s_tier")
        self.assertEqual(gate["input_contract"], contract)
        other = {**contract, "vector_generator_version": 1}
        for record in evidence:
            record["input_contract"] = other
        run["input_contract"] = other
        run["artifact_identity"] = stable_digest({"evidence": evidence})
        replay = measure_function_campaign_exact_pc_gate(plan, summary, evidence, run, index, scope="all_s_tier")
        self.assertNotEqual(gate, replay)

    def test_campaign_gate_rejects_prefix_stale_identity_and_incomplete_coverage(self) -> None:
        plan, summary, evidence, run, index = self._frozen_campaign()
        for modified in (evidence[:-1], [evidence[0], evidence[0]],
                         [{**evidence[0], "compared_vectors": 0}, evidence[1]],
                         [{**evidence[0], "coverage": {"covered_blocks": 0, "total_blocks": 2,
                            "ratio": 0.0, "uncovered_blocks": [0x1000]}}, evidence[1]]):
            with self.subTest(size=len(modified)):
                modified_run = {**run, "artifact_identity": stable_digest({"evidence": modified})}
                with self.assertRaises(InputError):
                    measure_function_campaign_exact_pc_gate(plan, summary, modified, modified_run, index, scope="all_s_tier")
        with self.assertRaisesRegex(InputError, "identity-bound campaign"):
            measure_function_campaign_exact_pc_gate(plan, summary, evidence, {**run, "cache_hits": 1}, index, scope="all_s_tier")

    def test_d_tier_publication_uses_canonical_union_and_rejects_wrong_gate(self) -> None:
        plan, summary, evidence, run, index = self._frozen_campaign()
        gate = measure_function_campaign_exact_pc_gate(plan, summary, evidence, run, index, scope="all_s_tier")
        with tempfile.TemporaryDirectory() as raw:
            published = publish_d_tier(evidence, Path(raw) / "accepted", exact_pc_gate=gate)
            self.assertEqual(published["exact_pcs"], 3)
            self.assertEqual(published["mapped_pc_copies"], 4)
            for wrong in ({**gate, "scope": "frozen_pilot"}, {**gate, "functions": 1}):
                with self.assertRaisesRegex(InputError, "canonical exact-PC gate"):
                    publish_d_tier(evidence, Path(raw) / "rejected", exact_pc_gate=wrong)
            self.assertFalse((Path(raw) / "rejected").exists())


if __name__ == "__main__":
    unittest.main()
