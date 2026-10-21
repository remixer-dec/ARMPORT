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
            ))
        first = select_stratified_pilot(candidates)
        second = select_stratified_pilot(tuple(reversed(candidates)))
        self.assertEqual(first, second)
        self.assertEqual(len(first), 300)
        strata = {value for item in first for value in item.strata}
        self.assertTrue({
            "size_tiny", "size_small", "size_medium", "size_large", "size_giant",
            "switch", "fp", "indirect", "exclusive", "eh",
        } <= strata)
        self.assertEqual({item.library for item in first}, {"a", "b"})
        promotion = pilot_promotion_report(first, candidates)
        self.assertEqual(promotion["exact_pc"]["denominator"], sum(range(1, 401)))
        self.assertGreater(promotion["exact_pc"]["numerator"], 0)
        self.assertEqual(promotion["functions"], {"selected": 300, "total": 400})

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
        for error, count in ((SrFunctionTransportError("offline"), SrFunctionHttpClient.TRANSPORT_ATTEMPTS), (InputError("CAPABILITY_CHANGED"), 1)):
            with patch.object(client, "_request", side_effect=error) as request, patch.object(client, "_transport_recovery"):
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
            def __init__(self, cache: Path, *, lose_artifact=False, leased=False, recovery=False, binary_result=False) -> None:
                self._artifact_upload_slots = threading.BoundedSemaphore(2)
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
                if path == "/v1/sr-function/jobs":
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

        for leased,recovery,binary_result in ((False,False,False),(True,False,False),(True,True,False),(True,True,True)):
            with self.subTest(admission_lease=leased),tempfile.TemporaryDirectory() as temporary:
                recovered = FakeClient(Path(temporary),lose_artifact=True,leased=leased,recovery=recovery,binary_result=binary_result)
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
                if recovery:
                    self.assertEqual(recovered.acknowledgments[0]['result_recovery_nonce'],
                                     recovered.submitted_bodies[0]['result_recovery_nonce'])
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

    def _frozen_campaign(self):
        candidates = (SrFunctionCandidate("lib.so", "a", 0x1000, 2, 8, 1,
                         exact_pc_values=(0x1000, 0x1004)),
                      SrFunctionCandidate("lib.so", "b", 0x1004, 2, 8, 1,
                         exact_pc_values=(0x1004, 0x1008)))
        index = {(c.library, c.function_id): c for c in candidates}
        plan = [{"library": c.library, "function_id": c.function_id, "entry": c.entry,
                 "exact_pcs": len(c.exact_pc_values), "mapped_pc_copies": c.exact_pcs}
                for c in candidates]
        promotion = pilot_promotion_report(candidates, candidates)
        summary = {"decision": "READY", "scope": "all_s_tier", "cohort": {"functions": 2},
                   "pilot": promotion, "artifact_identity": stable_digest({"pilot": plan, "cohort": promotion})}
        evidence = [function_evidence_record(c, vectors=1, compared_vectors=1,
                    covered_blocks=1, total_blocks=1, differences=()) for c in candidates]
        run = {"decision": "PASS", "scope": "all_s_tier", "predeclared_cohort_completed": True,
               "stop_reason": "completed", "functions_planned": 2, "functions_completed": 2,
               "differential_differences": 0, "cache_hits": 0, "vectors": 2,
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
