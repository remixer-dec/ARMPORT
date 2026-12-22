from __future__ import annotations

import ctypes
import json
import platform
import signal
import shutil
import struct
import subprocess
import tempfile
import unittest
from dataclasses import replace
from unittest.mock import patch
from pathlib import Path

from armport.sr_target_fn import (
    NativeFunctionTargetRunner,
    SrProductFunctionImage,
    SrTargetIntercept,
    SrTargetPcRange,
    SrTargetNativeEntry,
    build_native_function_target,
)
from armport.sr_function_abi import (
    SR_FUNCTION_INTERCEPT_FUNCTION, SR_FUNCTION_INTERCEPT_IMPORT,
    SR_FUNCTION_INTERCEPT_SENTINEL, SR_FUNCTION_INTERCEPT_SVC, SrFunctionIntercept,
    SrFunctionPage,
)
from armport.sr_verify_fn import SrFunctionBatch, encode_function_batch
from tools.sr_function_worker_canary import (
    FUNCTION_PAGE,
    HEAP,
    IMPORT,
    SENTINEL,
    STACK,
    TARGET,
    canaries,
    batch as source_canary_batch,
    page,
)


@unittest.skipUnless(platform.machine() == "aarch64", "native AArch64 host required")
class SrFunctionTargetTests(unittest.TestCase):
    def test_continuation_interception_restores_distinct_instructions_on_every_exit(self):
        raw = next(batch for label, batch, _ in canaries() if label == 'tail')
        expected = self.runner.execute(raw, function_entry=self._symbol('sr_target_fixture_tail'),
                                       intercepts=self._bindings('tail'))
        self.assertEqual((expected.status, expected.vector_runs), (0, 8))
        for symbol in ('sr_fc_fixture_add', 'sr_fc_fixture_mov'):
            address = self._symbol(symbol)
            original = ctypes.string_at(address, 4)
            binding = SrTargetIntercept(address, TARGET, 1, TARGET, patch_continuation=True)
            with self.subTest(symbol=symbol):
                entry = self._symbol(symbol.replace('sr_fc_fixture_', 'sr_target_fixture_continuation_'))
                actual = self.runner.execute(raw, function_entry=entry, intercepts=(binding,))
                self.assertEqual(replace(actual, elapsed_nanoseconds=0),
                                 replace(expected, elapsed_nanoseconds=0))
                self.assertEqual(ctypes.string_at(address, 4), original)
                limited = bytearray(raw)
                struct.pack_into('<I', limited, 112, 1)  # max_events_per_vector
                rejected = self.runner.execute(limited, function_entry=entry, intercepts=(binding,))
                self.assertEqual((rejected.status, rejected.vector_runs), (6, 0))
                self.assertEqual(ctypes.string_at(address, 4), original)
                with self.assertRaisesRegex(Exception, 'continuation source role'):
                    self.runner.execute(raw, function_entry=entry,
                        intercepts=(replace(binding, guest_address=TARGET+4, target=TARGET+4),))
                self.assertEqual(ctypes.string_at(address, 4), original)
                word = struct.unpack('<I', original)[0]
                with self.assertRaisesRegex(Exception, 'continuation patch failed'):
                    self.runner.patch_continuations(((address, word ^ 1, False),))
                self.assertEqual(ctypes.string_at(address, 4), original)

        call = next(batch for label, batch, _ in canaries() if label == 'call')
        baseline = self.runner.execute(call, function_entry=self._symbol('sr_target_fixture_call'),
                                       intercepts=self._bindings('call'))
        address = self._symbol('sr_fc_fixture_add')
        binding = SrTargetIntercept(address, TARGET, 1, TARGET, patch_continuation=True)
        nested = self.runner.execute(call, function_entry=self._symbol('sr_target_fixture_continuation_nested'),
                                     intercepts=(binding,))
        self.assertEqual(replace(nested, elapsed_nanoseconds=0), replace(baseline, elapsed_nanoseconds=0))
        for symbol in ('sr_target_fixture_continuation_bad_sp', 'sr_target_fixture_continuation_bad_link'):
            rejected = self.runner.execute(call, function_entry=self._symbol(symbol), intercepts=(binding,))
            self.assertEqual((rejected.status, rejected.vector_runs), (7, 0))
            self.assertEqual(self.runner.last_failure_context['reason'], 'unsupported_continuation_frame')

    def test_external_continuations_require_source_admission_and_keep_owner_bytes(self):
        from armport.sr_verify_fn import SrFunctionCandidate
        from tools.sr_function_pilot_run import target_bindings
        entries = Path(self._temporary.name)/'continuation-entries.jsonl'
        records = [dict(kind='continuation', function='fixture:tail', guest=TARGET+i*4,
                        symbol=symbol, mode='arm')
                   for i, symbol in enumerate(('sr_fc_fixture_add', 'sr_fc_fixture_mov'))]
        entries.write_text(self.entries_path.read_text()+''.join(json.dumps(r)+'\n' for r in records))
        emit = Path(self._temporary.name)/'continuation-emit'
        (emit/'functions').mkdir(parents=True)
        image = SrProductFunctionImage(self.product_path, entries, self.runner)
        try:
            image.configure('fixture:call')
            candidate = SrFunctionCandidate('fixture', 'fixture:call', FUNCTION_PAGE+4, 1, 4, 1)
            for i, symbol in enumerate(('sr_fc_fixture_add', 'sr_fc_fixture_mov')):
                address = self._symbol(symbol)
                before = ctypes.string_at(address, 4)
                source = (SrFunctionIntercept(TARGET+i*4, 1, 1, TARGET+i*4),)
                primary = image.primary_by_function[candidate.function_id].symbol
                (emit/'functions'/f'{primary}.s').write_text(f'{primary}:\nb {symbol}\n')
                _, bindings = target_bindings(image, candidate, {'source_isa':'arm','instructions':[]}, source, (), (),
                    Path('.'), emit)
                self.assertEqual(len(bindings), 1)
                self.assertTrue(bindings[0].patch_continuation)
                self.assertEqual(bindings[0].host_address, address)
                _, rejected = target_bindings(image, candidate, {'source_isa':'arm','instructions':[]}, (), (), (),
                    Path('.'), emit)
                self.assertEqual(rejected, ())
                self.assertEqual(ctypes.string_at(address, 4), before)
            with self.assertRaisesRegex(Exception, 'referenced function entry is absent'):
                target_bindings(image, candidate, {'source_isa':'arm','instructions':[]}, (), (), (), Path('.'), emit,
                    references=frozenset(('sr_fc_absent',)))
        finally:
            image.restore()

    def test_source_proved_veneer_changes_terminal_state_but_not_callee_clobbers(self):
        from tools.sr_function_import_veneer_canary import veneer_batch
        from tools.sr_function_dynamic_boundary_canary import boundary_fixture
        entry=self._symbol(boundary_fixture(False,True))
        for kind in (1,2,5,6):
            batch,effect=veneer_batch(0,kind,False,True,True)
            boundary=batch.intercepts[1]
            binding=SrTargetIntercept(self._symbol('sr_target_fixture_function_stub'),boundary.guest_address,
                                      kind,boundary.target,veneer_r12=effect)
            actual=self.runner.execute(encode_function_batch(batch),function_entry=entry,intercepts=(binding,))
            baseline=self.runner.execute(encode_function_batch(batch),function_entry=entry,
                                         intercepts=(replace(binding,veneer_r12=None),))
            self.assertEqual((actual.status,actual.vector_runs),(0,8))
            if kind in (5,6):
                self.assertEqual({v.final.core[12] for v in actual.results},{effect})
                self.assertNotEqual(actual.results[0].final.core[12],baseline.results[0].final.core[12])
            else:
                self.assertEqual(replace(actual,elapsed_nanoseconds=0),replace(baseline,elapsed_nanoseconds=0))
        with patch.object(self.runner,'import_veneer_version',0),self.assertRaisesRegex(Exception,'support is unavailable'):
            self.runner.execute(encode_function_batch(batch),function_entry=entry,intercepts=(binding,))

    def test_native_entries_execute_real_bodies_and_are_cleared_after_call(self):
        from tools.sr_function_native_helper_canary import helper_batch
        from tools.sr_function_dynamic_boundary_canary import boundary_fixture
        batch = helper_batch(0, False, False, True, 'write')
        raw = encode_function_batch(batch)
        binding = SrTargetIntercept(self._symbol('sr_target_fixture_function_stub'),0,1,0,dynamic_target=True)
        entry = SrTargetNativeEntry(self._symbol('sr_target_fixture_native_helper'),TARGET,1)
        host = self._symbol(boundary_fixture(False,True))
        result = self.runner.execute(raw,function_entry=host,intercepts=(binding,),native_entries=(entry,))
        self.assertEqual((result.status,result.vector_runs),(0,8))
        self.assertEqual({tuple(e.kind for e in v.events) for v in result.results},{('return',)})
        rejected = self.runner.execute(raw,function_entry=host,intercepts=(binding,))
        self.assertEqual((rejected.status,rejected.vector_runs),(7,0))
        wrong_state = replace(entry,isa=2)
        rejected = self.runner.execute(raw,function_entry=host,intercepts=(binding,),native_entries=(wrong_state,))
        self.assertEqual((rejected.status,rejected.vector_runs),(7,0))
        with self.assertRaisesRegex(Exception,'conflicts with opaque'):
            self.runner.execute(encode_function_batch(replace(batch,intercepts=(
                *batch.intercepts,SrFunctionIntercept(TARGET,1,1,TARGET)))),
                function_entry=host,intercepts=(binding,),native_entries=(entry,))
        with self.assertRaisesRegex(Exception,'unique and ordered'):
            self.runner.execute(raw,function_entry=host,intercepts=(binding,),native_entries=(entry,entry))

    def test_resolved_native_thunk_executes_exact_helper_without_abstract_events(self):
        from tools.sr_function_native_helper_canary import helper_batch
        from tools.sr_function_dynamic_boundary_canary import boundary_fixture
        stub = self._symbol('sr_target_fixture_function_stub')
        for caller_thumb in (False, True):
            for destination_thumb in (False, True):
                batch = helper_batch(0, caller_thumb, destination_thumb, True, 'write')
                raw = encode_function_batch(batch)
                target = TARGET | int(destination_thumb)
                helper = self._symbol('sr_target_fixture_native_helper_thumb' if destination_thumb
                                      else 'sr_target_fixture_native_helper')
                entry = SrTargetNativeEntry(helper, TARGET, 2 if destination_thumb else 1)
                host = self._symbol(boundary_fixture(caller_thumb, True))
                dynamic = SrTargetIntercept(stub, 0, 1, 0, dynamic_target=True)
                expected = self.runner.execute(raw, function_entry=host,
                    intercepts=(dynamic,), native_entries=(entry,))
                binding = SrTargetIntercept(stub, TARGET, 1, target, native_thunk=True)
                actual = self.runner.execute(raw, function_entry=host,
                    intercepts=(binding,), native_entries=(entry,))
                self.assertEqual((actual.status, actual.vector_runs), (0, 8))
                self.assertEqual(replace(actual, elapsed_nanoseconds=0),
                                 replace(expected, elapsed_nanoseconds=0))
                self.assertEqual({tuple(e.kind for e in v.events) for v in actual.results},
                                 {('return',)})
                for entries in ((), (replace(entry, isa=1 if destination_thumb else 2),)):
                    rejected = self.runner.execute(raw, function_entry=host,
                        intercepts=(binding,), native_entries=entries)
                    self.assertEqual((rejected.status, rejected.vector_runs), (1, 0))
                with patch.object(self.runner, 'native_thunk_version', 0), self.assertRaisesRegex(
                        Exception, 'rebuild runner'):
                    self.runner.execute(raw, function_entry=host,
                        intercepts=(binding,), native_entries=(entry,))
        for options in (dict(kind=2), dict(dynamic_target=True), dict(patch_continuation=True),
                        dict(resume_address=4), dict(target=TARGET+4)):
            values = dict(host_address=stub, guest_address=TARGET, kind=1, target=TARGET,
                          native_thunk=True)
            values.update(options)
            with self.subTest(options=options), self.assertRaisesRegex(Exception, 'native thunk'):
                SrTargetIntercept(**values)

    def test_product_image_native_owner_set_patches_only_set_difference(self):
        image = SrProductFunctionImage(self.product_path,self.entries_path,self.runner)
        try:
            image.configure('fixture:call',native_owners=('fixture:tail',))
            with patch.object(self.runner,'patch_entries',wraps=self.runner.patch_entries) as patches:
                image.configure('fixture:tail',native_owners=('fixture:call',))
                patches.assert_not_called()
                image.configure('fixture:tail',native_owners=('fixture:return',))
                self.assertEqual(len(patches.call_args.args[0]),2)
        finally:
            image.restore()

    def test_parent_interceptions_limit_child_patches_and_restore_all_bytes(self):
        image = SrProductFunctionImage(self.product_path,self.entries_path,self.runner)
        original = {item.host_address: ctypes.string_at(item.host_address, 4)
                    for item in image.entries}
        try:
            image.prepare_interceptions()
            with patch.object(self.runner,'patch_entries',wraps=self.runner.patch_entries) as patches:
                image.prepare_interceptions()
                patches.assert_not_called()
                image.configure('fixture:call',native_owners=('fixture:tail',))
                expected = sorted((item.host_address, True)
                    for owner in ('fixture:call','fixture:tail')
                    for item in image.entries_by_function[owner])
                self.assertEqual(list(patches.call_args.args[0]), expected)
            with self.assertRaisesRegex(Exception, 'function owner is absent'):
                image.configure('fixture:absent')
            image.prepare_interceptions()
        finally:
            image.restore()
        self.assertEqual({address:ctypes.string_at(address, 4) for address in original}, original)

    def test_image_symbol_lookup_does_not_retain_ctypes_functions(self):
        image = SrProductFunctionImage(self.product_path,self.entries_path,self.runner)
        symbol = image.entries[0].symbol
        self.assertEqual(image.symbol_address(symbol), image.entries[0].host_address)
        self.assertNotIn(symbol, vars(image.native_library))
        with self.assertRaisesRegex(Exception, 'linked symbol is absent'):
            image.symbol_address('sr_absent_fixture')

    def test_signal_unwind_restores_host_floating_environment_on_every_exit(self) -> None:
        from tools.sr_function_dynamic_boundary_canary import boundary_batch
        get_fpcr = self.product.sr_target_fixture_read_fpcr
        get_fpsr = self.product.sr_target_fixture_read_fpsr
        setter = self.product.sr_target_fixture_write_host_fpenv
        get_fpcr.restype = get_fpsr.restype = ctypes.c_uint64
        setter.argtypes = (ctypes.c_uint64, ctypes.c_uint64)
        setter.restype = None
        original = (get_fpcr(), get_fpsr())
        entry = self._symbol('sr_target_fixture_fpenv_boundary')
        stub = self._symbol('sr_target_fixture_function_stub')
        try:
            for mode in (0, 0x400000, 0x800000, 0xc00000):
                for exit_kind in ('noreturn', 'fault', 'internal_failure', 'event_limit', 'return'):
                    with self.subTest(mode=mode, exit_kind=exit_kind):
                        batch = boundary_batch(0, 5 if exit_kind == 'noreturn' else 1, False, False, False)
                        if exit_kind == 'event_limit':
                            batch = replace(batch, max_events_per_vector=1)
                        binding = SrTargetIntercept(stub, TARGET, batch.intercepts[1].intercept_kind, TARGET)
                        bindings = () if exit_kind in ('fault', 'internal_failure') else (binding,)
                        # Unbound interceptor BRK is a controlled internal failure.
                        setter(mode, 0x10)
                        before = (get_fpcr(), get_fpsr())
                        selected_entry = self._symbol('sr_target_fixture_fpenv_'+exit_kind) if exit_kind in ('fault', 'return') else entry
                        result = self.runner.execute(encode_function_batch(batch), function_entry=selected_entry, intercepts=bindings)
                        after = (get_fpcr(), get_fpsr())
                        setter(*original)
                        self.assertEqual(after, before)
                        self.assertEqual(result.status, 0 if exit_kind in ('noreturn', 'fault', 'return') else 6 if exit_kind == 'event_limit' else 7)
        finally:
            setter(*original)

    @classmethod
    def setUpClass(cls) -> None:
        cls._temporary = tempfile.TemporaryDirectory(prefix="armport-sr-target-")
        root = Path(cls._temporary.name)
        output = root / "libsr_function_target_test.so"
        fixture = Path(__file__).resolve().parent / "fixtures/sr_function_target_fixture.S"
        build_native_function_target(output)
        cls.runner = NativeFunctionTargetRunner(output)
        cls.runner_contract = (
            cls.runner._library.sr_function_target_abi_version_v1(),
            cls.runner._library.sr_function_target_execution_semantics_version_v1(),
        )
        compiler = shutil.which("gcc")
        if compiler is None:
            raise unittest.SkipTest("native AArch64 compiler is unavailable")
        product = root / "libsr_function_target_fixture.so"
        subprocess.run(
            [
                compiler, "-shared", "-fPIC", "-nostdlib", "-march=armv8-a",
                "-Wl,-Bsymbolic,--build-id=none", str(fixture), "-o", str(product),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        cls.product = ctypes.CDLL(str(product))
        cls.product_path = product
        cls.entries_path = root / "entries.jsonl"
        cls.entries_path.write_text("".join(
            json.dumps({
                "kind": "primary_function_entry",
                "function": f"fixture:{name}",
                "guest": FUNCTION_PAGE + index * 4,
                "symbol": f"sr_f_{FUNCTION_PAGE + index * 4:08x}",
            }, sort_keys=True) + "\n"
            for index, name in enumerate((
                "return", "call", "tail", "svc_import",
                "dynamic_call", "unowned_dynamic_call",
            ))
        ), encoding="utf-8")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._temporary.cleanup()

    def _symbol(self, name: str) -> int:
        return int(ctypes.cast(getattr(self.product, name), ctypes.c_void_p).value)

    def test_runner_exports_current_contract(self) -> None:
        self.assertEqual(self.runner_contract, (1, 6))

    def test_architectural_undefined_marker_reports_guest_sigill(self) -> None:
        sentinel = SrFunctionIntercept(SENTINEL, 1, SR_FUNCTION_INTERCEPT_SENTINEL, SENTINEL)
        encoded = source_canary_batch(900, bytes.fromhex("0201f0ec"), (sentinel,))
        result = self.runner.execute(encoded,
            function_entry=self._symbol("sr_target_fixture_guest_undefined"), intercepts=())
        self.assertEqual((result.status, result.vector_runs), (0, 8))
        for vector in result.results:
            self.assertEqual(vector.events, ())
            self.assertEqual(vector.final.memory_delta, ())
            self.assertEqual((vector.final.outcome, vector.final.signal_number),
                             (3, signal.SIGILL))
            self.assertEqual((vector.final.guest_pc, vector.final.core[15],
                              vector.final.fault_guest_address), (FUNCTION_PAGE,) * 3)

    def test_bounded_fixture_zero_heap_and_scalar_arguments_without_relaxing_limits(self) -> None:
        raw = bytearray(canaries()[0][1])
        struct.pack_into('<I', raw, 16, 1)
        result = self.runner.execute(raw, function_entry=self._symbol('sr_target_fixture_bounded_heap_load'), intercepts=())
        self.assertEqual(result.status, 0)
        self.assertEqual(result.vector_runs, 8)
        for index, vector in enumerate(result.results):
            self.assertEqual(vector.final.core[0], 0)
            self.assertEqual(vector.final.core[1], (0, 1, 2, 7, 8, 15, 16, 31)[index])
            self.assertEqual(len(vector.events), 1)
        limited = bytearray(next(data for label, data, _ in canaries() if label == 'call'))
        struct.pack_into('<I', limited, 16, 1)
        struct.pack_into('<I', limited, 12 * 4, 1)
        struct.pack_into('<I', limited, 28 * 4, 1)
        rejected = self.runner.execute(limited, function_entry=self._symbol('sr_target_fixture_call'),
                                       intercepts=self._bindings('call'))
        self.assertEqual((rejected.status, rejected.vector_runs), (6, 0))
        struct.pack_into('<I', raw, 16, 3)
        with self.assertRaisesRegex(Exception, 'unsupported input profile'):
            self.runner.execute(raw, function_entry=self._symbol('sr_target_fixture_return'), intercepts=())

    def test_entry_adapter_copies_bounded_r1_into_r0_and_rejects_other_adapter_code(self):
        sentinel = SrFunctionIntercept(SENTINEL, 1, SR_FUNCTION_INTERCEPT_SENTINEL, SENTINEL)
        code = bytes.fromhex("010080e21eff2fe1")
        plain = SrFunctionBatch(
            function_id=1, function_entry=FUNCTION_PAGE, function_low=FUNCTION_PAGE,
            function_high=FUNCTION_PAGE + len(code), return_sentinel=SENTINEL,
            vector_seed=0xB300_0000_0000_0001, first_vector_index=0, vector_count=8,
            pages=(page(SENTINEL), page(FUNCTION_PAGE, code), SrFunctionPage(STACK, None, size=4096),
                   SrFunctionPage(HEAP, None, size=4096)),
            intercepts=(sentinel,), call_returns=(), stack_low=STACK, stack_high=STACK + 4096,
            heap_low=HEAP, heap_high=HEAP + 4096, max_events_per_vector=8,
            input_profile='bounded-arguments-v1')
        entry = self._symbol("sr_target_fixture_return")
        self.assertEqual(self.runner.entry_adapter_version, 1)
        unchanged = self.runner.execute(encode_function_batch(plain), function_entry=entry, intercepts=())
        adapted = encode_function_batch(replace(plain, entry_argument_adapter=True))
        result = self.runner.execute(adapted, function_entry=entry, intercepts=())
        self.assertEqual((unchanged.status, result.status, result.vector_runs), (0, 0, 8))
        for before, vector in zip(unchanged.results, result.results, strict=True):
            self.assertGreaterEqual(before.final.core[0], HEAP + 1)
            self.assertIn(vector.final.core[1], (0, 1, 2, 7, 8, 15, 16, 31, 32, 63, 127, 255))
            self.assertEqual(vector.final.core[0], vector.final.core[1] + 1)
        stub = struct.pack("<3I", 0xE1A00001, 0xE51FF004, FUNCTION_PAGE)
        self.assertEqual(adapted.count(stub), 1)
        for forged in (struct.pack("<3I", 0xE1A00002, 0xE51FF004, FUNCTION_PAGE),
                       struct.pack("<3I", 0xE1A00001, 0xE51FF004, SENTINEL)):
            rejected = self.runner.execute(adapted.replace(stub, forged), function_entry=entry, intercepts=())
            self.assertEqual((rejected.status, rejected.vector_runs), (1, 0))

    def test_bounded_stack_argument_fixture_reads_edges_and_rejects_unavailable_profile(self):
        raw = bytearray(canaries()[0][1])
        struct.pack_into('<I',raw,16,2)
        result = self.runner.execute(raw,function_entry=self._symbol('sr_target_fixture_bounded_stack_load'),intercepts=())
        self.assertEqual((result.status,result.vector_runs),(0,8))
        edges = (0,1,2,7,8,15,16,31,32,63,127,255)
        for index,vector in enumerate(result.results):
            expected = 0 if index == 0 else edges[(index-1)%12]
            self.assertEqual(vector.final.core[0],expected)
            words = struct.unpack('<16I',vector.events[0].stack)
            self.assertTrue(all(value <= 255 for value in words))
            if index == 0:self.assertEqual(words,(0,)*16)
        with patch.object(self.runner,'stack_argument_profile_version',0),patch.object(self.runner,'_execute') as execute:
            with self.assertRaisesRegex(Exception,'unsupported input profile'):
                self.runner.execute(raw,function_entry=self._symbol('sr_target_fixture_bounded_stack_load'),intercepts=())
            execute.assert_not_called()


    def test_mutable_input_and_reused_scratch_preserve_results_and_limits(self) -> None:
        raw = canaries()[0][1]
        entry = self._symbol("sr_target_fixture_return")
        expected = self.runner.execute(raw, function_entry=entry, intercepts=())
        buffer = self.runner._output_buffer
        actual = self.runner.execute(bytearray(raw), function_entry=entry, intercepts=())
        self.assertEqual(replace(expected, elapsed_nanoseconds=0), replace(actual, elapsed_nanoseconds=0))
        self.assertIs(buffer, self.runner._output_buffer)
        limited = bytearray(raw)
        struct.pack_into("<I", limited, 29 * 4, 96)
        failed = self.runner.execute(limited, function_entry=entry, intercepts=())
        self.assertEqual(failed.status, 5)
        self.assertEqual(failed.vector_runs, 0)
        recovered = self.runner.execute(raw, function_entry=entry, intercepts=())
        self.assertEqual(replace(expected, elapsed_nanoseconds=0), replace(recovered, elapsed_nanoseconds=0))

    def test_concurrent_scratch_use_fails_before_mutating_buffers(self) -> None:
        self.runner._execution_lock.acquire()
        try:
            with self.assertRaisesRegex(Exception, "already executing"):
                self.runner.execute(canaries()[0][1], function_entry=1, intercepts=())
        finally:
            self.runner._execution_lock.release()

    def test_adjacent_mapping_runs_preserve_readonly_guard_and_dirty_pages(self) -> None:
        entry = self._symbol("sr_target_fixture_write_guest")
        access = self._symbol("sr_target_fixture_write_guest_access")
        for permissions, guard in ((1, False), (3, False), (0, True)):
            with self.subTest(permissions=permissions, guard=guard):
                pages = tuple(sorted((
                    page(SENTINEL), page(FUNCTION_PAGE),
                    SrFunctionPage(0x14002000, bytes(4096), permissions=1),
                    SrFunctionPage(0x14003000, None if guard else bytes(4096),
                                   size=4096, permissions=permissions, guard=guard),
                    SrFunctionPage(0x14004000, bytes(4096), permissions=3),
                    SrFunctionPage(STACK, None, size=4096),
                    SrFunctionPage(HEAP, None, size=4096),
                ), key=lambda x:x.guest_address))
                batch = SrFunctionBatch(
                    93, FUNCTION_PAGE, FUNCTION_PAGE, FUNCTION_PAGE + 8, SENTINEL,
                    123, 0, 3, pages,
                    (SrFunctionIntercept(SENTINEL, 1, SR_FUNCTION_INTERCEPT_SENTINEL, SENTINEL),),
                    (), STACK, STACK + 4096, HEAP, HEAP + 4096,
                )
                result = self.runner.execute(
                    encode_function_batch(batch), function_entry=entry, intercepts=(),
                    pc_map=(SrTargetPcRange(access, access + 4, FUNCTION_PAGE + 4),),
                )
                self.assertEqual((result.status, result.vector_runs), (0, 3))
                for vector in result.results:
                    self.assertEqual(vector.final.signal_number, 0 if permissions == 3 else signal.SIGSEGV)
                    if permissions == 3:
                        self.assertTrue(vector.final.memory_delta)
                        self.assertTrue(all(0x14003000 <= addr < 0x14003004
                                            for addr, _ in vector.final.memory_delta))
                    else:
                        self.assertEqual(vector.final.fault_guest_address, 0x14003000)

    def test_dirty_worklist_preserves_byte_order_rearming_and_multivector_reset(self) -> None:
        pages = tuple(sorted((page(SENTINEL), page(FUNCTION_PAGE),
            SrFunctionPage(0x14003000, bytes(4096)),
            SrFunctionPage(0x14004000, bytes(8192)),
            SrFunctionPage(0x14006000, None, size=4096, permissions=0, guard=True),
            SrFunctionPage(STACK, None, size=4096),
            SrFunctionPage(HEAP, None, size=4096)), key=lambda p:p.guest_address))
        batch = SrFunctionBatch(91, FUNCTION_PAGE, FUNCTION_PAGE, FUNCTION_PAGE+16, SENTINEL,
            123, 0, 3, pages,
            (SrFunctionIntercept(SENTINEL, 1, SR_FUNCTION_INTERCEPT_SENTINEL, SENTINEL),
             SrFunctionIntercept(TARGET, 1, SR_FUNCTION_INTERCEPT_FUNCTION, TARGET)),
            (FUNCTION_PAGE+8,), STACK, STACK+4096, HEAP, HEAP+4096)
        result = self.runner.execute(encode_function_batch(batch),
            function_entry=self._symbol("sr_target_fixture_dirty_order"), intercepts=self._bindings("call"))
        self.assertEqual((result.status, result.vector_runs), (0, 3))
        for vector in result.results:
            self.assertEqual(vector.events[0].memory_delta,
                ((0x14003000, 1), (0x14004000, 1), (0x14005000, 1)))
            self.assertEqual(vector.events[1].memory_delta, ((0x14005000, 2),))

    def _bindings(self, label: str) -> tuple[SrTargetIntercept, ...]:
        bindings = []
        if label in {"call", "tail"}:
            bindings.append(SrTargetIntercept(
                self._symbol("sr_target_fixture_function_stub"),
                TARGET,
                SR_FUNCTION_INTERCEPT_FUNCTION,
                TARGET,
            ))
        if label == "svc-import":
            svc_return = self._symbol(
                "sr_target_fixture_svc_call_return"
            )
            bindings.extend((
                SrTargetIntercept(
                    self._symbol("sr_target_fixture_svc_stub"),
                    FUNCTION_PAGE + 4,
                    SR_FUNCTION_INTERCEPT_SVC,
                    FUNCTION_PAGE + 4,
                    resume_address=FUNCTION_PAGE + 0x100,
                    caller_return_address=svc_return + 4,
                ),
                SrTargetIntercept(
                    self._symbol("sr_target_fixture_svc_stub"),
                    FUNCTION_PAGE + 4,
                    SR_FUNCTION_INTERCEPT_SVC,
                    FUNCTION_PAGE + 4,
                    resume_address=FUNCTION_PAGE + 8,
                    caller_return_address=svc_return,
                ),
                SrTargetIntercept(
                    self._symbol("sr_target_fixture_import_stub"),
                    IMPORT,
                    SR_FUNCTION_INTERCEPT_IMPORT,
                    IMPORT,
                ),
            ))
        return tuple(sorted(
            bindings,
            key=lambda item: (item.host_address, item.caller_return_address),
        ))

    def test_product_style_fixtures_cover_every_event_shape(self) -> None:
        entries = {
            "return": "sr_target_fixture_return",
            "call": "sr_target_fixture_call",
            "tail": "sr_target_fixture_tail",
            "svc-import": "sr_target_fixture_svc_import",
        }
        for label, batch, expected in canaries():
            with self.subTest(label=label):
                result = self.runner.execute(
                    batch,
                    function_entry=self._symbol(entries[label]),
                    intercepts=self._bindings(label),
                )
                self.assertEqual(result.status, 0)
                self.assertEqual(result.vector_runs, 8)
                self.assertEqual(
                    {tuple(event.kind for event in item.events) for item in result.results},
                    {expected},
                )
                self.assertEqual(
                    {item.final.guest_pc for item in result.results},
                    {0x0001_0000},
                )
                self.assertEqual(
                    {item.final.core[15] for item in result.results},
                    {0x0001_0000},
                )
                if label == "svc-import":
                    self.assertEqual(
                        {item.events[0].resume_address for item in result.results},
                        {FUNCTION_PAGE + 8},
                    )

    def test_inaccessible_escape_guard_is_admitted_without_mapping_data(self) -> None:
        sentinel = SrFunctionIntercept(
            SENTINEL, 1, SR_FUNCTION_INTERCEPT_SENTINEL, SENTINEL,
        )
        batch = SrFunctionBatch(
            function_id=91,
            function_entry=FUNCTION_PAGE,
            function_low=FUNCTION_PAGE,
            function_high=FUNCTION_PAGE + 8,
            return_sentinel=SENTINEL,
            vector_seed=91,
            first_vector_index=0,
            vector_count=1,
            pages=tuple(sorted((
                page(SENTINEL),
                page(FUNCTION_PAGE, bytes.fromhex("010080e21eff2fe1")),
                SrFunctionPage(STACK, None, size=4096),
                SrFunctionPage(HEAP, None, size=4096),
                SrFunctionPage(
                    0xE9DB_C000, None, size=4096,
                    permissions=0, guard=True,
                ),
            ), key=lambda item: item.guest_address)),
            intercepts=(sentinel,),
            call_returns=(),
            stack_low=STACK,
            stack_high=STACK + 4096,
            heap_low=HEAP,
            heap_high=HEAP + 4096,
        )
        result = self.runner.execute(
            encode_function_batch(batch),
            function_entry=self._symbol("sr_target_fixture_return"),
            intercepts=(),
        )
        self.assertEqual((result.status, result.vector_runs), (0, 1))

    def test_structure_fault_classification_preserves_source_alignment_width(self) -> None:
        sentinel = SrFunctionIntercept(SENTINEL, 1, SR_FUNCTION_INTERCEPT_SENTINEL, SENTINEL)
        encoded = source_canary_batch(92, bytes.fromhex("010080e21eff2fe1"), (sentinel,))
        for operation in ("load", "store"):
            name = "sr_target_fixture_structure_fault_" + operation
            access = self._symbol(name + "_access")
            for alignment in (1, 2, 4, 8, 16, 32):
                with self.subTest(operation=operation, alignment=alignment):
                    result = self.runner.execute(
                        encoded, function_entry=self._symbol(name), intercepts=(),
                        pc_map=(SrTargetPcRange(access, access + 4, FUNCTION_PAGE + 4, alignment),),
                    )
                    self.assertEqual((result.status, result.vector_runs), (0, 8))
                    self.assertEqual({r.final.signal_number for r in result.results}, {
                        signal.SIGSEGV if alignment == 1 else signal.SIGBUS,
                    })
                    self.assertEqual({r.final.guest_pc for r in result.results}, {FUNCTION_PAGE + 4})
                    self.assertEqual({r.final.fault_guest_address for r in result.results}, {0xFFFFFFFF})

    def test_mapped_alignment_trap_takes_its_guest_pc_from_the_pc_map(self) -> None:
        sentinel = SrFunctionIntercept(SENTINEL, 1, SR_FUNCTION_INTERCEPT_SENTINEL, SENTINEL)
        encoded = source_canary_batch(92, bytes.fromhex("010080e21eff2fe1"), (sentinel,))
        start = self._symbol("sr_target_fixture_mapped_alignment")
        access = self._symbol("sr_target_fixture_mapped_alignment_access")
        for pc_map, guest_pc in (((SrTargetPcRange(access, access + 4, FUNCTION_PAGE + 4),),
                                  FUNCTION_PAGE + 4), ((), 0xFFFFFFFF)):
            result = self.runner.execute(encoded, function_entry=start, intercepts=(), pc_map=pc_map)
            self.assertEqual((result.status, result.vector_runs), (0, 8))
            self.assertEqual({r.final.signal_number for r in result.results}, {signal.SIGBUS})
            self.assertEqual({r.final.fault_guest_address for r in result.results}, {0x402})
            self.assertEqual({r.final.guest_pc for r in result.results}, {guest_pc})
            self.assertEqual({r.final.core[15] for r in result.results}, {guest_pc})

    def test_high_guard_fault_recovers_the_wrapped_guest_address(self) -> None:
        sentinel = SrFunctionIntercept(SENTINEL, 1, SR_FUNCTION_INTERCEPT_SENTINEL, SENTINEL)
        encoded = source_canary_batch(92, bytes.fromhex("a41185e51eff2fe1"), (sentinel,))
        start = self._symbol("sr_target_fixture_wrap_fault")
        access = self._symbol("sr_target_fixture_wrap_fault_access")
        for pc_map, expected in (((), 0xffffffff),
                                 ((SrTargetPcRange(access, access+4, FUNCTION_PAGE),), 419)):
            result = self.runner.execute(encoded, function_entry=start, intercepts=(), pc_map=pc_map)
            self.assertEqual((result.status, result.vector_runs), (0, 8))
            self.assertEqual({r.final.signal_number for r in result.results}, {signal.SIGSEGV})
            self.assertEqual({r.final.fault_guest_address for r in result.results}, {expected})
            self.assertTrue(all(not r.final.memory_delta for r in result.results))

    def test_dynamic_dispatch_accepts_only_predeclared_source_target(self) -> None:
        call_batch = next(batch for label, batch, _ in canaries() if label == "call")
        binding = SrTargetIntercept(
            self._symbol("sr_target_fixture_function_stub"),
            0,
            SR_FUNCTION_INTERCEPT_FUNCTION,
            0,
            dynamic_target=True,
        )
        admitted = self.runner.execute(
            call_batch,
            function_entry=self._symbol("sr_target_fixture_dynamic_call"),
            intercepts=(binding,),
        )
        self.assertEqual(admitted.status, 0)
        self.assertEqual(
            {tuple(event.kind for event in item.events) for item in admitted.results},
            {("call", "return")},
        )
        # Unknown mapped executable destinations are still unsupported;
        # the general fetch-fault rule must not manufacture a success here.
        # This fixture's unowned destination is Thumb 0x1400dead. Mark its
        # containing descriptor executable by constructing a new batch.
        batch = SrFunctionBatch(92, FUNCTION_PAGE, FUNCTION_PAGE, FUNCTION_PAGE+16, SENTINEL,
            123, 0, 3, tuple(sorted((page(SENTINEL), page(FUNCTION_PAGE),
                page(0x1400D000), SrFunctionPage(STACK,None,size=4096),
                SrFunctionPage(HEAP,None,size=4096)), key=lambda p:p.guest_address)),
            (SrFunctionIntercept(SENTINEL,1,SR_FUNCTION_INTERCEPT_SENTINEL,SENTINEL),
             SrFunctionIntercept(TARGET,1,SR_FUNCTION_INTERCEPT_FUNCTION,TARGET)),
            (FUNCTION_PAGE+8,), STACK, STACK+4096, HEAP, HEAP+4096)
        rejected = self.runner.execute(
            encode_function_batch(batch),
            function_entry=self._symbol(
                "sr_target_fixture_unowned_dynamic_call"
            ),
            intercepts=(binding,),
        )
        self.assertEqual(rejected.status, 7)
        self.assertEqual(rejected.vector_runs, 0)
        self.assertEqual(self.runner.last_failure_context["reason"], "unadmitted_dynamic_target")

    def test_dynamic_boundaries_reuse_static_roles_targets_and_callee_results(self) -> None:
        from tools.sr_function_dynamic_boundary_canary import boundary_batch, boundary_fixture, cases
        stub = self._symbol('sr_target_fixture_function_stub')
        dynamic = SrTargetIntercept(stub,0,1,0,dynamic_target=True)
        for index,shape in enumerate(cases()):
            with self.subTest(shape=shape):
                batch = boundary_batch(index,*shape)
                raw = encode_function_batch(batch)
                boundary = batch.intercepts[1]
                entry = self._symbol(boundary_fixture(shape[1],shape[3]))
                actual = self.runner.execute(raw,function_entry=entry,intercepts=(dynamic,))
                expected = self.runner.execute(raw,function_entry=entry,intercepts=(
                    SrTargetIntercept(stub,boundary.guest_address,boundary.intercept_kind,boundary.target),))
                self.assertEqual((actual.status,actual.vector_runs),(0,8))
                self.assertEqual(replace(actual,elapsed_nanoseconds=0),replace(expected,elapsed_nanoseconds=0))
                event = 'import' if shape[0]==2 else 'call' if shape[3] else 'tail_call'
                for vector in actual.results:
                    self.assertEqual(tuple(e.kind for e in vector.events),(event,'return'))
                    self.assertEqual(vector.events[0].target,boundary.target)

    def test_dynamic_boundaries_reject_wrong_isa_unsupported_roles_and_bad_call_links(self) -> None:
        from tools.sr_function_dynamic_boundary_canary import boundary_batch, boundary_fixture
        stub = self._symbol('sr_target_fixture_function_stub')
        dynamic = SrTargetIntercept(stub,0,1,0,dynamic_target=True)
        for kind in (1,2):
            for caller_thumb in (False,True):
                batch = boundary_batch(0,kind,caller_thumb,False,True)
                entry = self._symbol(boundary_fixture(caller_thumb,True))
                invalid_link = self.runner.execute(encode_function_batch(replace(batch,call_returns=())),
                    function_entry=entry,intercepts=(dynamic,))
                self.assertEqual((invalid_link.status,invalid_link.vector_runs),(7,0))
                self.assertEqual(self.runner.last_failure_context['reason'],'invalid_call_link')
                for replacement in (SrFunctionIntercept(TARGET,2,kind,TARGET|1),
                                    SrFunctionIntercept(TARGET,1,3,TARGET)):
                    with self.subTest(kind=kind,caller_thumb=caller_thumb,role=replacement.intercept_kind):
                        raw=encode_function_batch(replace(batch,intercepts=(batch.intercepts[0],replacement)))
                        result=self.runner.execute(raw,function_entry=entry,intercepts=(dynamic,))
                        if replacement.intercept_kind == 3:
                            # Both ARM32 prepare_intercepts and A64's source
                            # image preparation reject a non-SVC opcode at a
                            # declared SVC site before dynamic dispatch runs.
                            self.assertEqual((result.status,result.vector_runs),(1,0))
                        else:
                            self.assertEqual((result.status,result.vector_runs),(7,0))
                            self.assertEqual(self.runner.last_failure_context['reason'],'unadmitted_dynamic_target')

    def test_dynamic_boundary_table_validation_rejects_noncanonical_and_conflicting_inputs(self) -> None:
        from tools.sr_function_dynamic_boundary_canary import boundary_batch
        raw=encode_function_batch(boundary_batch(0,2,False,False,True))
        header=struct.unpack_from('<16I2Q12I',raw)
        offset=header[19]
        mutations=[]
        reversed_table=bytearray(raw)
        reversed_table[offset:offset+32]=raw[offset+16:offset+32]+raw[offset:offset+16]
        mutations.append(reversed_table)
        duplicate=bytearray(raw)
        duplicate[offset+16:offset+32]=raw[offset:offset+16]
        mutations.append(duplicate)
        for relative,value in ((20,0),(24,7),(16,TARGET+2),(0,SENTINEL+4),(8,1),(16,SENTINEL)):
            mutated=bytearray(raw)
            struct.pack_into('<I',mutated,offset+relative,value)
            mutations.append(mutated)
        binding=SrTargetIntercept(self._symbol('sr_target_fixture_function_stub'),0,1,0,dynamic_target=True)
        for index,mutated in enumerate(mutations):
            with self.subTest(mutation=index):
                result=self.runner.execute(mutated,
                    function_entry=self._symbol('sr_target_fixture_boundary_arm_call'),intercepts=(binding,))
                self.assertEqual((result.status,result.vector_runs),(1,0))

    def test_dynamic_terminal_boundaries_publish_return_without_callee_or_resume(self) -> None:
        from tools.sr_function_dynamic_boundary_canary import boundary_batch, boundary_fixture, terminal_cases
        binding=SrTargetIntercept(self._symbol('sr_target_fixture_function_stub'),0,1,0,dynamic_target=True)
        for index,shape in enumerate(terminal_cases()):
            with self.subTest(shape=shape):
                batch=boundary_batch(index,*shape)
                result=self.runner.execute(encode_function_batch(batch),
                    function_entry=self._symbol(boundary_fixture(shape[1],shape[3])),intercepts=(binding,))
                self.assertEqual((result.status,result.vector_runs),(0,8))
                for vector in result.results:
                    self.assertEqual(tuple(e.kind for e in vector.events),('return',))
                    event=vector.events[0]
                    self.assertEqual(event.target,batch.intercepts[0].target)
                    self.assertEqual(event.resume_address,0)
                    self.assertEqual(event.arguments[2],SENTINEL|int(shape[2]))
                    self.assertEqual(vector.final.guest_pc,SENTINEL)
                    self.assertEqual(vector.final.core[15],SENTINEL)
                    self.assertEqual(vector.final.core[:4],event.arguments)
                    if shape[3]:
                        self.assertEqual(vector.final.core[14],batch.call_returns[0])
                        self.assertTrue(event.memory_delta)

    def test_noreturn_boundaries_stop_without_callee_clobbers_or_return_events(self) -> None:
        from tools.sr_function_dynamic_boundary_canary import boundary_batch, boundary_fixture, noreturn_cases
        stub = self._symbol('sr_target_fixture_function_stub')
        dynamic = SrTargetIntercept(stub, 0, 1, 0, dynamic_target=True)
        self.assertEqual(self.runner.noreturn_boundary_version, 1)
        for index, shape in enumerate(noreturn_cases()):
            with self.subTest(shape=shape):
                batch = boundary_batch(index, *shape)
                boundary = batch.intercepts[1]
                raw = encode_function_batch(batch)
                entry = self._symbol(boundary_fixture(shape[1], shape[3]))
                actual = self.runner.execute(raw, function_entry=entry, intercepts=(dynamic,))
                direct = self.runner.execute(raw, function_entry=entry, intercepts=(
                    SrTargetIntercept(stub, boundary.guest_address, boundary.intercept_kind, boundary.target),))
                self.assertEqual((actual.status, actual.vector_runs), (0, 8))
                self.assertEqual(replace(actual, elapsed_nanoseconds=0), replace(direct, elapsed_nanoseconds=0))
                for vector in actual.results:
                    self.assertEqual(tuple(e.kind for e in vector.events),
                                     ('import' if shape[0] == 6 else 'call' if shape[3] else 'tail_call',))
                    event = vector.events[0]
                    self.assertEqual((event.target, event.resume_address), (boundary.target, 0))
                    self.assertEqual(vector.final.outcome, 5)
                    self.assertEqual(vector.final.signal_number, 0)
                    self.assertEqual(vector.final.trap_code, 0)
                    self.assertEqual(vector.final.guest_pc, TARGET)
                    self.assertEqual(vector.final.core[15], TARGET)
                    self.assertEqual(vector.final.core[:4], event.arguments)
                    self.assertEqual(vector.final.memory_delta, event.memory_delta)
                    self.assertEqual(vector.final.core[14], batch.call_returns[0] if shape[3] else SENTINEL)

    def test_noreturn_boundaries_preserve_link_stack_limits_and_feature_rejection(self) -> None:
        from tools.sr_function_dynamic_boundary_canary import boundary_batch, boundary_fixture
        dynamic = SrTargetIntercept(self._symbol('sr_target_fixture_function_stub'), 0, 1, 0, dynamic_target=True)
        entry = self._symbol(boundary_fixture(False, True))
        for kind in (5, 6):
            batch = boundary_batch(0, kind, False, False, True)
            result = self.runner.execute(encode_function_batch(replace(batch, max_events_per_vector=1)),
                                         function_entry=entry, intercepts=(dynamic,))
            self.assertEqual((result.status, result.vector_runs), (0, 8))
            result = self.runner.execute(encode_function_batch(replace(batch, call_returns=())),
                                         function_entry=entry, intercepts=(dynamic,))
            self.assertEqual((result.status, result.vector_runs), (7, 0))
            self.assertEqual(self.runner.last_failure_context['reason'], 'invalid_call_link')
            invalid = replace(batch, pages=tuple(replace(p, permissions=2) if p.guest_address == STACK else p
                                                 for p in batch.pages))
            result = self.runner.execute(encode_function_batch(invalid), function_entry=entry, intercepts=(dynamic,))
            self.assertEqual((result.status, result.vector_runs), (7, 0))
            self.assertEqual(self.runner.last_failure_context['reason'], 'inaccessible_event_stack')
            with patch.object(self.runner, 'noreturn_boundary_version', 0):
                with self.assertRaisesRegex(Exception, 'noreturn boundary is unavailable'):
                    self.runner.execute(encode_function_batch(batch), function_entry=entry, intercepts=(dynamic,))

    def test_dynamic_terminal_boundaries_preserve_stack_validation_and_event_limits(self) -> None:
        from tools.sr_function_dynamic_boundary_canary import boundary_batch, boundary_fixture
        batch=boundary_batch(0,4,False,False,True)
        binding=SrTargetIntercept(self._symbol('sr_target_fixture_function_stub'),0,1,0,dynamic_target=True)
        # A terminal branch is not a call: no declared return link is needed.
        result=self.runner.execute(encode_function_batch(replace(batch,call_returns=(),max_events_per_vector=1)),
            function_entry=self._symbol(boundary_fixture(False,True)),intercepts=(binding,))
        self.assertEqual((result.status,result.vector_runs),(0,8))
        invalid=replace(batch,pages=tuple(replace(p,permissions=2) if p.guest_address==STACK else p for p in batch.pages))
        result=self.runner.execute(encode_function_batch(invalid),
            function_entry=self._symbol(boundary_fixture(False,True)),intercepts=(binding,))
        self.assertEqual((result.status,result.vector_runs),(7,0))
        self.assertEqual(self.runner.last_failure_context['reason'],'inaccessible_return_stack')

    def test_dynamic_fetch_faults_unmapped_nx_and_guards_but_not_unknown_executable(self) -> None:
        binding = SrTargetIntercept(self._symbol("sr_target_fixture_function_stub"), 0,
            SR_FUNCTION_INTERCEPT_FUNCTION, 0, dynamic_target=True)
        for target, fault in ((0,0), (1,0), (0xE9DBC000,0xE9DBC000),
                              (0xE9DBC001,0xE9DBC000), (STACK,STACK), (HEAP,HEAP),
                              (0x14003000,0x14003000), (FUNCTION_PAGE,None)):
            with self.subTest(target=hex(target)):
                batch = SrFunctionBatch(94, FUNCTION_PAGE, FUNCTION_PAGE, FUNCTION_PAGE+12, SENTINEL,
                    123,0,3,tuple(sorted((page(SENTINEL),page(FUNCTION_PAGE),
                        SrFunctionPage(0x14002000,struct.pack('<I',target)+bytes(4092),permissions=1),
                        SrFunctionPage(0x14003000,None,size=4096,permissions=0,guard=True),
                        SrFunctionPage(STACK,None,size=4096),SrFunctionPage(HEAP,None,size=4096)),
                        key=lambda p:p.guest_address)),
                    (SrFunctionIntercept(SENTINEL,1,SR_FUNCTION_INTERCEPT_SENTINEL,SENTINEL),),
                    (FUNCTION_PAGE+8,),STACK,STACK+4096,HEAP,HEAP+4096)
                result = self.runner.execute(encode_function_batch(batch),
                    function_entry=self._symbol("sr_target_fixture_dynamic_fetch"),intercepts=(binding,))
                if fault is None:
                    self.assertEqual((result.status,result.vector_runs),(7,0))
                else:
                    self.assertEqual((result.status,result.vector_runs),(0,3))
                    for vector in result.results:
                        self.assertEqual(vector.events,())
                        self.assertEqual((vector.final.outcome,vector.final.signal_number),(3,signal.SIGSEGV))
                        self.assertEqual((vector.final.guest_pc,vector.final.core[15],vector.final.fault_guest_address),
                                         (fault,fault,fault))
                    self.assertIsNone(self.runner.last_failure_context)

    def test_dynamic_a32_alignment_fault_precedes_mapping_and_thumb_bit1_is_not_alignment(self) -> None:
        from tools.sr_function_dynamic_fetch_canary import fetch_batch
        binding = SrTargetIntercept(self._symbol("sr_target_fixture_function_stub"), 0,
            SR_FUNCTION_INTERCEPT_FUNCTION, 0, dynamic_target=True)
        # Vary addresses and page roles, including known executable memory:
        # this is a target-state rule, not a rule keyed to a failed function.
        targets = (2, 3, 0xA3218002, 0xA3218003, STACK+2, HEAP+2,
                   FUNCTION_PAGE+2, FUNCTION_PAGE, FUNCTION_PAGE+3)
        for index,target in enumerate(targets):
            with self.subTest(target=hex(target)):
                result = self.runner.execute(encode_function_batch(fetch_batch(index,target)),
                    function_entry=self._symbol("sr_target_fixture_dynamic_fetch"),intercepts=(binding,))
                if target in (FUNCTION_PAGE,FUNCTION_PAGE+3):
                    self.assertEqual((result.status,result.vector_runs),(7,0))
                    self.assertEqual(self.runner.last_failure_context["reason"],"unadmitted_dynamic_target")
                    continue
                self.assertEqual((result.status,result.vector_runs),(0,8))
                expected_signal = signal.SIGBUS if target & 3 == 2 else signal.SIGSEGV
                for vector in result.results:
                    self.assertEqual(vector.events,())
                    self.assertEqual((vector.final.outcome,vector.final.signal_number),(3,expected_signal))
                    self.assertEqual((vector.final.guest_pc,vector.final.core[15],vector.final.fault_guest_address),
                                     (target & ~1,)*3)
                self.assertIsNone(self.runner.last_failure_context)

    def test_unbound_harness_trap_fails_closed(self) -> None:
        call_batch = next(batch for label, batch, _ in canaries() if label == "call")
        result = self.runner.execute(
            call_batch,
            function_entry=self._symbol("sr_target_fixture_call"),
            intercepts=(),
        )
        self.assertEqual(result.status, 7)
        self.assertEqual(result.vector_runs, 0)

    def test_per_vector_event_limit_takes_priority_over_output_capacity(self) -> None:
        call_batch = next(batch for label, batch, _ in canaries() if label == "call")
        limited = bytearray(call_batch)
        struct.pack_into("<I", limited, 12 * 4, 1)
        struct.pack_into("<I", limited, 28 * 4, 1)
        result = self.runner.execute(
            # The first call consumes the sole event slot; the return must be
            # classified as the configured event ceiling, not output pressure.
            bytes(limited),
            function_entry=self._symbol("sr_target_fixture_call"),
            intercepts=self._bindings("call"),
        )
        self.assertEqual(result.status, 6)
        self.assertEqual(result.vector_runs, 0)

    def test_event_limit_cutoff_publishes_the_recorded_event_prefix(self) -> None:
        call_batch = next(batch for label, batch, _ in canaries() if label == "call")
        limited = bytearray(call_batch)
        struct.pack_into("<I", limited, 12 * 4, 1)  # vector_count
        struct.pack_into("<I", limited, 28 * 4, 1)  # max_events_per_vector
        result = self.runner.execute(bytes(limited), function_entry=self._symbol("sr_target_fixture_call"),
                                     intercepts=self._bindings("call"))
        self.assertEqual((result.status, result.vector_runs, len(result.partial_events)), (6, 0, 1))
        event = result.partial_events[0]
        self.assertEqual((event.vector_index, event.event_index, event.kind),
                         (result.failure_vector_index, 0, "call"))

    def test_large_frame_event_capture_requires_declared_stack_and_restores_vectors(self) -> None:
        for size, status in ((1024*1024, 7), (2*1024*1024, 0)):
            with self.subTest(stack_bytes=size):
                batch = SrFunctionBatch(1, FUNCTION_PAGE, FUNCTION_PAGE, FUNCTION_PAGE+16, SENTINEL,
                    17, 0, 3, tuple(sorted((page(SENTINEL), page(FUNCTION_PAGE),
                        SrFunctionPage(HEAP, None, size=4096),
                        *(SrFunctionPage(a, None, size=4096) for a in range(STACK, STACK+size, 4096))),
                        key=lambda p:p.guest_address)),
                    (SrFunctionIntercept(SENTINEL, 1, SR_FUNCTION_INTERCEPT_SENTINEL, SENTINEL),
                     SrFunctionIntercept(TARGET, 1, SR_FUNCTION_INTERCEPT_FUNCTION, TARGET)),
                    (FUNCTION_PAGE+8,), STACK, STACK+size, HEAP, HEAP+4096)
                result = self.runner.execute(encode_function_batch(batch),
                    function_entry=self._symbol("sr_target_fixture_large_frame_call"),
                    intercepts=self._bindings("call"))
                self.assertEqual(result.status, status)
                self.assertEqual(result.vector_runs, 3 if status == 0 else 0)
                if status == 0:
                    for vector in result.results:
                        self.assertEqual(tuple(e.kind for e in vector.events), ("call", "return"))
                        self.assertTrue(STACK <= vector.events[0].sp < STACK+size)

    def test_scalar_exit_loop_terminates_but_unconditional_loop_still_fails_closed(self) -> None:
        raw = bytearray(next(batch for label, batch, _ in canaries() if label == "call"))
        struct.pack_into("<I", raw, 12 * 4, 1)
        struct.pack_into("<I", raw, 28 * 4, 9)
        result = self.runner.execute(raw,
            function_entry=self._symbol("sr_target_fixture_scalar_exit_loop"),
            intercepts=self._bindings("call"))
        self.assertEqual(result.status, 0)
        self.assertEqual(result.vector_runs, 1)
        self.assertLessEqual(len(result.results[0].events), 9)
        self.assertEqual(result.results[0].events[-1].kind, "return")
        rejected = self.runner.execute(raw,
            function_entry=self._symbol("sr_target_fixture_no_exit_loop"),
            intercepts=self._bindings("call"))
        self.assertEqual(rejected.status, 6)
        self.assertEqual(rejected.vector_runs, 0)

    def test_stale_function_generator_input_is_rejected(self) -> None:
        raw = bytearray(next(batch for label, batch, _ in canaries() if label == "call"))
        struct.pack_into("<I", raw, 5 * 4, 1)
        rejected = self.runner.execute(raw, function_entry=self._symbol("sr_target_fixture_call"),
                                       intercepts=self._bindings("call"))
        self.assertEqual(rejected.status, 1)
        self.assertEqual(rejected.vector_runs, 0)

    def test_entry_patch_switches_only_reserved_nop(self) -> None:
        address = self._symbol("sr_target_fixture_return")
        nop = struct.pack("<I", 0xD503201F)
        brk = struct.pack("<I", 0xD4200000 | (0x8B30 << 5))
        self.assertEqual(ctypes.string_at(address, 4), nop)
        self.runner.patch_entries(((address, False),))
        self.assertEqual(ctypes.string_at(address, 4), brk)
        self.runner.patch_entries(((address, True),))
        self.assertEqual(ctypes.string_at(address, 4), nop)

    def test_product_image_keeps_owner_entries_and_never_patches_continuations(self) -> None:
        image = SrProductFunctionImage(
            self.product_path, self.entries_path, self.runner,
        )
        summary = image.configure("fixture:call")
        self.assertEqual(summary, {
            "function_entries": 6,
            "active_owner_entries": 1,
            "intercepted_entries": 5,
            "continuations_unpatched": 0,
        })
        nop = struct.pack("<I", 0xD503201F)
        brk = struct.pack("<I", 0xD4200000 | (0x8B30 << 5))
        for entry in image.entries:
            expected = nop if entry.function_id == "fixture:call" else brk
            self.assertEqual(ctypes.string_at(entry.host_address, 4), expected)
        image.configure("fixture:tail")
        for entry in image.entries:
            expected = nop if entry.function_id == "fixture:tail" else brk
            self.assertEqual(ctypes.string_at(entry.host_address, 4), expected)
        image.restore()


if __name__ == "__main__":
    unittest.main()
