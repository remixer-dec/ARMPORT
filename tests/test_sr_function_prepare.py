"""Independent Python/reference parity for native filtering and wire encoding."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import ctypes
import multiprocessing
from pathlib import Path
import random
import tempfile
import unittest
from unittest.mock import Mock, patch

from armport.errors import InputError
from armport.sr_b3 import SrSourceInterceptIndex, RETURN_SENTINEL
from armport.sr_function_prepare import (
    NativeInterceptIndex, build_function_preparer, optional_function_preparer,
)
from armport.sr_function_abi import SrFunctionIntercept as Row, SrFunctionPage
from armport.sr_verify_fn import SrFunctionBatch, encode_function_batch


class NativePreparationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.library = build_function_preparer(Path(cls.temp.name)/'prepare.so')

    @classmethod
    def tearDownClass(cls): cls.temp.cleanup()

    def fixture(self):
        rows = tuple(Row(0x10000+4*i,1,5 if i%7==0 else 1,0x10000+4*(i//2)) for i in range(257))
        owners = {str(i):frozenset(((r.guest_address,1),)) for i,r in enumerate(rows)}
        ref = SrSourceInterceptIndex(rows,frozenset((r.guest_address,1) for r in rows),owners)
        return ref,replace(ref,prepared_index=NativeInterceptIndex(self.library,rows))

    def batch(self,rows):
        return SrFunctionBatch(1,0x10000,0x10000,0x10010,RETURN_SENTINEL,123,9,2,
            (SrFunctionPage(0x10000,bytes(4096)),SrFunctionPage(0x11000,bytes(4096)),
             SrFunctionPage(0x18010000,None,size=4096),SrFunctionPage(0x28000000,None,size=4096)),
            rows,(0x10004,),0x18010000,0x18011000,0x28000000,0x28001000)

    def test_random_removals_alias_roles_and_wire_bytes(self):
        ref,native=self.fixture(); rng=random.Random(738)
        for _ in range(80):
            owners=tuple((str(i),0x10000+4*i,{'source_isa':'arm','instructions':()})
                         for i in rng.sample(range(257),rng.randint(1,60)))
            expected,actual=ref.for_functions(owners),native.for_functions(owners)
            self.assertEqual(tuple(actual),expected)
            roles={(r.intercept_kind,r.target) for r in expected}
            for r in ref.intercepts:
                self.assertEqual((r.intercept_kind,r.target) in actual.roles,
                                 (r.intercept_kind,r.target) in roles)
            self.assertEqual(encode_function_batch(self.batch(actual)),encode_function_batch(self.batch(expected)))

    def test_automatic_backend_prefers_native_and_rejects_bad_input(self):
        ref, _ = self.fixture()
        with tempfile.TemporaryDirectory() as temporary:
            index, reason = optional_function_preparer(Path(temporary)/'prepare.so', ref.intercepts)
        self.assertIsInstance(index, NativeInterceptIndex)
        self.assertIsNone(reason)
        actual = replace(ref, prepared_index=index).for_functions(
            (('0', 0x10000, dict(source_isa='arm', instructions=())),))
        expected = ref.for_functions((('0', 0x10000, dict(source_isa='arm', instructions=())),))
        self.assertEqual(encode_function_batch(self.batch(actual)), encode_function_batch(self.batch(expected)))
        with patch('armport.sr_function_prepare.build_function_preparer', return_value=self.library):
            with self.assertRaises(InputError):
                optional_function_preparer(self.library, (ref.intercepts[0],)*2)

    def test_conflicts_fail_and_scratch_is_reset(self):
        ref,native=self.fixture(); index=native.prepared_index
        with self.assertRaises(InputError): index.select(set(),(ref.intercepts[0],))
        sentinel=Row(RETURN_SENTINEL,1,4,RETURN_SENTINEL)
        one=index.select({(0x10000,1)},(sentinel,))
        two=index.select(set(),(sentinel,))
        self.assertEqual(len(two),len(one)+1)
        self.assertEqual(one[0],ref.intercepts[1])
        self.assertEqual(two[0],ref.intercepts[0])
        with self.assertRaises(InputError): self.batch(index.select(set(),()))
        with self.assertRaises(InputError): NativeInterceptIndex(self.library,(ref.intercepts[0],)*2)
        # Out-of-range IDs cross the C boundary but must never touch the bitmap.
        scratch=index.local.scratch; written=ctypes.c_size_t()
        bad=(ctypes.c_uint32*1)(9999); output=ctypes.create_string_buffer(8192)
        self.assertEqual(index.lib.sr_prepare_select(index.handle,scratch.handle,bad,1,b'',0,
                            output,len(output),ctypes.byref(written)),2)
        self.assertEqual(tuple(index.select(set(),(sentinel,))),tuple(two))

    def test_svc_thumb_continuations_and_parallel_readers(self):
        rows=(Row(0x10000,1,1,0x10000),Row(0x10002,2,1,0x10003),Row(0x10004,1,1,0x10004))
        ref=SrSourceInterceptIndex(rows,frozenset((r.guest_address,r.isa) for r in rows),
              {'a':frozenset(((0x10002,2),))},frozenset(((0x10004,1),)))
        native=replace(ref,prepared_index=NativeInterceptIndex(self.library,rows))
        owners=(('a',0x10002,dict(source_isa='thumb',code_size=2,
                    instructions=[dict(offset=0,size=2,mnemonic='svc.n')])),)
        expected=ref.for_functions(owners)
        def check(_):
            actual=native.for_functions(owners)
            return tuple(actual)==expected and actual.svc_sites[0x10002].isa==2
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertTrue(all(pool.map(check,range(128))))
        ctx=multiprocessing.get_context('fork'); reader,writer=ctx.Pipe(False)
        def child():
            writer.send(check(0)); writer.close()
        process=ctx.Process(target=child);process.start()
        self.assertTrue(reader.poll(10));self.assertTrue(reader.recv())
        process.join(10);self.assertEqual(process.exitcode,0)
        # Linux shared read-only mapping proves the base is not private COW memory.
        if Path('/proc/self/maps').exists():
            self.assertTrue(any('r--s' in line and '/dev/zero' in line
                                for line in Path('/proc/self/maps').read_text().splitlines()))

    def test_pilot_native_path_preserves_forward_reverse_failure_gates(self):
        from tests.test_sr_pilot_memory import SrPilotMemoryTests
        fixture = SrPilotMemoryTests()
        for failure in (None, 'target', 'source', 'forward', 'reverse', 'replay'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root/'python').mkdir(); (root/'native').mkdir()
                before = fixture.run_fixture(root/'python', failure)
                after = fixture.run_fixture(root/'native', failure, self.library)
                self.assertEqual(before[0], after[0])
                self.assertEqual(before[2], after[2])
                self.assertEqual(before[1]['decision'], after[1]['decision'])

    def test_tables_are_immutable_and_do_not_alias_reused_output(self):
        from dataclasses import FrozenInstanceError
        from armport.sr_function_prepare import NativeIntercepts
        ref, native = self.fixture()
        sentinel = Row(RETURN_SENTINEL, 1, 4, RETURN_SENTINEL)
        result = native.prepared_index.select(iter(((0x10000,1),)), (sentinel,))
        saved = result.encoded
        for i in range(50):
            native.prepared_index.select({(0x10000+4*i,1)}, (sentinel,))
        self.assertEqual(result.encoded, saved)
        with self.assertRaises(FrozenInstanceError): result._data = b''
        with self.assertRaises(TypeError): result.svc_sites[0] = sentinel
        with self.assertRaises(TypeError): NativeIntercepts()
        self.assertEqual(result[-1], sentinel)

    def test_native_rejects_malformed_rows_and_capacity_without_publishing(self):
        import struct
        _, native = self.fixture()
        index = native.prepared_index
        index.select((), ())  # Allocate this thread's workspace.
        scratch = index.local.scratch
        bad_rows = ((0x20000, 3, 1, 0), (0x20002, 1, 1, 0),
                    (0x20000, 1, 7, 0))
        for row in bad_rows:
            output = ctypes.create_string_buffer(b'unchanged')
            written = ctypes.c_size_t(99)
            result = index.lib.sr_prepare_select(index.handle, scratch.handle,
                None, 0, struct.pack('<4I', *row), 1, output, len(output), ctypes.byref(written))
            self.assertEqual((result, written.value, output.value), (2, 0, b'unchanged'))
        output = ctypes.create_string_buffer(b'unchanged')
        written = ctypes.c_size_t(99)
        result = index.lib.sr_prepare_select(index.handle, scratch.handle,
            None, 0, b'', 0, output, len(output), ctypes.byref(written))
        self.assertEqual((result, written.value, output.value), (1, 0, b'unchanged'))

    def test_owned_continuations_keep_distinct_primary_and_isa(self):
        rows = tuple(Row(0x10000+4*i,1,1,0x10000+4*i) for i in range(3))
        ref = SrSourceInterceptIndex(rows, frozenset((r.guest_address,1) for r in rows),
            {'a':frozenset(((0x10000,1),))}, frozenset(((0x10004,1),)))
        native = replace(ref, prepared_index=NativeInterceptIndex(self.library, rows))
        owners = (('a',0x10000,dict(source_isa='arm',code_size=12,instructions=[
            dict(offset=i*4,size=4,mnemonic='nop') for i in range(3)])),)
        actual = native.for_functions(owners)
        self.assertEqual(tuple(actual), ref.for_functions(owners))
        self.assertEqual(tuple(r.guest_address for r in actual), (0x10008, RETURN_SENTINEL))


class FunctionPreparationAvailabilityTests(unittest.TestCase):
    def test_missing_compiler_uses_reference_bytes(self):
        ref = SrSourceInterceptIndex((Row(0x10000,1,1,0x10000),),
            frozenset(((0x10000,1),)), {'f':frozenset(((0x10000,1),))})
        owners = (('f',0x10000,dict(source_isa='arm',instructions=())),)
        with tempfile.TemporaryDirectory() as temporary, patch(
                'armport.sr_function_prepare.shutil.which', return_value=None):
            index, reason = optional_function_preparer(Path(temporary)/'prepare.so', ref.intercepts)
        self.assertEqual((index, reason), (None, 'COMPILER_MISSING'))
        self.assertEqual(replace(ref, prepared_index=index).for_functions(owners), ref.for_functions(owners))

    def test_missing_source_or_failed_build_selects_python(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with patch('armport.sr_function_prepare.shutil.which', return_value='/usr/bin/c++'):
                with patch('armport.sr_function_prepare._SOURCE', root/'absent.cpp'):
                    self.assertEqual(optional_function_preparer(root/'out.so', ()), (None, 'SOURCE_MISSING'))
                with patch('armport.sr_function_prepare.subprocess.run',
                           return_value=Mock(returncode=1, stderr='compiler rejected host target')):
                    self.assertEqual(optional_function_preparer(root/'out.so', ()), (None, 'BUILD_FAILED'))
                with patch('armport.sr_function_prepare.subprocess.run', side_effect=OSError('unavailable')):
                    self.assertEqual(optional_function_preparer(root/'out.so', ()), (None, 'BUILD_UNAVAILABLE'))

    def test_unloadable_or_incompatible_library_selects_python(self):
        module = 'armport.sr_function_prepare'
        with patch(module+'.build_function_preparer', return_value=Path('optional.so')):
            with patch(module+'.C.CDLL', side_effect=OSError('wrong architecture')):
                self.assertEqual(optional_function_preparer(Path('optional.so'), ()),
                                 (None, 'LIBRARY_UNAVAILABLE'))
            with patch(module+'.C.CDLL', return_value=object()):
                self.assertEqual(optional_function_preparer(Path('optional.so'), ()),
                                 (None, 'ABI_UNSUPPORTED'))
            library = Mock()
            library.sr_prepare_version.return_value = 99
            with patch(module+'.C.CDLL', return_value=library):
                self.assertEqual(optional_function_preparer(Path('optional.so'), ()),
                                 (None, 'ABI_UNSUPPORTED'))

    def test_python_fallback_runs_forward_and_reverse(self):
        from tests.test_sr_pilot_memory import SrPilotMemoryTests
        fixture = SrPilotMemoryTests()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'reference').mkdir(); (root/'fallback').mkdir()
            reference = fixture.run_fixture(root/'reference')
            with patch('armport.sr_function_prepare.shutil.which', return_value=None):
                fallback = fixture.run_fixture(root/'fallback', preparation_output=root/'prepare.so')
        self.assertEqual(reference[0], fallback[0])
        self.assertEqual(reference[2], fallback[2])
        self.assertEqual(fallback[1]['decision'], 'PASS')
        self.assertEqual(fallback[1]['preparation_backend'],
                         dict(name='python', fallback_reason='COMPILER_MISSING'))
