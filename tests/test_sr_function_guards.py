"""Kernel-owned mappings cannot leak into a declared inaccessible guest page."""
import hashlib
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import Mock

from armport.errors import InputError
from armport.io import stable_digest
from armport import sr_verify_fn as fn
from tools.sr_function_worker_canary import FUNCTION_PAGE, SENTINEL, STACK, HEAP, page
from tools.sr_function_guard_canary import cases


def batch(guard=None, size=4096):
    pages=[page(SENTINEL),page(FUNCTION_PAGE,bytes.fromhex('1eff2fe1')),
        fn.SrFunctionPage(STACK,None,size=4096),fn.SrFunctionPage(HEAP,None,size=4096)]
    if guard is not None:pages.append(fn.SrFunctionPage(guard,None,size=size,permissions=0,guard=True))
    return fn.encode_function_batch(fn.SrFunctionBatch(function_id=7,function_entry=FUNCTION_PAGE,
        function_low=FUNCTION_PAGE,function_high=FUNCTION_PAGE+4,return_sentinel=SENTINEL,
        vector_seed=7,first_vector_index=0,vector_count=1,pages=tuple(sorted(pages,key=lambda p:p.guest_address)),
        intercepts=(fn.SrFunctionIntercept(SENTINEL,1,4,SENTINEL),),call_returns=(),
        stack_low=STACK,stack_high=STACK+4096,heap_low=HEAP,heap_high=HEAP+4096))


class SrFunctionGuardTests(unittest.TestCase):
    def test_native_kernel_guard_enforcement_and_near_misses(self):
        compiler=shutil.which('g++')
        self.assertIsNotNone(compiler)
        root=Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as raw:
            executable=Path(raw)/'guards'
            subprocess.run([compiler,'-std=c++17','-Wall','-Wextra','-Werror',
                '-I'+str(root/'android-remote-worker/src/app/src/main/cpp'),
                str(root/'tests/fixtures/sr_function_memory_guards.cpp'),'-o',str(executable)],
                check=True,capture_output=True)
            result=subprocess.run([str(executable)],capture_output=True,text=True,timeout=10,check=True)
        self.assertRegex(result.stdout,r'kernel_guard_checks=PASS cases=\d+')

    def test_kernel_guard_selection_uses_span_and_rejects_unbound_tables(self):
        for address,size,expected in ((None,4096,False),(0xfffef000,4096,False),
                (0xfffef000,8192,True),(0xffff0000,4096,True),(0xfffff000,4096,True)):
            with self.subTest(address=address,size=size):
                self.assertEqual(fn.function_batch_has_kernel_guards(batch(address,size)),expected)
        raw=batch(0xffff0000)
        for offset,value in ((13,32769),(18,len(raw)),(18,0)):
            bad=bytearray(raw);header=list(fn._INPUT_HEADER.unpack_from(bad));header[offset]=value
            fn._INPUT_HEADER.pack_into(bad,0,*header)
            with self.assertRaises(InputError):fn.function_batch_has_kernel_guards(bad)
        with self.assertRaises(InputError):fn.function_batch_has_kernel_guards(b'')

    def test_kernel_guard_requires_worker_proof_before_cache_or_submission(self):
        client=object.__new__(fn.SrFunctionHttpClient)
        client.cache_read_policy='reuse'
        client._upload_artifact=Mock(side_effect=AssertionError('unexpected upload'))
        for version in (None,0,2,True,'1'):
            client.capabilities={'function_memory_guards':{'kernel_range_version':version}}
            for address,size in ((0xffff0000,4096),(0xfffef000,8192),(0xfffff000,4096)):
                with self.subTest(version=version,address=address),self.assertRaisesRegex(InputError,'kernel-range guards require'):
                    client._execute_once(batch(address,size),run_label='negative')
        client._upload_artifact.assert_not_called()

    def test_legacy_cache_bytes_reused_only_for_unaffected_inputs(self):
        result=fn._RESULT_PREFIX.pack(0,0,0,0,0)+fn._OBSERVATION.pack(
            *((0,)*20),bytes(256),6,0,0,0,0xffffffff,FUNCTION_PAGE,0,0,0,0)
        end=96+len(result)
        output=fn._OUTPUT_HEADER.pack(fn.SR_FUNCTION_OUTPUT_MAGIC,1,96,end,0,1,0,0,1,
            96,end,end,0,0,0,0,1,0,0,0,0,0,0)+result
        for guard in (None,0xfffef000,0xffff0000):
            raw=batch(guard)
            identity=hashlib.sha256(raw).hexdigest()
            legacy=stable_digest(dict(schema=fn.SR_FUNCTION_RESULT_CACHE_SCHEMA,
                function_abi_version=fn.SR_FUNCTION_ABI_VERSION,
                vector_generator_version=fn.SR_FUNCTION_VECTOR_GENERATOR_VERSION,
                execution_semantics_version=fn.SR_FUNCTION_EXECUTION_SEMANTICS_VERSION,
                capability_identity='same-worker',batch_identity=identity))
            with self.subTest(guard=guard),tempfile.TemporaryDirectory() as directory:
                client=object.__new__(fn.SrFunctionHttpClient)
                client.cache_read_policy='reuse';client.cache_dir=Path(directory)
                client.capabilities={'capability_identity':'same-worker',
                    'function_memory_guards':{'kernel_range_version':1},
                    'limits':{'max_batch_bytes':1024*1024,'max_output_bytes':fn.SR_FUNCTION_HTTP_OUTPUT_BYTES,
                              'max_wall_time_ms':300000}}
                client._observe_cache_sample=Mock()
                client._upload_artifact=Mock(side_effect=InputError('fresh source required'))
                old=client.cache_dir/'accepted'/legacy[:2]/legacy
                old.parent.mkdir(parents=True);old.write_bytes(output);inode=old.stat().st_ino
                if guard==0xffff0000:
                    with self.assertRaisesRegex(InputError,'fresh source required'):
                        client._execute_once(raw,run_label='repaired')
                    client._upload_artifact.assert_called_once()
                    repaired=fn.function_result_cache_key(identity,'same-worker',kernel_guards=True)
                    self.assertNotEqual(repaired,legacy)
                    new=client.cache_dir/'accepted'/repaired[:2]/repaired
                    new.parent.mkdir(parents=True);new.write_bytes(output)
                result,hit,_=client._execute_once(raw,run_label='reuse')
                self.assertTrue(hit)
                self.assertEqual(result.vector_runs,1)
                self.assertEqual(old.read_bytes(),output)
                self.assertEqual(old.stat().st_ino,inode)
                if guard!=0xffff0000:
                    client._upload_artifact.assert_not_called()
                    self.assertEqual(fn.function_result_cache_key(identity,'same-worker'),legacy)

    def test_phone_canary_predeclares_read_write_fetch_straddling_and_hole_shapes(self):
        rows=list(cases())
        self.assertEqual(len(rows),10)
        self.assertEqual(len({r[0] for r in rows}),len(rows))
        self.assertTrue({'ldrb','ldrh','ldr','str','vldr','bx','straddling','high-hole','last-page','ordinary'}
                        <= {r[0] for r in rows})


if __name__=='__main__':unittest.main()
