"""Defined state stays exact when ARMv7 store-abort memory is UNKNOWN."""
from dataclasses import replace
from pathlib import Path
import signal
import struct
import tempfile
import unittest

from armport.errors import InputError
from armport.sr_function_fault_contract import neon_store_abort_contract, store_abort_source_isas
from armport.sr_target_exec import SrObservation
from armport.sr_function_abi import SR_FUNCTION_GENERATED_CONTENT
from armport.sr_verify_fn import (
    SrFunctionVectorResult, SrFunctionBatchResult, SrFunctionEvent, compare_function_results,
    compare_function_batches, function_cache_results_equivalent,
)
from tools.sr_neon_memory_canary import source_code, input_batch, FUNCTION_PAGE, HEAP

PC=FUNCTION_PAGE+8


class StoreAbortContractTests(unittest.TestCase):
    def fixture(self, instruction='vst1.32 {d16, d17}, [r0]!', available=12, boundary='guard'):
        with tempfile.TemporaryDirectory() as directory:
            code=source_code(instruction,HEAP+4096-available,Path(directory))
        batch=input_batch(0,code,boundary)
        final=SrObservation(core=(HEAP+4096-available,*((0,)*14),PC),nzcv=10,fpscr=0x8000001b,
            q_flag=1,ge_bits=3,vectors=bytes(range(256)),outcome=3,signal_number=signal.SIGSEGV,
            trap_code=0,instance_id=0,fault_guest_address=HEAP+4096,guest_pc=PC,
            memory_delta=((HEAP+8,5),))
        left=SrFunctionVectorResult(0,0,(),final)
        right=replace(left,final=replace(final,memory_delta=(*final.memory_delta,(HEAP+4095,73))))
        return batch,left,right

    def compare(self,batch,left,right,source_isas=None):
        return compare_function_results(left,right,batch=batch,
            source_isas={PC:'A32'} if source_isas is None else source_isas)

    def test_whole_store_widths_lists_and_writeback_generalize(self):
        for instruction in ('vst1.8 {d1}, [r0]', 'vst1.16 {d3, d4, d5}, [r0]!',
                'vst1.32 {d28, d29, d30, d31}, [r0]', 'vst1.64 {d7, d8}, [r0]!',
                'vst2.32 {d16, d17, d18, d19}, [r0]'):
            for boundary in ('guard','read-only'):
                with self.subTest(instruction=instruction,boundary=boundary):
                    batch,left,right=self.fixture(instruction,available=3,boundary=boundary)
                    contract=neon_store_abort_contract(batch,left.final,isa='A32')
                    self.assertEqual(contract.unknown_memory,((HEAP+4093,HEAP+4096),))
                    self.assertEqual(self.compare(batch,left,right),())
                    self.assertEqual(self.compare(batch,right,left),())
                    self.assertEqual(len(compare_function_results(left,right)),1)
                    self.assertEqual(len(left.final.memory_delta),1) # evidence remains immutable

    def test_structure_lanes_and_register_post_increment_bound_the_unknown_span(self):
        for instruction, size in (('vst3.8 {d0, d1, d2}, [r0], r1', 24), ('vst4.16 {d1, d3, d5, d7}, [r0]!', 32),
                ('vst1.32 {d16, d17}, [r0], r1', 16), ('vst4.8 {d0[7], d1[7], d2[7], d3[7]}, [r0]!', 4),
                ('vst3.32 {d0[1], d2[1], d4[1]}, [r0]', 12)):
            with self.subTest(instruction=instruction):
                batch,left,right=self.fixture(instruction,available=3)
                contract=neon_store_abort_contract(batch,left.final,isa='A32')
                self.assertEqual((contract.start,contract.end),(HEAP+4093,HEAP+4093+size))
                self.assertEqual(self.compare(batch,left,right),())

    def test_memory_before_after_and_on_readonly_page_remains_exact(self):
        batch,left,right=self.fixture()
        for address in (HEAP+4096-13,HEAP+4096,HEAP+8192,HEAP+7):
            bad=replace(left,final=replace(left.final,memory_delta=tuple(sorted(
                (*left.final.memory_delta,(address,33))))))
            self.assertTrue(self.compare(batch,left,bad),hex(address))
        # Prior writes outside the store must also match, including deletions.
        bad=replace(right,final=replace(right.final,memory_delta=right.final.memory_delta[1:]))
        self.assertTrue(self.compare(batch,left,bad))

    def test_all_other_architectural_state_and_events_stay_exact(self):
        batch,left,right=self.fixture()
        mutations=dict(core=(left.final.core[0]+4,*left.final.core[1:]),fpscr=0,nzcv=0,
            q_flag=0,ge_bits=0,vectors=bytes(256),outcome=1,signal_number=signal.SIGBUS,
            fault_guest_address=HEAP+4097,guest_pc=PC+4,control_target=4,control_aux=1,
            trap_code=7,instance_id=1)
        for field,value in mutations.items():
            bad=replace(right,final=replace(right.final,**{field:value}))
            self.assertTrue(self.compare(batch,left,bad),field)
        event=SrFunctionEvent(0,0,'call',PC,PC+4,(0,0,0,0),0,0,bytes(64))
        for bad in (replace(right,status=1),replace(right,vector_index=2),replace(right,events=(event,))):
            self.assertTrue(self.compare(batch,left,bad))
        a=replace(left,events=(event,))
        b=replace(right,events=(replace(event,memory_delta=((HEAP+4095,1),)),))
        self.assertTrue(self.compare(batch,a,b))

    def test_unsupported_isa_load_lane_alignment_and_unproved_abort_fail_closed(self):
        for instruction in ('vld1.32 {d16, d17}, [r0]!', 'vst1.8 {d1[0]}, [r0]!',
                            'vst1.32 {d16, d17}, [r0:128]!'):
            batch,left,right=self.fixture(instruction,available=3)
            self.assertTrue(self.compare(batch,left,right),instruction)
        batch,left,right=self.fixture(boundary='writable')
        self.assertTrue(self.compare(batch,left,right))
        batch,left,right=self.fixture()
        for isas in ({},{PC:'T32'},{PC+4:'A32'}):
            self.assertTrue(self.compare(batch,left,right,source_isas=isas))
        for changes in (dict(fault_guest_address=HEAP+8192),dict(signal_number=signal.SIGBUS),
                        dict(core=(0xfffffff8,*left.final.core[1:]))):
            a=replace(left,final=replace(left.final,**changes))
            b=replace(right,final=replace(right.final,**changes))
            self.assertTrue(self.compare(batch,a,b))

    def test_instruction_bytes_must_be_explicit_executable_immutable_and_well_formed(self):
        batch,left,right=self.fixture()
        header=struct.unpack_from('<16I2Q12I',batch)
        code_page=next(header[18]+i*16 for i in range(header[13])
            if struct.unpack_from('<I',batch,header[18]+i*16)[0]==FUNCTION_PAGE)
        for field,value in ((8,7),(8,1),(12,SR_FUNCTION_GENERATED_CONTENT),(12,len(batch))):
            modified=bytearray(batch);struct.pack_into('<I',modified,code_page+field,value)
            self.assertTrue(self.compare(bytes(modified),left,right))
        offset=struct.unpack_from('<I',batch,code_page+12)[0]
        modified=bytearray(batch);modified[offset+8:offset+12]=bytes.fromhex('0000a0e1') # mov r0,r0
        self.assertTrue(self.compare(bytes(modified),left,right))
        for malformed in (batch[:20],batch[:-1]):
            self.assertTrue(self.compare(malformed,left,right))

    def test_forward_reverse_and_cache_share_the_same_contract_and_preserve_unknown_bytes(self):
        batch,left,right=self.fixture()
        a=SrFunctionBatchResult(0,7,1,0,(left,))
        b=SrFunctionBatchResult(0,99,1,0,(right,))
        kwargs=dict(batch=batch,source_isas={PC:'A32'})
        usage={}
        self.assertEqual(compare_function_batches(a,b,contract_usage=usage,**kwargs),0)
        self.assertEqual(usage,{"store_abort_memory_vectors":1})
        self.assertEqual(compare_function_batches(b,a,**kwargs),0)
        self.assertTrue(function_cache_results_equivalent(a,b,**kwargs))
        self.assertFalse(function_cache_results_equivalent(a,b,batch=batch))
        for bad in (replace(b,status=1),replace(b,failure_vector_index=1),replace(b,results=()),
                replace(b,results=(replace(right,final=replace(right.final,fpscr=0)),))):
            self.assertFalse(function_cache_results_equivalent(a,bad,**kwargs))
        self.assertNotEqual(a.results[0].final.memory_delta,b.results[0].final.memory_delta)

    def test_lazy_batch_is_only_materialized_for_the_unchanged_abort_contract(self):
        from unittest.mock import Mock
        batch,left,right=self.fixture()
        a=SrFunctionBatchResult(0,7,1,0,(left,))
        b=SrFunctionBatchResult(0,99,1,0,(right,))
        factory=Mock(return_value=batch)
        self.assertEqual(compare_function_batches(a,a,batch=factory),0)
        factory.assert_not_called()
        for source_isas in ({PC:'A32'}, {}, {PC:'T32'}):
            with self.subTest(source_isas=source_isas):
                factory.reset_mock()
                usage={}
                eager_usage={}
                self.assertEqual(compare_function_batches(a,b,batch=factory,
                    source_isas=source_isas,contract_usage=usage),
                    compare_function_batches(a,b,batch=batch,
                    source_isas=source_isas,contract_usage=eager_usage))
                self.assertEqual(usage,eager_usage)
                factory.assert_called_once_with()

    def test_source_ownership_index_rejects_ambiguous_thumb_and_invalid_boundaries(self):
        arm=dict(source_isa='arm',instructions=[dict(offset=8,size=4,mnemonic='vst1.32')])
        thumb=dict(source_isa='thumb',instructions=[dict(offset=10,size=2,mnemonic='nop')])
        self.assertEqual(store_abort_source_isas(((FUNCTION_PAGE,arm),)),{PC:'A32'})
        self.assertEqual(store_abort_source_isas(((FUNCTION_PAGE,arm),(FUNCTION_PAGE,thumb))),{})
        bad=dict(arm,instructions=[dict(offset=9,size=4,mnemonic='vst1.32')])
        with self.assertRaises(InputError): store_abort_source_isas(((FUNCTION_PAGE,bad),))
