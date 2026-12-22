"""Exercise the pilot's bounded input retention through forward/reverse gates."""
from argparse import Namespace
from contextlib import ExitStack
from dataclasses import replace
import json
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from armport.sr_b3 import SrSourceInterceptIndex, SrTargetMapIndex
from armport.sr_coverage_fn import SrCoverageGuidance, SrCoverageInputBatch
from armport.sr_target_exec import SrObservation
from armport.sr_function_abi import SrFunctionPage
from armport.sr_verify_fn import SrFunctionBatchResult, SrFunctionCandidate, SrFunctionVectorResult
from tools import sr_function_pilot_run as pilot


class SrPilotMemoryTests(unittest.TestCase):
    def run_fixture(self, root, failure=None, native_library=None, preparation_output=None):
        (root/'entries.jsonl').write_text('')
        output=root/'output'
        args=Namespace(output_dir=output,auth_token_env='PILOT_MEMORY_TOKEN',
            coverage_budget_seconds=1,coverage_max_batches=3,workers=1,
            coverage_call_timeout_seconds=30,
            preparation_workers=1,function_workers=1,max_events_per_vector=512,
            support_emit=root,start=0,limit=1,no_remote_progress=True,
            cohort_mode='pilot',cache_read_policy='fresh',stage_checkpoint_cache=None,
            prelinked_dir=root)
        selected=tuple(SrCoverageInputBatch(100+index,index,1,index%2) for index in range(3))
        calls=[]
        target_inputs={}
        sentinel=0xffffffffffffffff

        def result(encoded):
            header=struct.unpack_from('<16I2Q12I',encoded)
            index=header[17]
            final=SrObservation(core=(index,)+(0,)*15,nzcv=0,fpscr=0,q_flag=0,ge_bits=0,
                vectors=bytes(256),outcome=3 if index==1 else 0,signal_number=11 if index==1 else 0,
                trap_code=0,instance_id=0,fault_guest_address=0x19009000 if index==1 else 0xffffffff,
                guest_pc=0x10000)
            return SrFunctionBatchResult(0,1,1,sentinel,(SrFunctionVectorResult(index,0,(),final),))

        class Runner:
            def execute(self,encoded,**kwargs):
                index=struct.unpack_from('<Q',encoded,72)[0]
                target_inputs.setdefault(index,[]).append(encoded)
                if failure=='target' and index==1:
                    return replace(result(encoded),status=7,vector_runs=0)
                return result(encoded)

        class Client:
            max_concurrency=1
            fault_source_isas={}
            def execute(self,encoded,*,run_label,force_fresh=False):
                calls.append((encoded,run_label,force_fresh))
                value=result(encoded)
                if ((failure=='forward' and not force_fresh)
                        or (failure=='replay' and force_fresh)):
                    final=replace(value.results[0].final,nzcv=1)
                    value=replace(value,results=(replace(value.results[0],final=final),))
                if ((failure=='reverse' and force_fresh)
                        or (failure=='source' and not force_fresh)):
                    value=replace(value,status=6,vector_runs=0)
                return value,False,0.0

        image=SimpleNamespace(primary_by_function={'f':SimpleNamespace(symbol='sr_f_fixture',host_address=4)},
                              native_library=None,restore=Mock())
        blocks=tuple(SimpleNamespace(guest_pc=0x10000+4*i,counter_index=i) for i in range(3))
        packet=dict(source_isa='arm',instructions=[dict(offset=0,size=4,mnemonic='bx',
                    operands=[dict(type='register',name='lr')])])
        cache=SimpleNamespace(store=Mock(),snapshot=lambda:{})
        context=dict(input_contract={'coverage_comparison_batch_floor':3},specs=[('lib',root,root,root,root)],
            spec_by_library={'lib':('lib',root,root,root,root)},packets={'f':packet},
            stack_plan={'stack_bytes':1024**2},pages=(
                SrFunctionPage(0x10000,bytes.fromhex('1eff2fe1')+bytes(4092),permissions=5),
                SrFunctionPage(0x11000,bytes([0xaa])*4096,permissions=3),
                SrFunctionPage(0x18010000,None,size=1024**2,permissions=3),
                SrFunctionPage(0x28000000,None,size=1024**2,permissions=3)),
            page_contents={},page_addresses=frozenset((0x10000,0x11000)),client=Client(),runner=Runner(),
            candidates={('lib','f'):SrFunctionCandidate('lib','f',0x10000,3,12,3,
                exact_pc_values=(0x10000,0x10004,0x10008))},
            product_images={'lib':image},coverage_images={'lib':image},
            coverage_blocks={('lib','f'):blocks},target_boundaries={'lib':()},
            target_maps={'lib':SrTargetMapIndex({}, {}, {})},
            observation_contracts={'lib':lambda owner:None},
            source_index=SrSourceInterceptIndex((),frozenset(),{}),
            pilot_records=[dict(library='lib',function_id='f')],
            plan_summary=dict(artifact_identity='fixture-plan',scope='frozen_pilot'),
            function_input_profiles={'f':'seeded'},entry_argument_adapters=frozenset(),work_cache=cache,
            work_environment='fixture-environment',capability_identity='fixture-capability')
        if native_library is not None:
            from armport.sr_function_prepare import NativeInterceptIndex
            context['source_index'] = replace(context['source_index'],
                prepared_index=NativeInterceptIndex(native_library, ()))
        if preparation_output is not None:
            from armport.sr_function_prepare import optional_function_preparer
            index, reason = optional_function_preparer(preparation_output, ())
            context['source_index'] = replace(context['source_index'], prepared_index=index)
            context['preparation_backend'] = dict(
                name='cpp' if index is not None else 'python', fallback_reason=reason)
        with ExitStack() as stack:
            stack.enter_context(patch.dict('os.environ',PILOT_MEMORY_TOKEN='fixture'))
            for name,value in dict(load_pilot_context=Mock(return_value=context),
                load_target_references=Mock(return_value=frozenset()),
                composed_target_bindings=Mock(return_value=(4,(),())),
                bind_target_pc_map=Mock(return_value=()),SrCoverageCounters=Mock(),
                coverage_guided_inputs=Mock(return_value=SrCoverageGuidance(selected,(0,1,2),(),3,0.0))).items():
                stack.enter_context(patch.object(pilot,name,value))
            code=pilot.run_pilot(args,dict(evidence=[]))
        return code,json.loads((output/'pilot-summary.json').read_text()),calls,target_inputs,output

    def test_forward_reverse_reconstruct_exact_variants_and_discovered_guards(self):
        with tempfile.TemporaryDirectory() as temporary:
            code,summary,calls,targets,_=self.run_fixture(Path(temporary))
        self.assertEqual((code,summary['decision'],summary['vectors']),(0,'PASS',3))
        self.assertEqual([struct.unpack_from('<Q',raw,72)[0] for raw,_,_ in calls],[0,1,2,2,1,0])
        self.assertEqual([fresh for _,_,fresh in calls],[False]*3+[True]*3)
        self.assertEqual([raw for raw,_,_ in calls[:3]],
                         list(reversed([raw for raw,_,_ in calls[3:]])))
        for raw,_,_ in calls:
            index=struct.unpack_from('<Q',raw,72)[0]
            self.assertEqual(raw,targets[index][-1])
        self.assertNotEqual(targets[1][0],targets[1][-1])

    def test_first_failed_gate_retains_exact_input_and_never_advances(self):
        for failure,stage,jobs in (('target','target_guard_discovery',0),
                                   ('forward','forward_comparison',3),
                                   ('source','source_forward',3),
                                   ('reverse','source_reverse',6),
                                   ('replay','reverse_comparison',6)):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory() as temporary:
                code,summary,calls,targets,output=self.run_fixture(Path(temporary),failure)
                self.assertEqual((code,summary['decision'],summary['failure']['stage']),(2,'FAIL',stage))
                self.assertEqual(len(calls),jobs)
                if calls:
                    expected=calls[0 if failure in ('forward','source') else 3][0]
                    self.assertEqual((output/'failure-input.bin').read_bytes(),expected)
