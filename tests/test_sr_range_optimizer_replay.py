"""Campaign control fixtures, not native/source qualification evidence."""
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from armport.errors import InputError
from armport.io import read_json, sha256_file, stable_digest, write_json
from armport.sr_qualify import SrQualificationCase, SrQualificationRun, _template_hash, build_form_ledger
from armport.sr_range_optimizer import RangeOptimizerTemplateRegistry
from armport.sr_template_core import TemplateContext, TemplateInstance
from armport.sr_templates_int import integer_template_registry
from tools.sr_range_optimizer_replay import execute, freeze, phase_batches, validate_ledger


def case(identifier):
    instance = TemplateInstance('A32', bytes.fromhex('010180e0'), None,
                                {'base_mnemonic':'add'}, 'libfmodex.so')
    return SrQualificationCase(identifier, 0x14003000, identifier, 64, instance,
                               dict(instance.form_key), 3, 0)


def run(cases, bad=False):
    registry = RangeOptimizerTemplateRegistry(integer_template_registry(), 'v2')
    records = []
    for c in cases:
        records.append(dict(instance_id=c.instance_id,
            instance={'isa':'A32','encoding':c.template_instance.encoding.hex(),'it_cond':None},
            vector_count=c.vector_count,accepted_pc_count=3,fallback_pc_count=0,
            template_hash=_template_hash(registry.emit(c.template_instance,TemplateContext.create(c.instance_id,guest_pc=c.guest_pc))),
            status='needs_full_observations' if bad else 'qualified',reason=None,
            device_result_digest='a'*64,host_result_digest=('b' if bad else 'a')*64))
    return SrQualificationRun(build_form_ledger(cases,records),(),Counter(r['status'] for r in records),0.0)


class RangeOptimizerReplayTests(unittest.TestCase):
    def test_frozen_contract_survives_json_key_order_roundtrip(self):
        from dataclasses import replace
        from armport.io import write_jsonl
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);a=case(2);b=case(10)
            b=replace(b,template_instance=replace(b.template_instance,encoding=bytes.fromhex('020180e0')))
            profile=root/'profile';profile.mkdir()
            write_jsonl(profile/'affected-instances.jsonl',[
                {'isa':'A32','encoding':c.template_instance.encoding.hex(),'exact_pc_weights':{'libfmodex.so':3}}
                for c in (a,b)])
            admission=root/'admission.json'
            write_json(admission,{'decision':'READY','admission_exact_pc':{'numerator':6,'denominator':6},
                'affected_instance_ids':[2,10],'profile':str(profile/'profile.json'),
                'canary_groups':[{'source_group':0,'shard_ordinals':[1]}],
                'campaign_groups':[{'source_group':0,'shard_ordinals':[1,2]}]})
            groups=(((a,),(b,)),(),())
            with patch('tools.sr_range_optimizer_replay.source_groups',
                       return_value=((a,b),groups,{'cache':str(root/'cache')},
                                     {'contract_identity':'fixture-source','canary_shards':[]})):
                freeze(admission,root/'contract.json')
            saved=read_json(root/'contract.json')
            self.assertEqual(saved['contract_identity'],
                             stable_digest({k:v for k,v in saved.items() if k!='contract_identity'}))
            self.assertEqual(saved['affected_weights'],{'2':3,'10':3})

    def test_predeclared_canary_includes_new_source_batches_without_rebatching(self):
        admission={'campaign_groups':[{'source_group':0,'shard_ordinals':[1,2]},
            {'source_group':1,'shard_ordinals':[1]},{'source_group':2,'shard_ordinals':[1,2,3]}],
            'canary_groups':[{'source_group':0,'shard_ordinals':[1]}]}
        canary,campaign=phase_batches(admission,{'canary_shards':[0,2]})
        self.assertEqual(canary,[(0,1),(1,1),(2,1),(2,3)])
        self.assertEqual(campaign,[(0,1),(0,2),(1,1),(2,1),(2,2),(2,3)])

    def test_canonical_identity_and_candidate_source_contract_are_both_required(self):
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/'ledger.json';c=case(1);ledger=run((c,)).ledger
            write_json(path,ledger)
            registry=RangeOptimizerTemplateRegistry(integer_template_registry(),'v2')
            self.assertEqual(len(validate_ledger(path,(c,),registry)),1)
            ledger['forms'][0]['instances'][0]['host_result_digest']='b'*64
            ledger['form_ledger_id']=stable_digest({k:v for k,v in ledger.items() if k!='form_ledger_id'})
            write_json(path,ledger)
            with self.assertRaisesRegex(InputError,'evidence contract differs'):
                validate_ledger(path,(c,),registry)

    def test_first_failed_batch_is_preserved_and_stops_before_later_batches(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);admission=root/'admission.json';write_json(admission,{})
            cases=(case(1),case(2));groups=(((cases[0],),(cases[1],)),(),())
            body=dict(schema='sr_o2_v2_execution_contract_v1',decision='READY',
                admission=str(admission),admission_sha256=sha256_file(admission),
                source_contract_identity='fixture-source',candidate_version='v2',cache=str(root/'cache'),
                affected_weights={'1':3,'2':3},phases={'canary':{'batches':[[0,1],[0,2]],
                'instances':2,'vectors':128,'exact_pc_denominator':6}})
            contract=root/'contract.json';write_json(contract,{**body,'contract_identity':stable_digest(body)})
            with patch('tools.sr_range_optimizer_replay.source_groups',return_value=(cases,groups,{}, {'contract_identity':'fixture-source'})), \
                 patch('tools.sr_range_optimizer_replay.SrOracleHttpClient') as client, \
                 patch('tools.sr_range_optimizer_replay.build_native_vector_generator'), \
                 patch('tools.sr_range_optimizer_replay.NativeVectorGenerator'), \
                 patch('tools.sr_range_optimizer_replay.build_native_executor'), \
                 patch('tools.sr_range_optimizer_replay.NativeTargetExecutor'), \
                 patch('tools.sr_range_optimizer_replay._assemble_cases',return_value={}), \
                 patch('tools.sr_range_optimizer_replay.qualify_oracle_result',return_value=run((cases[0],),bad=True)) as compare, \
                 patch('tools.sr_range_optimizer_replay.ProgressReporter'), \
                 patch.dict('os.environ',{'ARMPORT_TOKEN':'fixture'}):
                client.return_value.capabilities={}
                client.return_value.execute.return_value=(SimpleNamespace(instances=[]),True,0.0)
                self.assertEqual(execute(contract,'http://fixture','canary',root/'result'),1)
                self.assertEqual(client.return_value.execute.call_count,1)
                self.assertEqual(compare.call_count,1)
            report=read_json(root/'result/summary.json')
            self.assertEqual(report['exact_pc'],{'numerator':0,'denominator':6})
            self.assertEqual(report['failed_gate'],'forward')
            self.assertTrue((root/'result/g0-s0001/form-ledger.json').exists())
            self.assertFalse((root/'result/g0-s0002').exists())
            self.assertFalse((root/'result/merged').exists())
