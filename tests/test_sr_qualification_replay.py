from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from armport.errors import InputError
from armport.io import read_json,read_jsonl,write_json,write_jsonl
from armport.sr_qualify import build_form_ledger,_template_hash
from armport.sr_qualification_replay import load_integer_extension
from armport.sr_range_optimizer import RangeOptimizerTemplateRegistry
from armport.sr_template_core import TemplateContext
from armport.sr_templates_int import integer_template_registry
from tests import test_sr_o2_source_extension as extension_fixture
from tools.sr_o2_source_extension import freeze,restore
from tools.sr_range_optimizer_plan import plan


class QualificationReplayTests(unittest.TestCase):
    def fixture(self,root):
        new=extension_fixture.O2SourceExtensionTests().inputs(root)
        with patch('tools.sr_o2_source_extension._GuestImage') as image:
            image.return_value.page.return_value=bytes.fromhex(new['instance_key']['encoding'])+bytes(4092)
            freeze(root/'config.json',root/'worklist.jsonl',root/'census.jsonl',root/'plan')
        c=restore(next(read_jsonl(root/'plan/extension-cases.jsonl')))
        registry=RangeOptimizerTemplateRegistry(integer_template_registry(),'v1')
        r=dict(instance_id=c.instance_id,instance=dict(isa=c.template_instance.isa,
            encoding=c.template_instance.encoding.hex(),it_cond=None),vector_count=c.vector_count,
            accepted_pc_count=c.accepted_pc_count,fallback_pc_count=0,status='qualified',reason=None,
            template_hash=_template_hash(registry.emit(c.template_instance,TemplateContext.create(c.instance_id,guest_pc=c.guest_pc))),
            device_result_digest='a'*64,host_result_digest='a'*64)
        (root/'results/merged').mkdir(parents=True)
        write_json(root/'results/merged/form-ledger.json',build_form_ledger((c,),[r]))
        write_json(root/'results/summary.json',dict(decision='PASS',qualified_instances=1,
            replay_plan=str(root/'plan/replay-plan.json'),exact_pc_numerator=3,exact_pc_denominator=3))
        return c

    def test_complete_evidence_loads_and_changed_ledger_or_missing_cases_reject(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);c=self.fixture(root)
            old,new,shards=load_integer_extension(root/'plan',root/'results')
            self.assertEqual(new,(c,));self.assertEqual(shards,((c,),));self.assertEqual(len(old),1)
            path=root/'results/merged/form-ledger.json';d=read_json(path)
            d['forms'][0]['instances'][0]['status']='mismatch';write_json(path,d)
            with self.assertRaisesRegex(InputError,'merged ledger changed'):
                load_integer_extension(root/'plan',root/'results')

    def test_live_admission_includes_frozen_extension_without_rebatching(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);c=self.fixture(root)
            (root/'profile').mkdir()
            write_json(root/'profile/profile.json',dict(decision='PASS',promotion=dict(denominator=3)))
            write_jsonl(root/'profile/affected-instances.jsonl',[dict(isa='A32',
                encoding=c.template_instance.encoding.hex(),exact_pc_weights={'libfmodex.so':3},
                new_rules=['R10_conditional_moves'],family='mov')])
            default=plan(root/'profile',root/'config.json',root/'missing.json')
            self.assertEqual(default['decision'],'STOP')
            extended=plan(root/'profile',root/'config.json',root/'complete.json',root/'plan',root/'results')
            self.assertEqual(extended['decision'],'READY')
            self.assertEqual(extended['admission_exact_pc'],dict(numerator=3,denominator=3))
            self.assertEqual(extended['campaign_groups'],[dict(source_group=2,shard_ordinals=[1])])
