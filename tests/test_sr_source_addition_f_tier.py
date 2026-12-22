"""Whole-source scope checks for recovered owners, independently of outcomes."""
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from tests.helpers import write_arm_elf
from tools.sr_source_addition_f_tier import (validate_recovered_pc_scope,
    validate_emitted_template,source_product_policy)


class RecoveredSourceScope(unittest.TestCase):
    def test_source_closure_uses_current_product_policy_even_without_inherited_metadata(self):
        # Chained ownership summaries historically omitted peephole_version.
        # The concrete product remains authoritative for new proof bytes.
        current=dict(decision='PASS',peephole=dict(version='v2'))
        self.assertEqual(source_product_policy({'game':current}),'v2')
        self.assertIsNone(source_product_policy({'game':dict(decision='PASS')}))
        for near_miss in ({}, {'game':dict(current,decision='STOP')},
                          {'game':current,'support':dict(decision='PASS')},
                          {'game':dict(decision='PASS',peephole=dict(version='future'))}):
            with self.subTest(libraries=tuple(near_miss)),self.assertRaises(InputError):
                source_product_policy(near_miss)

    def test_literal_alignment_transform_requires_source_proof_and_exact_product(self):
        from armport.sr_template_core import TemplateInstance,TemplateContext
        from armport.sr_emitter import template_identity_hash
        from armport.sr_function import product_registry
        from armport.sr_range_optimizer import RangeOptimizerTemplateRegistry,optimize_template
        from armport.sr_templates_ctl import decode_instance
        from armport.sr_f_tier import _product_emission
        from armport.sr_vfp_alignment import relax_vfp_alignment,VFP_ALIGNMENT_CONTRACT
        summary=dict(peephole=dict(version='v2'),vfp_alignment=dict(policy='host',
            contract=VFP_ALIGNMENT_CONTRACT,qualification='REQUIRED'))
        for encoding,literal in [('fe8a9fed',True),('fe8a90ed',False)]:
            instance=TemplateInstance('A32',bytes.fromhex(encoding),None,dict(base_mnemonic='vldr'),'fixture.so')
            guest=0x101c2c18;context=TemplateContext.create(guest,guest_pc=guest)
            strict,_=_product_emission(instance,guest,RangeOptimizerTemplateRegistry(product_registry(),'v2'))
            raw=product_registry().emit(instance,context)
            transformed,changed=relax_vfp_alignment(raw,decode_instance(instance,guest),context)
            transformed=optimize_template(transformed,instance,context,version='v2').result
            row=dict(guest_pc=guest,vfp_alignment='host',template_hash=template_identity_hash(transformed,guest))
            qualified=dict(template_hash=template_identity_hash(strict,guest))
            self.assertEqual(changed,literal)
            if literal:
                self.assertTrue(validate_emitted_template(row,qualified,instance,summary,'v2'))
                with self.assertRaises(InputError):validate_emitted_template({**row,'template_hash':'foreign'},qualified,instance,summary,'v2')
                with self.assertRaises(InputError):validate_emitted_template(row,qualified,instance,{},'v2')
            else:
                with self.assertRaisesRegex(InputError,'unproved'):
                    validate_emitted_template({**row,'template_hash':'foreign'},qualified,instance,summary,'v2')

    def test_multi_instruction_owners_require_every_pc_and_exact_source_binding(self):
        with tempfile.TemporaryDirectory() as raw:
            source=Path(raw)/'source.so'
            code=bytes.fromhex('010080e21eff2fe1020080e21eff2fe1')
            write_arm_elf(source,text=code)
            component=dict(name='fixture.so',source=str(source),image_base=0x10000000)
            recovered=[]; candidates={}
            for owner,start in (('first',0),('second',8)):
                recovered.append(dict(function_id=owner,source_isa='arm',instructions=[
                    dict(offset=i,size=4) for i in (0,4)],extraction_evidence=dict(
                        boundary=dict(section_index=1,section_offset=start),
                        ownership=dict(entries=[dict(offset=0,mode='arm',kind='primary_function_entry')]),
                        control_exit_summary=dict(return_instruction_offsets=[4]))))
                for offset in (0,4):
                    rva=start+offset
                    candidates[('fixture.so',rva,'A32',4)]=dict(function=owner,
                        encoding=code[rva:rva+4].hex(),it_cond=None,guest_pc=0x10000000+rva)
            validate_recovered_pc_scope(candidates,recovered,component)
            key=next(iter(candidates))
            with self.assertRaisesRegex(InputError,'complete recovered'):
                validate_recovered_pc_scope({k:v for k,v in candidates.items() if k!=key},recovered,component)
            for field,value in (('function','foreign'),('encoding','00000000'),
                                ('guest_pc',0x14000000),('it_cond','eq')):
                with self.subTest(field=field),self.assertRaisesRegex(InputError,'binding differs'):
                    validate_recovered_pc_scope({**candidates,key:{**candidates[key],field:value}},recovered,component)
