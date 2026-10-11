from dataclasses import replace
from unittest import TestCase
from armport.errors import InputError
from armport.io import stable_digest
from armport.sr_device_oracle import SrOracleLanding
from armport.sr_qualify import SrQualificationCase
from armport.sr_target_exec import SrLandingPad
from armport.sr_template_core import TemplateInstance
from armport.sr_vectors import SrMemoryVectorProfile, SrControlVectorProfile
from tools.sr_owned_source_qualify import validate_request,restore,record

class OwnedSourceQualificationTests(TestCase):
    def request(self):
        row=dict(library='libfmodex.so',isa='A32',encoding='000000ea',it_cond=None,
                 qualification_family='a8',owned_exact_pc_weight=1,owned_pcs=[dict(rva=8192)])
        r=dict(instructions=[row],encodings=1,owned_exact_pcs=1,exact_pc_promotion=0,family_exact_pc_weights={'a8':1})
        r['request_identity']=stable_digest(r)
        return r

    def test_boundary_mutation_rejects(self):
        r=self.request();self.assertEqual(len(validate_request(r)),1)
        r['instructions'][0]['owned_pcs'][0]['rva']+=4
        with self.assertRaisesRegex(InputError,'boundary differs'):validate_request(r)

    def test_duplicate_exact_pc_rejects_even_with_valid_identity(self):
        r=self.request();r.pop('request_identity');r['instructions'][0]['owned_pcs']*=2
        r['instructions'][0]['owned_exact_pc_weight']=2;r['owned_exact_pcs']=2;r['family_exact_pc_weights']={'a8':2}
        r['request_identity']=stable_digest(r)
        with self.assertRaisesRegex(InputError,'accounting'):validate_request(r)

    def test_weight_routing_rejects(self):
        r=self.request();r.pop('request_identity');r['family_exact_pc_weights']={'a6':1};r['request_identity']=stable_digest(r)
        with self.assertRaisesRegex(InputError,'routing'):validate_request(r)

    def test_complete_directed_memory_control_contract_roundtrip(self):
        c=SrQualificationCase(123,0x14002000,887,4096,TemplateInstance('A32',bytes.fromhex('000000ea'),None,{'base_mnemonic':'b'},'libfmodex.so'),{'base_mnemonic':'b'},1,0,
            oracle_landings=(SrOracleLanding(0x14002008,1,4,123),),host_landings=(SrLandingPad('sr_landing_123',4,0x14002008),),
            memory_vector_profile=SrMemoryVectorProfile(1,2,3),control_vector_profile=SrControlVectorProfile('register_target',2))
        for variant in (replace(c,control_vector_profile=None),replace(c,memory_vector_profile=None)):
            restored=restore(record(variant));self.assertEqual(variant,restored);self.assertEqual(variant.oracle_instance(),restored.oracle_instance())

    def test_append_after_all_libraries_preserves_original_ids_seeds_and_vectors(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from armport.io import write_jsonl
        from armport.sr_qualify_int import build_integer_qualification_plan
        def row(library,word,pc,accepted=1):
            return dict(library=library,instance_key=dict(isa='A32',encoding=word.to_bytes(4,'little').hex(),it_cond=None),
                form_key=dict(base_mnemonic='mov',condition_class='AL',s_bit=False),pc_count=1,
                ownership_pc_counts={'owned_packet':1} if accepted else {'fallback_lookup_qualified':1},exemplar_pcs=[pc])
        with TemporaryDirectory() as temporary:
            root=Path(temporary);libraries=['libMBExpMobile.so','libfmodex.so','libsr_guest_support.so'];old=[];base=[];new=[]
            for library in libraries:
                rows=[row(library,0xe1a00001,0x2000)]
                if library=='libfmodex.so':rows.append(row(library,0xe1a00002,0x3000,0))
                a=root/(library+'-old');b=root/(library+'-base');c=root/(library+'-new')
                write_jsonl(a,rows);write_jsonl(b,rows[:1]);write_jsonl(c,rows[:1]+([row(library,0xe1a00002,0x3000)] if library=='libfmodex.so' else []))
                old.append(a);base.append(b);new.append(c)
            before=build_integer_qualification_plan(old)
            extended=build_integer_qualification_plan(new,baseline_censuses=base)
            self.assertEqual(extended.cases[:len(before.cases)],before.cases)
            self.assertEqual(extended.cases[-1].instance_id,4)
            self.assertEqual(extended.cases[-1].template_instance.library,'libfmodex.so')
            # Re-sorting the enlarged census reproduces the rejected ID shift.
            self.assertNotEqual(build_integer_qualification_plan(new).cases[:len(before.cases)],before.cases)

    def test_validation_rejects_rebound_ledger_with_wrong_vector_count(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from armport.io import write_json,read_json
        from armport.sr_qualify import build_form_ledger,_template_hash
        from armport.sr_templates_int import integer_template_registry
        from armport.sr_range_optimizer import RangeOptimizerTemplateRegistry
        from armport.sr_template_core import TemplateContext
        from tools.sr_owned_source_qualify import validate_results
        c=SrQualificationCase(7,0x14002000,22,64,TemplateInstance('A32',bytes.fromhex('0100a0e1'),None,{'base_mnemonic':'mov'},'libfmodex.so'),{'base_mnemonic':'mov'},1,0)
        r=dict(instance=dict(isa='A32',encoding=c.template_instance.encoding.hex(),it_cond=None),instance_id=7,
            template_hash=_template_hash(RangeOptimizerTemplateRegistry(integer_template_registry(),'v2').emit(c.template_instance,TemplateContext.create(7,guest_pc=c.guest_pc))),
            vector_count=65,accepted_pc_count=1,fallback_pc_count=0,device_result_digest='0'*64,host_result_digest='0'*64,status='qualified')
        with TemporaryDirectory() as temporary:
            root=Path(temporary);plan=root/'plan';results=root/'results';plan.mkdir();results.mkdir()
            request=self.request();request.pop('request_identity');request['instructions'][0].update(encoding=c.template_instance.encoding.hex(),qualification_family='a5',form_key=dict(c.form_key),source_exemplar_guest_pc=c.guest_pc)
            request['family_exact_pc_weights']={'a5':1};request['request_identity']=stable_digest(request);write_json(root/'request',request)
            write_json(plan/'pages',dict(pages=[]))
            body=dict(cases=[record(c)],shards=[[7]],page_batches=[dict(path=str(plan/'pages'),contents_identity=stable_digest(dict(pages=[])))],requested_ids=[7],requested_exact_pcs=1,vectors=64)
            body['contract_identity']=stable_digest(body);write_json(plan/'a5',body)
            write_json(plan/'replay-plan.json',dict(request=str(root/'request'),request_identity=request['request_identity'],pages_frozen=True,families={'a5':dict(replay=str(plan/'a5'))}))
            write_json(results/'summary.json',dict(decision='PASS',exact_pc_numerator=1,exact_pc_denominator=1))
            for directory in [results/'a5-batch-0001',results/'a5-merged']:
                directory.mkdir();write_json(directory/'form-ledger.json',build_form_ledger([c],[r]));write_json(directory/'qualification-summary.json',dict(decision='PASS'))
            with self.assertRaisesRegex(InputError,'independent native evidence differs'):validate_results(plan,results)

    def test_numeric_control_maps_need_string_keys_before_contract_hash(self):
        import json
        numeric=dict(shapes={2:'direct',11:'direct_call'},extra_pages={2:[4096],11:[8192]})
        serialized=json.loads(json.dumps(numeric))
        self.assertNotEqual(stable_digest(numeric),stable_digest(serialized))
        canonical={name:{str(k):v for k,v in values.items()} for name,values in numeric.items()}
        self.assertEqual(stable_digest(canonical),stable_digest(json.loads(json.dumps(canonical))))

    def test_source_qualification_and_product_coordinates_are_bound_separately(self):
        from tools.sr_qualification_extend import FAMILIES
        from armport.sr_contract import get_sr_contract
        images={i['name']:i['base'] for i in get_sr_contract()['window']['guest_images']}
        rva=0x17578
        for family in ['a5','a6','a8']:
            binding=FAMILIES[family][2]['libfmodex.so']
            self.assertEqual(binding.guest_pc(rva),rva)
            self.assertEqual(images['libfmodex.so']+rva,0x14017578)
            self.assertNotEqual(binding.guest_pc(rva),images['libfmodex.so']+rva)
