"""SR-A9 delta contract tests; fixtures are not source qualification evidence."""
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from armport.errors import InputError
from armport.io import write_json, write_gzip_jsonl
from tools.sr_range_optimizer_f_tier import (baseline_rows,map_index,render,validate_sources,
    validate_closure_witness,closure_evidence,validate_component_sources,write_closure_request,
    current_closure_forms,validate_owned_pc_scope,validate_owned_cache,accepted_source_evidence)
from armport.sr_emitter import template_identity_hash
from armport.sr_function import product_registry
from armport.sr_f_tier import _qualified_encoding,_product_emission
from armport.sr_template_core import TemplateInstance
from armport.io import stable_digest


class RangeOptimizerFTierTests(unittest.TestCase):
    def test_published_delta_requires_its_bound_source_ledger_and_current_bytes(self):
        from armport.io import sha256_file
        registry=product_registry();form=dict(base_mnemonic='add')
        instance=TemplateInstance('A32',bytes.fromhex('010080e0'),None,form,'libfmodex.so')
        guest=0x14001000;result,_=_product_emission(instance,guest,registry)
        encoded=_qualified_encoding(instance,guest,registry,{})
        row=dict(library='libfmodex.so',rva=0x1000,isa='A32',size=4,status='qualified',tier='F',
            instance=dict(isa='A32',encoding='010080e0',it_cond=None),qualification_family='a5',
            qualification_template_hash='accepted-contract',vector_count=64,
            template_hash=template_identity_hash(result,guest),qualified_bytes=encoded[0].hex(),byte_mask=encoded[1].hex())
        record={k:row[k] for k in ('instance','status','vector_count')}
        record.update(template_hash='accepted-contract',device_result_digest='a'*64,host_result_digest='a'*64)
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);ledger=dict(forms=[dict(form_key=form,instances=[record])])
            ledger['form_ledger_id']=stable_digest(ledger);write_json(root/'ledger.json',ledger)
            write_gzip_jsonl(root/'sr-f-tier-exact-pcs.jsonl.gz',[row])
            summary=dict(decision='PASS',schema='sr_o2_f_tier_delta_publication_v1',
                candidate_ledger_identity=ledger['form_ledger_id'],artifacts=dict(
                    exact_pc_sha256=sha256_file(root/'sr-f-tier-exact-pcs.jsonl.gz')))
            def publish_summary():
                summary.pop('report_id',None);summary['report_id']=stable_digest(summary)
                write_json(root/'sr-a9-summary.json',summary)
            publish_summary();candidate=dict(library='libfmodex.so',isa='A32',encoding='010080e0',it_cond=None)
            evidence,_=accepted_source_evidence(root,root/'ledger.json',{1:candidate},registry)
            self.assertEqual(len(evidence),1)
            with self.assertRaisesRegex(InputError,'execution contract differs'):
                accepted_source_evidence(root,root/'ledger.json',{1:candidate},registry,
                    expected_contract=dict(execution_semantics_version=999))
            primary=root/'primary';primary.mkdir();empty=dict(forms=[])
            empty['form_ledger_id']=stable_digest(empty);write_json(primary/'form-ledger.json',empty)
            write_gzip_jsonl(primary/'sr-f-tier-exact-pcs.jsonl.gz',[row])
            inherited=dict(artifacts=dict(form_ledger_id=empty['form_ledger_id']),source_evidence=[
                dict(f_tier=str(root),ledger=str(root/'ledger.json'))])
            self.assertEqual(len(closure_evidence(primary,inherited,{1:candidate},registry,{})),1)
            write_gzip_jsonl(primary/'sr-f-tier-exact-pcs.jsonl.gz',[{**row,'qualified_bytes':'00000000'}])
            self.assertEqual(len(closure_evidence(primary,inherited,{1:candidate},registry,{})),1)
            write_gzip_jsonl(primary/'sr-f-tier-exact-pcs.jsonl.gz',[{**row,'qualification_template_hash':'foreign'}])
            with self.assertRaisesRegex(InputError,'qualification differs'):
                closure_evidence(primary,inherited,{1:candidate},registry,{})
            summary['candidate_ledger_identity']='foreign';publish_summary()
            with self.assertRaisesRegex(InputError,'ledger binding'):
                accepted_source_evidence(root,root/'ledger.json',{1:candidate},registry)
            summary['candidate_ledger_identity']=ledger['form_ledger_id'];publish_summary()
            write_gzip_jsonl(root/'sr-f-tier-exact-pcs.jsonl.gz',[{**row,'qualified_bytes':'00000000'}])
            with self.assertRaisesRegex(InputError,'artifact changed'):
                accepted_source_evidence(root,root/'ledger.json',{1:candidate},registry)
            summary['artifacts']['exact_pc_sha256']=sha256_file(root/'sr-f-tier-exact-pcs.jsonl.gz');publish_summary()
            evidence,_=accepted_source_evidence(root,root/'ledger.json',{1:candidate},registry)
            self.assertEqual(evidence,{})

    def test_owned_extension_requires_the_whole_static_product_pc_scope(self):
        row={'library':'libfmodex.so','rva':0x1000,'isa':'A32','size':4,
             'encoding':'ffffffea','it_cond':None,'guest_pc':0x14001000,
             'ownership':'owned_packet','transfer':'tail'}
        second={**row,'rva':0x2000,'guest_pc':0x14002000}
        request={'owned_exact_pcs':2,'instructions':[{'library':'libfmodex.so','isa':'A32',
            'encoding':'ffffffea','it_cond':None,'owned_pcs':[{'rva':pc['rva'],
                'guest_pc':pc['guest_pc'],'transfer':'tail'} for pc in (row,second)]}]}
        candidates={('libfmodex.so',pc['rva'],'A32',4):pc for pc in (row,second)}
        validate_owned_pc_scope(request,candidates)
        with self.assertRaisesRegex(InputError,'whole requested'):
            validate_owned_pc_scope(request,{('libfmodex.so',0x1000,'A32',4):row})
        for field,value in (('guest_pc',0x20001000),('transfer','call'),('ownership','fallback_lookup_qualified')):
            altered={**candidates,('libfmodex.so',0x1000,'A32',4):{**row,field:value}}
            with self.subTest(field=field),self.assertRaisesRegex(InputError,'source/product'):
                validate_owned_pc_scope(request,altered)

    def test_owned_batch_cannot_use_incomplete_or_rebound_source_observations(self):
        from unittest.mock import Mock
        client=Mock();case=SimpleNamespace(instance_id=1)
        observation=SimpleNamespace(instance_id=1,observation_digest=b'a'*32)
        records={1:{'device_result_digest':(b'a'*32).hex()}}
        client.execute.return_value=(SimpleNamespace(instances=[observation]),True,0)
        validate_owned_cache(client,(case,),(),records,'fixture')
        client.execute.return_value=(SimpleNamespace(instances=[observation]),False,0)
        with self.assertRaisesRegex(InputError,'immutable owned source'):
            validate_owned_cache(client,(case,),(),records,'fixture')
        client.execute.return_value=(SimpleNamespace(instances=[]),True,0)
        with self.assertRaisesRegex(InputError,'immutable owned source'):
            validate_owned_cache(client,(case,),(),records,'fixture')
        client.execute.return_value=(SimpleNamespace(instances=[observation]),True,0)
        with self.assertRaisesRegex(InputError,'physical ARM32'):
            validate_owned_cache(client,(case,),(),{1:{'device_result_digest':(b'b'*32).hex()}},'fixture')

    def test_component_binding_rejects_changed_image_base_and_composition(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);source=root/'source';source.write_bytes(b'original fixture')
            output=root/'libfmodex.so';output.mkdir()
            write_json(output/'emit-summary.json',{'source_digest':'assembly identity','image_base':0x14000000})
            component={'name':'libfmodex.so','source':str(source),'image_base':0x14000000}
            validate_component_sources(root,[component],['libfmodex.so'])
            with self.assertRaises(InputError):validate_component_sources(root,[{**component,'image_base':0x10000000}],['libfmodex.so'])
            with self.assertRaises(InputError):validate_component_sources(root,[],['libfmodex.so'])

    def test_current_closure_checks_original_bytes_guest_coordinates_and_isa(self):
        from unittest.mock import MagicMock
        raw=bytes.fromhex('010080e0');row={'library':'libfmodex.so','rva':0x1000,
            'guest_pc':0x14001000,'isa':'A32','size':4,'encoding':raw.hex()}
        section=MagicMock();section.__getitem__.side_effect={
            'sh_type':'SHT_PROGBITS','sh_flags':2,'sh_addr':0x1000}.__getitem__
        section.data.return_value=raw
        elf=MagicMock();elf.__getitem__.side_effect={'e_machine':'EM_ARM'}.__getitem__
        elf.iter_sections.side_effect=lambda:iter([section])
        with tempfile.TemporaryDirectory() as temporary,patch('elftools.elf.elffile.ELFFile',return_value=elf):
            root=Path(temporary);source=root/'source';source.write_bytes(b'ELF fixture')
            census=root/'census.gz';write_gzip_jsonl(census,[{'library':'libfmodex.so',
                'instance_key':{'isa':'A32','encoding':raw.hex(),'it_cond':None},
                'form_key':{'base_mnemonic':'add'}}])
            inputs=[{'name':'libfmodex.so','source':str(source),'census':str(census),'image_base':0x14000000}]
            self.assertEqual(len(current_closure_forms({1:row},inputs)),1)
            with self.assertRaises(InputError):current_closure_forms({1:{**row,'guest_pc':0x14002000}},inputs)
            section.data.return_value=b'wrong'
            with self.assertRaises(InputError):current_closure_forms({1:row},inputs)
            section.data.return_value=raw;elf.__getitem__.side_effect={'e_machine':'EM_AARCH64'}.__getitem__
            with self.assertRaises(InputError):current_closure_forms({1:row},inputs)

    def test_missing_contract_request_is_complete_and_claims_no_promotion(self):
        row={'library':'libfmodex.so','rva':0x1000,'guest_pc':0x14001000,
             'isa':'A32','encoding':'ffffffea','it_cond':None,'transfer':'tail'}
        source=('libfmodex.so','A32','ffffffea',None)
        with tempfile.TemporaryDirectory() as temporary,patch(
                'tools.sr_range_optimizer_f_tier.current_closure_forms',
                return_value={source:{'base_mnemonic':'b'}}):
            request=write_closure_request({1:row,2:{**row,'rva':0x2000,'guest_pc':0x14002000}},
                {source},[{'name':'libfmodex.so'}],Path(temporary)/'request.json')
            self.assertEqual(request['encodings'],1)
            self.assertEqual(request['owned_exact_pcs'],2)
            self.assertEqual(request['family_exact_pc_weights'],{'a8':2})
            self.assertEqual(request['exact_pc_promotion'],0)
            self.assertEqual(request['request_identity'],stable_digest({k:v for k,v in request.items()
                if k!='request_identity'}))

    def test_closure_predeclares_owned_gaps_and_boundary_repairs_without_fallbacks(self):
        row={'rva':4,'guest_pc':0x14000004,'isa':'A32','size':4,'template_hash':'candidate',
             'instruction':'b','encoding':'ffffffea','ownership':'owned_packet','transfer':'tail'}
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);lib=root/'libfmodex.so';lib.mkdir()
            write_json(lib/'emit-summary.json',{'decision':'PASS','peephole':{'version':'v2'}})
            write_gzip_jsonl(lib/'sr-map.jsonl.gz',[row,{**row,'rva':8,'transfer':'local'},
                {**row,'rva':12,'guest_pc':0x1400000c},
                {**row,'rva':16,'ownership':'fallback_lookup_qualified'},
                {**row,'rva':20,'encoding':'000000ea'}])
            old={('libfmodex.so',rva,'A32',4) for rva in (4,8,20)};closure={}
            map_index(root,['libfmodex.so'],baseline_keys=old,closure=closure)
            self.assertEqual({key[1] for key in closure},{4,12})

    def test_closure_requires_accepted_contract_and_unchanged_qualified_bytes(self):
        registry=product_registry();form={'base_mnemonic':'add'}
        instance=TemplateInstance('A32',bytes.fromhex('010080e0'),None,form,'libfmodex.so')
        guest=0x14001000;result,_=_product_emission(instance,guest,registry)
        encoded=_qualified_encoding(instance,guest,registry,{})
        row={'library':'libfmodex.so','rva':0x1000,'isa':'A32','size':4,'status':'qualified',
             'tier':'F','instance':{'isa':'A32','encoding':'010080e0','it_cond':None},
             'qualification_family':'a5','qualification_template_hash':'accepted-contract',
             'vector_count':64,'template_hash':template_identity_hash(result,guest),
             'qualified_bytes':encoded[0].hex(),'byte_mask':encoded[1].hex()}
        qualified={k:row[k] for k in ('library','instance','status','vector_count','qualification_family')}
        qualified['template_hash']='accepted-contract'
        evidence=validate_closure_witness(row,form,qualified,registry,{})
        self.assertEqual(evidence.instance,instance)
        custom_row={**row,'library':'product.so'}
        custom_contract={**qualified,'library':'product.so'}
        custom=validate_closure_witness(custom_row,form,custom_contract,registry,{},
                                       image_bases={'product.so':0x14000000})
        self.assertEqual(custom.instance.library,'product.so')
        for changes in ({'status':'trap'},{'vector_count':0},{'qualified_bytes':'1f2003d5'},
                        {'qualification_template_hash':'another'},{'template_hash':'another'},
                        {'tier':None}):
            with self.subTest(changes=tuple(changes)),self.assertRaises(InputError):
                validate_closure_witness({**row,**changes},form,qualified,registry,{})
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);ledger={'forms':[{'form_key':form,'instances':[qualified]}]}
            ledger['form_ledger_id']=stable_digest(ledger)
            write_json(root/'form-ledger.json',ledger)
            write_gzip_jsonl(root/'sr-f-tier-exact-pcs.jsonl.gz',[row])
            summary={'artifacts':{'form_ledger_id':ledger['form_ledger_id']}}
            candidate={'library':'libfmodex.so','isa':'A32','encoding':'010080e0','it_cond':None}
            self.assertEqual(len(closure_evidence(root,summary,{1:candidate},registry,{})),1)
            stale={**row,'qualified_bytes':'00000000'}
            write_gzip_jsonl(root/'sr-f-tier-exact-pcs.jsonl.gz',[stale,row])
            self.assertEqual(len(closure_evidence(root,summary,{1:candidate},registry,{})),1)
            write_gzip_jsonl(root/'sr-f-tier-exact-pcs.jsonl.gz',[stale])
            with self.assertRaisesRegex(InputError,'lack validated source contracts'):
                closure_evidence(root,summary,{1:candidate},registry,{})
            write_gzip_jsonl(root/'sr-f-tier-exact-pcs.jsonl.gz',[
                {**stale,'qualification_template_hash':'foreign'},row])
            with self.assertRaisesRegex(InputError,'qualification differs'):
                closure_evidence(root,summary,{1:candidate},registry,{})
            ledger['forms'][0]['instances'][0]['status']='trap';write_json(root/'form-ledger.json',ledger)
            with self.assertRaisesRegex(InputError,'content identity'):
                closure_evidence(root,summary,{1:candidate},registry,{})

    def test_physical_source_binding_and_complete_cache_hit_are_required(self):
        case=SimpleNamespace(instance_id=1,template_instance=SimpleNamespace(library='libfmodex.so'))
        groups=(((case,),),)
        contract={'cache':'fixture-cache','phases':{'campaign':{'batches':[(0,1)]}}}
        source=SimpleNamespace(instances=(SimpleNamespace(instance_id=1,observation_digest=b'a'*32),))
        records=[{'instance_id':1,'device_result_digest':(b'a'*32).hex()}]
        with patch.dict('os.environ',{'ARMPORT_TOKEN':'fixture'}), \
             patch('tools.sr_range_optimizer_f_tier._integer_pages',return_value=()), \
             patch('tools.sr_range_optimizer_f_tier.SrOracleHttpClient') as client:
            execute=client.return_value.execute
            execute.return_value=(source,True,0)
            self.assertEqual(validate_sources(contract,{'endpoint':'fixture'},groups,records,'fixture'),1)
            records[0]['device_result_digest']=(b'b'*32).hex()
            with self.assertRaisesRegex(InputError,'physical ARM32 source'):
                validate_sources(contract,{'endpoint':'fixture'},groups,records,'fixture')
            execute.return_value=(source,False,0)
            with self.assertRaisesRegex(InputError,'complete immutable source'):
                validate_sources(contract,{'endpoint':'fixture'},groups,records,'fixture')
    def test_unchanged_records_are_retained_and_only_declared_pcs_replaced(self):
        a={'library':'libfixture.so','rva':4,'isa':'A32','size':4,'template_hash':'old-a',
           'instance':{'isa':'A32','encoding':'010180e0'},'status':'qualified'}
        b={**a,'rva':8,'template_hash':'old-b'}
        key=('libfixture.so',4,'A32',4);other=('libfixture.so',8,'A32',4)
        changed={key:{'isa':'A32','encoding':'010180e0'}}
        replacement={key:{**a,'template_hash':'new-a'}}
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/'baseline.gz';write_gzip_jsonl(path,[a,b])
            counts=Counter()
            rows=list(baseline_rows(path,{key:'new-a',other:'old-b'},changed,replacement,counts))
            self.assertEqual(rows,[replacement[key],b])
            self.assertEqual(counts,{'replaced_baseline_pcs':1,'retained_baseline_pcs':1})
            # A new identity outside the static delta must fail closed.
            with self.assertRaisesRegex(InputError,'undeclared template'):
                list(baseline_rows(path,{key:'new-a',other:'changed-b'},changed,replacement,Counter()))
            # Qualification of different source bytes cannot replace this PC.
            changed[key]['encoding']='020180e0'
            with self.assertRaisesRegex(InputError,'source instruction'):
                list(baseline_rows(path,{key:'new-a'},changed,replacement,Counter()))

    def test_shared_owner_identity_and_static_isa_scope_are_required(self):
        row={'rva':4,'isa':'A32','size':4,'template_hash':'candidate','instruction':'add',
             'encoding':'010180e0','ownership':'owned_packet','peephole':{'rules':['R6_dead_scratch']}}
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);lib=root/'libfixture.so';lib.mkdir()
            write_json(lib/'emit-summary.json',{'decision':'PASS','peephole':{'version':'v2'}})
            path=lib/'sr-map.jsonl.gz'
            write_gzip_jsonl(path,[row,row])
            index,changed=map_index(root,['libfixture.so'])
            self.assertEqual((len(index),len(changed)),(1,1))
            write_gzip_jsonl(path,[{**row,'ownership':'fallback_lookup_qualified'},row])
            _,changed=map_index(root,['libfixture.so'])
            self.assertEqual(next(iter(changed.values()))['ownership'],'owned_packet')
            write_gzip_jsonl(path,[{**row,'ownership':'fallback_lookup_qualified'}])
            _,changed=map_index(root,['libfixture.so'])
            self.assertEqual(next(iter(changed.values()))['ownership'],'fallback_lookup_qualified')
            write_gzip_jsonl(path,[row,{**row,'template_hash':'different'}])
            with self.assertRaisesRegex(InputError,'shared owners'):
                map_index(root,['libfixture.so'])
            write_gzip_jsonl(path,[{**row,'isa':'T32'}])
            with self.assertRaisesRegex(InputError,'static family/ISA'):
                map_index(root,['libfixture.so'])

    def test_qualified_bytes_must_bind_the_emitted_candidate(self):
        key=('libfixture.so',4,'A32',4)
        row={'library':key[0],'rva':4,'isa':'A32','size':4,'template_hash':'qualified'}
        with patch('tools.sr_range_optimizer_f_tier._render_exact_pc_batch',return_value=(row,)):
            with self.assertRaisesRegex(InputError,'product-template identity'):
                render([],None,[],{}, {key:{'template_hash':'another'}},{})
            result={}
            render([],None,[],{}, {key:{'template_hash':'qualified'}},result)
            self.assertEqual(result,{key:row})
