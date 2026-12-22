#!/usr/bin/env python3
"""Publish byte-bound SR-A9 delta evidence from a complete O2 replay.

Retain baseline F-tier rows verbatim as records. Replace only the statically
declared changed ranges, using canonical SR-A9 encoding/masking helpers and
identity-validated source/native evidence. This never promotes S/D/A tiers.
"""
import argparse
import heapq
import os
import threading
import time
from collections import Counter
from pathlib import Path

from armport.sr_range_optimizer import read_range_optimizer_report
from armport.errors import InputError
from armport.io import read_json, read_jsonl, sha256_file, stable_digest, write_gzip_jsonl, write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_f_tier import (
    _EncodingCache, _ExactPcEvidence, _ExactPcWork, _render_exact_pc_batch, _merge_pc_metadata,
    _qualified_encoding, _product_emission, _validate_ledger_identity,
)
from armport.sr_emitter import template_identity_hash
from armport.sr_function import product_registry
from armport.sr_template_core import TemplateInstance, TemplateContext
from armport.sr_templates_ctl import control_template, ControlUnsupported
from armport.sr_decode import UnsupportedEncoding
from armport.sr_qualify import SrOracleHttpClient
from armport.sr_qualify_int import INTEGER_BINDINGS, _integer_pages
from armport.sr_range_optimizer import RangeOptimizerTemplateRegistry, SR_RANGE_OPTIMIZER_V2_FAMILIES
if __package__:
    from .sr_range_optimizer_replay import case_key, source_groups, validate_ledger
else:
    from sr_range_optimizer_replay import case_key, source_groups, validate_ledger


NEW_RULES = frozenset({'R6_dead_scratch','R7_shift_operands','R8_short_constants',
                       'R9_logical_moves','R10_conditional_moves'})


def pc_key(row):
    return row['library'], int(row['rva']), row['isa'], int(row['size'])


def map_index(emission, libraries, *, baseline_keys=None, closure=None):
    index = {};changed = {}
    for library in libraries:
        summary = read_json(emission/library/'emit-summary.json')
        if summary.get('decision')!='PASS' or read_range_optimizer_report(summary, {}).get('version')!='v2':
            raise InputError('SR_O2_F_DELTA: complete v2 emission required')
        for row in read_jsonl(emission/library/'sr-map.jsonl.gz'):
            key = (library,row['rva'],row['isa'],row['size'])
            previous = index.setdefault(key,row['template_hash'])
            if previous != row['template_hash']:
                raise InputError('SR_O2_F_DELTA: shared owners have different template identities')
            if (closure is not None and baseline_keys is not None
                    and row.get('ownership') == 'owned_packet'):
                repair = False
                if key in baseline_keys and row.get('transfer') in {'tail','continuation'}:
                    instance=TemplateInstance(row['isa'],bytes.fromhex(row['encoding']),row.get('it_cond'),{})
                    try:
                        template=control_template(instance,TemplateContext.create(row['guest_pc'],guest_pc=row['guest_pc']))
                        repair=template.elided and not template.links
                    except (ControlUnsupported,UnsupportedEncoding):
                        pass
                if key not in baseline_keys or repair:
                    closure[key]={**row,'library':library}
            if NEW_RULES.intersection(row.get('peephole',{}).get('rules',())):
                if row['isa']!='A32' or row['instruction'] not in SR_RANGE_OPTIMIZER_V2_FAMILIES:
                    raise InputError('SR_O2_F_DELTA: changed PC is outside static family/ISA scope')
                ownership=row.get('ownership')
                if ownership not in {'owned_packet','fallback_lookup_qualified'}:
                    raise InputError('SR_O2_F_DELTA: changed source ownership is invalid')
                if key in changed:
                    ownership=_merge_pc_metadata((changed[key]['ownership'],None),(ownership,None))[0]
                changed[key]={**row,'library':library,'ownership':ownership}
    return index,changed


def source_key(row):
    instance=row.get('instance',row)
    return row['library'],instance['isa'],instance['encoding'],instance.get('it_cond')


def validate_component_sources(emission, inputs, libraries):
    if len(inputs)!=len(libraries) or {component['name'] for component in inputs}!=set(libraries):
        raise InputError('SR_O2_F_CLOSURE: source component composition differs')
    for component in inputs:
        summary=read_json(emission/component['name']/'emit-summary.json')
        # source_digest describes generated assembly, not the source ELF.
        # Original instruction bytes are checked by current_closure_forms.
        if summary.get('image_base')!=component['image_base']:
            raise InputError('SR_O2_F_CLOSURE: emission guest image binding differs')


def validate_owned_pc_scope(request, candidates):
    """A complete source request must still describe the current static owners."""
    wanted={
        (item['library'],item['isa'],item['encoding'],item['it_cond'])
        for item in request['instructions']}
    actual={key:row for key,row in candidates.items() if source_key(row) in wanted}
    expected={}
    for item in request['instructions']:
        for pc in item['owned_pcs']:
            key=(item['library'],pc['rva'],item['isa'],len(bytes.fromhex(item['encoding'])))
            if key in expected:raise InputError('SR_O2_F_CLOSURE: duplicate requested owned PC')
            expected[key]=(item['encoding'],item['it_cond'],pc['guest_pc'],pc['transfer'])
    if len(expected)!=request['owned_exact_pcs'] or set(actual)!=set(expected):
        raise InputError('SR_O2_F_CLOSURE: whole requested owned cohort differs')
    for key,row in actual.items():
        if (row.get('ownership')!='owned_packet'
                or (row['encoding'],row.get('it_cond'),row['guest_pc'],row['transfer'])!=expected[key]):
            raise InputError('SR_O2_F_CLOSURE: requested source/product PC binding differs')


def validate_owned_cache(client, shard, pages, records, label):
    oracle,hit,_=client.execute(shard,pages,full_observations=False,run_label=label)
    if not hit or {row.instance_id for row in oracle.instances}!={case.instance_id for case in shard}:
        raise InputError('SR_O2_F_CLOSURE: complete immutable owned source batch required')
    for observation in oracle.instances:
        if records[observation.instance_id]['device_result_digest']!=observation.observation_digest.hex():
            raise InputError('SR_O2_F_CLOSURE: owned ledger differs from physical ARM32 source')


def load_owned_source(root, candidates, label):
    """Consume complete frozen source contracts, without rerunning the worker."""
    if __package__:
        from .sr_owned_source_qualify import validate_results,validate_request,restore,FAMILIES
    else:
        from sr_owned_source_qualify import validate_results,validate_request,restore,FAMILIES
    from armport.sr_device_oracle import SrOraclePage
    validation=validate_results(root/'plan',root/'execution')
    manifest=read_json(root/'plan/replay-plan.json')
    request=read_json(Path(manifest['request']));validate_request(request)
    validate_owned_pc_scope(request,candidates)
    worker=read_json(root/'execution/worker-capabilities.json')
    evidence={};hits=0;instances=0;vectors=0
    for family,entry in manifest['families'].items():
        body=read_json(Path(entry['replay']))
        cases=tuple(restore(row) for row in body['cases'])
        by_id={case.instance_id:case for case in cases}
        base=FAMILIES[family][1]();registry=base if family=='a8' else RangeOptimizerTemplateRegistry(base,'v2')
        records=validate_ledger(root/f'execution/{family}-merged/form-ledger.json',cases,registry)
        by_record={row['instance_id']:row for row in records}
        clients={}
        for ordinal,ids in enumerate(body['shards']):
            shard=tuple(by_id[i] for i in ids);library=shard[0].template_instance.library
            if library not in clients:
                client=SrOracleHttpClient(worker['endpoint'],os.environ['ARMPORT_TOKEN'],Path(manifest['cache']),
                    census_binding=FAMILIES[family][2][library],cache_read_policy='cache-only')
                if any(client.capabilities.get(field)!=worker.get(field) for field in (
                    'provider_identity','capability_identity','worker_session_generation',
                    'execution_semantics_version','vector_generator_version')):
                    raise InputError('SR_O2_F_CLOSURE: physical source provider/session differs')
                clients[library]=client
            pages=tuple(SrOraclePage(row['guest_address'],bytes.fromhex(row['contents']),row['permissions'])
                for row in read_json(Path(body['page_batches'][ordinal]['path']))['pages'])
            validate_owned_cache(clients[library],shard,pages,by_record,label+'-owned-source')
            hits+=1;instances+=len(shard);vectors+=sum(case.vector_count for case in shard)
        for i in body['requested_ids']:
            case=by_id[i];row=by_record[i];instance=case.template_instance
            key=(instance.library,instance.isa,instance.encoding.hex(),instance.it_cond)
            if key in evidence:raise InputError('SR_O2_F_CLOSURE: duplicate qualified owned encoding')
            evidence[key]=_ExactPcEvidence(family,instance,'qualified',None,row['template_hash'],row['vector_count'])
    if len(evidence)!=request['encodings']:
        raise InputError('SR_O2_F_CLOSURE: complete owned source extension required')
    return evidence,{'root':str(root),'decision':validation['decision'],'encodings':len(evidence),
        'exact_pc':{'numerator':request['owned_exact_pcs'],'denominator':request['owned_exact_pcs']},
        'source_cache':{'hits':hits,'misses':0},'full_batch_instances':instances,'vectors':vectors,
        'request_identity':request['request_identity']}


def validate_closure_witness(row, form, qualified, registry, cache, *, image_bases=None):
    """Reuse an accepted encoding contract, never just an exact-PC row."""
    if (row.get('tier')!='F' or row.get('status')!='qualified'
            or qualified.get('status')!='qualified'
            or row.get('qualification_family')!=qualified.get('qualification_family')
            or row.get('qualification_template_hash')!=qualified.get('template_hash')
            or row.get('vector_count')!=qualified.get('vector_count')
            or type(row.get('vector_count')) is not int or row['vector_count']<64
            or source_key(row)!=source_key(qualified)):
        raise InputError('SR_O2_F_CLOSURE: preserved encoding qualification differs')
    instance=TemplateInstance(row['isa'],bytes.fromhex(row['instance']['encoding']),
                              row['instance'].get('it_cond'),form,row['library'])
    # Baseline exact-PC records use the product image base.
    if image_bases is None:
        from armport.sr_product import load_product_profile, product_image_bases
        image_bases = product_image_bases(load_product_profile())
    library = row['library']
    if library == 'libsr_guest_support.so' and 'sr_guest_support' in image_bases:
        library = 'sr_guest_support'
    guest=(image_bases[library]+int(row['rva']))&0xffffffff
    result,_=_product_emission(instance,guest,registry)
    if row.get('template_hash')!=template_identity_hash(result,guest):
        raise InputError('SR_O2_F_CLOSURE: preserved template changed; replay required')
    encoded=_qualified_encoding(instance,guest,registry,cache)
    if (encoded[0].hex()!=row.get('qualified_bytes')
            or encoded[1].hex()!=row.get('byte_mask')):
        raise InputError('SR_O2_F_CLOSURE: preserved template changed; replay required')
    return _ExactPcEvidence(qualified['qualification_family'],instance,'qualified',None,
                            qualified['template_hash'],qualified['vector_count'])


def closure_evidence(baseline, base_summary, candidates, registry, selected_evidence,
                     *, component_inputs=None, request_path=None, source_evidence=()):
    """Validate immutable accepted form evidence and a byte-bound witness."""
    ledger=read_json(baseline/'form-ledger.json');_validate_ledger_identity(ledger)
    if ledger['form_ledger_id']!=base_summary['artifacts']['form_ledger_id']:
        raise InputError('SR_O2_F_CLOSURE: accepted form artifact changed')
    contract={field:ledger.get(field) for field in (
        'sr_contract_id','execution_semantics_version','vector_generator_version')}
    wanted={source_key(row) for row in candidates.values()}
    qualified={}
    for form in ledger['forms']:
        for row in form['instances']:
            key=source_key(row)
            if key in wanted:
                if key in qualified:raise InputError('SR_O2_F_CLOSURE: duplicate qualification')
                qualified[key]=(form['form_key'],row)
    del ledger
    evidence=dict(selected_evidence);cache=_EncodingCache();deferred={}
    bases=None if component_inputs is None else {
        component['name']:component['image_base'] for component in component_inputs}
    for row in read_jsonl(baseline/'sr-f-tier-exact-pcs.jsonl.gz'):
        key=source_key(row)
        if key not in wanted or key in evidence:continue
        if key not in qualified:
            deferred.setdefault(key,row)
            continue
        form,record=qualified[key]
        try:
            evidence[key]=validate_closure_witness(row,form,record,registry,cache,image_bases=bases)
        except InputError as error:
            # An obsolete product witness is unavailable evidence. Keep looking
            # for an independently accepted witness for the current bytes.
            if str(error)!='SR_O2_F_CLOSURE: preserved template changed; replay required':raise
        if wanted <= evidence.keys():
            break
    missing=wanted-set(evidence)
    sources=[*base_summary.get('source_evidence',()),*source_evidence]
    checked=set()
    while missing and sources:
        source=sources.pop(0)
        root=Path(source['f_tier']);ledger_path=Path(source['ledger'])
        identity=(root.resolve(),ledger_path.resolve())
        if identity in checked:continue
        checked.add(identity)
        supplement,summary=accepted_source_evidence(root,ledger_path,
            {key:row for key,row in candidates.items() if source_key(row) in missing},
            registry,component_inputs=component_inputs,expected_contract=contract)
        evidence.update(supplement)
        sources.extend(summary.get('source_evidence',()))
        missing=wanted-set(evidence)
    if missing:
        if component_inputs is not None and request_path is not None:
            write_closure_request(candidates,missing,component_inputs,request_path)
        raise InputError('SR_O2_F_CLOSURE: '+str(len(missing))+' encodings lack validated source contracts')
    for key,row in deferred.items():
        item=evidence[key]
        record=dict(library=item.instance.library,instance=dict(isa=item.instance.isa,
            encoding=item.instance.encoding.hex(),it_cond=item.instance.it_cond),status=item.status,
            qualification_family=item.family,template_hash=item.qualification_template_hash,
            vector_count=item.vector_count)
        try:
            evidence[key]=validate_closure_witness(row,dict(item.instance.form_key),record,
                registry,cache,image_bases=bases)
        except InputError as error:
            # The inherited contract has already supplied a current byte-bound
            # witness. A stale location cannot replace it or grant promotion.
            if str(error)!='SR_O2_F_CLOSURE: preserved template changed; replay required':raise
    return {key:evidence[key] for key in wanted}


def accepted_source_evidence(root, ledger_path, candidates, registry, *, component_inputs=None,
                             expected_contract=None):
    """Reuse immutable published witnesses bound to their accepted source ledger.

    A range-optimizer delta binds its canonical candidate ledger separately from
    its baseline ledger. Its exact-PC artifact supplies the library binding;
    the matching qualified template contract must come from that bound ledger.
    Older templates that differ from the current product are ineligible.
    """
    summary=read_json(root/'sr-a9-summary.json')
    body={k:v for k,v in summary.items() if k!='report_id'}
    exact=root/'sr-f-tier-exact-pcs.jsonl.gz'
    if (summary.get('decision')!='PASS' or stable_digest(body)!=summary.get('report_id')
            or sha256_file(exact)!=summary.get('artifacts',{}).get('exact_pc_sha256')):
        raise InputError('SR_O2_F_CLOSURE: accepted source artifact changed')
    ledger=read_json(ledger_path);_validate_ledger_identity(ledger)
    if expected_contract is not None and any(
            ledger.get(field)!=value for field,value in expected_contract.items()):
        raise InputError('SR_O2_F_CLOSURE: accepted source execution contract differs')
    delta=summary.get('schema')=='sr_o2_f_tier_delta_publication_v1'
    expected=(summary.get('candidate_ledger_identity') if delta else
              summary.get('artifacts',{}).get('form_ledger_id'))
    if ledger['form_ledger_id']!=expected:
        raise InputError('SR_O2_F_CLOSURE: accepted source ledger binding differs')
    wanted={source_key(row) for row in candidates.values()}
    wanted_encodings={key[1:] for key in wanted}
    qualified={}
    for form in ledger['forms']:
        for row in form['instances']:
            if row.get('status')!='qualified':continue
            instance_key=(row['instance']['isa'],row['instance']['encoding'],row['instance'].get('it_cond'))
            if (instance_key not in wanted_encodings if delta else source_key(row) not in wanted):continue
            key=((row['instance']['isa'],row['instance']['encoding'],row['instance'].get('it_cond'),
                  row['template_hash'],row['vector_count']) if delta else source_key(row))
            if key in qualified:
                # Family ledgers can qualify identical templates in several
                # source libraries. The accepted exact-PC artifact binds the
                # library; equivalent contracts share the same form and bytes.
                if not delta or qualified[key][0]!=form['form_key']:
                    raise InputError('SR_O2_F_CLOSURE: ambiguous accepted source contract')
                continue
            qualified[key]=(form['form_key'],row)
    del ledger
    evidence={};cache=_EncodingCache()
    bases=None if component_inputs is None else {
        component['name']:component['image_base'] for component in component_inputs}
    for row in read_jsonl(exact):
        key=source_key(row)
        if key not in wanted or key in evidence or row.get('tier')!='F':continue
        lookup=((row['instance']['isa'],row['instance']['encoding'],row['instance'].get('it_cond'),
                 row['qualification_template_hash'],row['vector_count']) if delta else key)
        if lookup not in qualified or (delta and row.get('qualification_family')!='a5'):continue
        form,record=qualified[lookup]
        if delta:
            if (record.get('device_result_digest')!=record.get('host_result_digest')
                    or not isinstance(record.get('device_result_digest'),str)
                    or len(record['device_result_digest'])!=64):
                raise InputError('SR_O2_F_CLOSURE: accepted native/source replay differs')
            record={**record,'library':row['library'],'qualification_family':'a5'}
        try:
            evidence[key]=validate_closure_witness(row,form,record,registry,cache,image_bases=bases)
        except InputError as error:
            if str(error)!='SR_O2_F_CLOSURE: preserved template changed; replay required':raise
        if wanted<=evidence.keys():break
    return evidence,summary


def current_closure_forms(candidates, inputs):
    """Bind the static worklist to current census forms and original bytes."""
    from elftools.elf.elffile import ELFFile
    wanted={source_key(row) for row in candidates.values()}; forms={}
    for component in inputs:
        library=component['name']
        for row in read_jsonl(Path(component['census'])):
            instance=TemplateInstance.from_census_record(row)
            key=(library,instance.isa,instance.encoding.hex(),instance.it_cond)
            if key in wanted:forms[key]=dict(instance.form_key)
        subset=[row for row in candidates.values() if row['library']==library]
        if not subset:continue
        with Path(component['source']).open('rb') as stream:
            elf=ELFFile(stream)
            if elf['e_machine']!='EM_ARM':
                raise InputError('SR_O2_F_CLOSURE: original source must be ARM32')
            sections=[(int(s['sh_addr']),s.data()) for s in elf.iter_sections()
                      if s['sh_type']!='SHT_NOBITS' and int(s['sh_flags'])&2]
        for row in subset:
            rva=int(row['rva']);raw=bytes.fromhex(row['encoding'])
            matches=[data[rva-base:rva-base+len(raw)] for base,data in sections
                     if base<=rva and rva+len(raw)<=base+len(data)]
            if (matches!=[raw] or row['size']!=len(raw)
                    or row['guest_pc']!=(int(component['image_base'])+rva)&0xffffffff):
                raise InputError('SR_O2_F_CLOSURE: current source bytes or guest binding differ')
    if set(forms)!=wanted:
        raise InputError('SR_O2_F_CLOSURE: current census lacks a required instance')
    return forms


def validate_current_closure(candidates, inputs, evidence):
    forms=current_closure_forms(candidates,inputs)
    if any(form!=dict(evidence[key].instance.form_key) for key,form in forms.items()):
        raise InputError('SR_O2_F_CLOSURE: current census form differs from qualification')


def write_closure_request(candidates, missing, inputs, path):
    """Publish a complete static source worklist, never partial F acceptance."""
    from armport.sr_templates_ctl import decode_instance
    from armport.sr_templates_int import INTEGER_MNEMONICS
    from armport.sr_templates_mem import MEMORY_MNEMONICS
    rows={key:row for key,row in candidates.items() if source_key(row) in missing}
    forms=current_closure_forms(rows,inputs); requests=[];counts=Counter()
    for key in sorted(missing):
        library,isa,encoding,it_cond=key;owned=sorted((row for row in rows.values()
            if source_key(row)==key),key=lambda row:row['rva'])
        first=owned[0];form=forms[key]
        instance=TemplateInstance(isa,bytes.fromhex(encoding),it_cond,form,library)
        decoded=decode_instance(instance,first['guest_pc'])
        mnemonic=form['base_mnemonic']
        family=('a8' if decoded.control is not None else 'a5' if mnemonic in INTEGER_MNEMONICS
                else 'a6' if mnemonic in MEMORY_MNEMONICS else None)
        if family is None:raise InputError('SR_O2_F_CLOSURE: missing encoding has no canonical family')
        counts[family]+=len(owned)
        requests.append({'library':library,'isa':isa,'encoding':encoding,'it_cond':it_cond,
            'qualification_family':family,'form_key':form,'owned_exact_pc_weight':len(owned),
            'source_exemplar_rva':first['rva'],'source_exemplar_guest_pc':first['guest_pc'],
            'owned_pcs':[{'rva':row['rva'],'guest_pc':row['guest_pc'],'transfer':row['transfer']}
                         for row in owned]})
    request={'schema':'sr_o2_owned_source_contract_request_v1','decision':'NEEDS_SOURCE_QUALIFICATION',
        'encodings':len(requests),'owned_exact_pcs':len(rows),'family_exact_pc_weights':dict(counts),
        'components':[component for component in inputs
                      if component['name'] in {key[0] for key in missing}],
        'ownership_policy':'owned_packet only; every requested original source byte checked',
        'source_vectors':'VERIFY must freeze canonical IDs, seeds, vectors and full batches before execution',
        'instructions':requests,'exact_pc_promotion':0}
    request['request_identity']=stable_digest(request)
    path.parent.mkdir(parents=True,exist_ok=True);write_json(path,request)
    return request


def baseline_rows(path, index, changed, replacement, counts):
    """Check old exact-PC bindings while retaining evidence outside this delta."""
    previous = None
    for row in read_jsonl(path):
        key = pc_key(row)
        if previous is not None and key <= previous:
            raise InputError('SR_O2_F_DELTA: baseline exact-PC order/accounting differs')
        previous = key
        if key in changed:
            if (row.get('instance',{}).get('isa') != changed[key]['isa']
                    or row.get('instance',{}).get('encoding') != changed[key]['encoding']):
                raise InputError('SR_O2_F_DELTA: changed source instruction differs from baseline')
            counts['replaced_baseline_pcs'] += 1
            yield replacement[key]
        else:
            if key in index and row.get('template_hash') != index[key]:
                raise InputError('SR_O2_F_DELTA: an undeclared template changed')
            counts['retained_baseline_pcs'] += 1
            yield row


def validate_sources(contract,result,groups,records,label):
    by_record={r['instance_id']:r for r in records}
    clients={};cache_hits=0
    for group,ordinal in contract['phases']['campaign']['batches']:
        shard=groups[group][ordinal-1];library=shard[0].template_instance.library
        if library not in clients:
            clients[library]=SrOracleHttpClient(result['endpoint'],os.environ['ARMPORT_TOKEN'],
                Path(contract['cache']),census_binding=INTEGER_BINDINGS[library],cache_read_policy='cache-only')
        oracle,hit,_=clients[library].execute(shard,_integer_pages(shard),full_observations=False,
                                             run_label=label+'-F-source-validation')
        if not hit or {r.instance_id for r in oracle.instances}!={c.instance_id for c in shard}:
            raise InputError('SR_O2_F_DELTA: complete immutable source batch required')
        for observation in oracle.instances:
            if by_record[observation.instance_id]['device_result_digest']!=observation.observation_digest.hex():
                raise InputError('SR_O2_F_DELTA: canonical ledger differs from physical ARM32 source')
        cache_hits+=1
    return cache_hits


def publish(contract_path, campaign, emission, baseline, gate, output, component_images=None, component_inputs=None,
            owned_source_root=None):
    if output.exists():
        raise InputError('SR_O2_F_DELTA: fresh publication namespace required')
    contract = read_json(contract_path)
    if contract.get('contract_identity') != stable_digest({k:v for k,v in contract.items() if k!='contract_identity'}):
        raise InputError('SR_O2_F_DELTA: execution contract changed')
    if sha256_file(Path(contract['admission'])) != contract['admission_sha256']:
        raise InputError('SR_O2_F_DELTA: frozen admission changed')
    result = read_json(campaign/'summary.json')
    denominator = contract['phases']['campaign']['exact_pc_denominator']
    if (result.get('decision')!='PASS' or result.get('phase')!='campaign'
            or result.get('contract_identity')!=contract['contract_identity']
            or result.get('exact_pc')!={'numerator':denominator,'denominator':denominator}):
        raise InputError('SR_O2_F_DELTA: complete canonical candidate replay required')
    construction = read_json(gate)
    if construction.get('decision')!='PASS' or construction.get('determinism',{}).get('decision')!='PASS':
        raise InputError('SR_O2_F_DELTA: deterministic emission required')
    base_summary = read_json(baseline/'sr-a9-summary.json')
    base_path = baseline/'sr-f-tier-exact-pcs.jsonl.gz'
    if base_summary.get('decision')!='PASS' or sha256_file(base_path)!=base_summary['artifacts']['exact_pc_sha256']:
        raise InputError('SR_O2_F_DELTA: immutable accepted baseline differs')
    reporter = ProgressReporter(script_name='sr-o2-byte-bound-evidence')
    event = {'stage':'sr-o2-F-delta','phase':'validate-replay','progress':0}
    stop = threading.Event()
    def heartbeat():
        while not stop.wait(15):reporter.report(event)
    thread = threading.Thread(target=heartbeat,daemon=True);thread.start();reporter.report(event)
    started = time.monotonic()
    try:
        cases,groups,_,source_plan = source_groups(read_json(Path(contract['admission'])))
        if source_plan['contract_identity']!=contract['source_contract_identity']:
            raise InputError('SR_O2_F_DELTA: frozen ARM32 source batches differ')
        selected = tuple(c for group,ordinal in contract['phases']['campaign']['batches']
                         for c in groups[group][ordinal-1])
        registry = RangeOptimizerTemplateRegistry(product_registry(),'v2')
        records = validate_ledger(campaign/'merged/form-ledger.json',selected,registry)
        # Check the physical-source digests again at this publication boundary,
        # rather than trusting equality between two strings in a saved ledger.
        event['phase']='validate-immutable-source-cache';reporter.report(event)
        cache_hits=validate_sources(contract,result,groups,records,output.name)
        by_case = {c.instance_id:c for c in selected}
        evidence = []
        by_key = {}
        for row in records:
            case = by_case[row['instance_id']]
            by_key[case_key(case)] = len(evidence)
            evidence.append(_ExactPcEvidence('a5',case.template_instance,'qualified',None,
                row['template_hash'],row['vector_count']))
        event['phase']='index-product-ranges';reporter.report(event)
        libraries = tuple(sorted(construction['libraries']))
        if component_inputs is not None:
            validate_component_sources(emission,component_inputs,libraries)
        old_keys={pc_key(row) for row in read_jsonl(base_path)}
        closure={}
        index,changed = map_index(emission,libraries,baseline_keys=old_keys,closure=closure)
        admission = read_json(Path(contract['admission']))
        expected_weights = Counter()
        for row in read_jsonl(Path(admission['profile']).parent/'affected-instances.jsonl'):
            expected_weights.update(row['exact_pc_weights'])
        images=component_images or {name:name for name in libraries}
        if set(images)!=set(libraries) or not set(images.values())<=set(expected_weights):
            raise InputError('SR_O2_F_DELTA: explicit component/native-image binding required')
        if len(changed)!=denominator or Counter(images[k[0]] for k in changed)!=expected_weights:
            raise InputError('SR_O2_F_DELTA: emitted changed-PC cohort differs from static profile')
        # Apply the existing SR-A9 static ownership boundary. Instruction
        # replay alone never converts held-out fallback PCs into F/S evidence.
        held_out=sum(row['ownership']=='fallback_lookup_qualified' for row in changed.values())
        changed={key:row for key,row in changed.items() if row['ownership']=='owned_packet'}
        eligible=len(changed)
        # Ownership closure is declared from the complete static map, before
        # any rendering. Reuse only validated unchanged qualification, or the
        # already validated v2 campaign. Fallbacks never enter this worklist.
        additional={key:row for key,row in closure.items() if key not in changed}
        event['phase']='validate-current-owned-closure';reporter.report(event)
        selected_evidence={(item.instance.library,item.instance.isa,item.instance.encoding.hex(),
                            item.instance.it_cond):item for item in evidence}
        owned_report=None
        if owned_source_root is not None:
            extension,owned_report=load_owned_source(owned_source_root,additional,output.name)
            if set(extension)&set(selected_evidence):
                raise InputError('SR_O2_F_CLOSURE: source extension overlaps current replay')
            selected_evidence.update(extension)
        retained_evidence=closure_evidence(baseline,base_summary,additional,registry,selected_evidence,
            component_inputs=component_inputs,request_path=output/'owned-source-contract-request.json')
        if additional:
            if component_inputs is None:
                raise InputError('SR_O2_F_CLOSURE: current source/census composition required')
            validate_current_closure(additional,component_inputs,retained_evidence)
        closure_slots={}
        for key,item in sorted(retained_evidence.items()):
            closure_slots[key]=len(evidence);evidence.append(item)
        scope={**changed,**additional}
        pending=[];replacement={};cache=_EncodingCache()
        for key,row in sorted(scope.items()):
            source_key=(row['library'],row['isa'],row['encoding'])
            slot=(closure_slots.get((row['library'],row['isa'],row['encoding'],row.get('it_cond')))
                  if key in additional else by_key.get(source_key))
            if slot is None and row['library']=='libfmodex.so':
                slot=by_key.get(('libsr_guest_support.so',row['isa'],row['encoding']))
            if slot is None:
                raise InputError('SR_O2_F_DELTA: changed PC lacks validated source/native evidence')
            pending.append(_ExactPcWork(row['library'],row['rva'],row['isa'],row['size'],row['guest_pc'],slot))
            if len(pending)==512:
                render(pending,registry,evidence,cache,scope,replacement);pending.clear()
                event.update(phase='encode-qualified-delta',items_completed=len(replacement),items_total=len(scope))
                reporter.report(event)
        if pending:render(pending,registry,evidence,cache,scope,replacement)
        # Discover only absent keys, without retaining the large baseline rows.
        missing=sorted(set(scope)-old_keys)
        output.mkdir(parents=True)
        target=output/'sr-f-tier-exact-pcs.jsonl.gz'
        counts=Counter(new_qualified_pcs=len(missing))
        event['phase']='preserve-and-merge-baseline';reporter.report(event)
        rows=heapq.merge(baseline_rows(base_path,index,scope,replacement,counts),
                         (replacement[k] for k in missing),key=pc_key)
        write_gzip_jsonl(target,rows)
        if counts['replaced_baseline_pcs']+counts['new_qualified_pcs']!=len(scope):
            raise InputError('SR_O2_F_DELTA: complete delta merge differs')
        report={'schema':'sr_o2_f_tier_delta_publication_v1','gate':'sr-a9-range-optimizer-delta',
            'decision':'PASS','exact_pc':{'numerator':eligible,'denominator':eligible},
            'instruction_replay_exact_pc':{'numerator':denominator,'denominator':denominator},
            'owned_closure_exact_pc':{'numerator':len(additional),'denominator':len(additional)},
            'closure_new_owned_pcs':sum(key not in old_keys for key in additional),
            'closure_transfer_rebindings':sum(key in old_keys for key in additional),
            'held_out_fallback_exact_pcs':held_out,'ownership_policy':'canonical SR-A9; owned_packet only',
            'component_native_images':images,
            'baseline':str(baseline),'baseline_report_identity':base_summary['report_id'],
            'candidate_contract_identity':contract['contract_identity'],
            'candidate_ledger_identity':read_json(campaign/'merged/form-ledger.json')['form_ledger_id'],
            'emission':str(emission),'counts':dict(counts),'artifacts':{'exact_pc_sha256':sha256_file(target)},
            'source_cache':{'hits':cache_hits,'misses':0},
            'owned_source_extension':owned_report,
            'wall_seconds':time.monotonic()-started,'s_tier_promotion':0}
        report['report_id']=stable_digest(report);write_json(output/'sr-a9-summary.json',report)
        print('v2-F-delta=PASS exact_pc='+str(eligible)+'/'+str(eligible)+
              ' held_out_fallback='+str(held_out)+' replaced='+str(counts['replaced_baseline_pcs'])+
              ' new='+str(counts['new_qualified_pcs']))
        return report
    finally:
        stop.set();thread.join()


def render(work,registry,evidence,cache,changed,replacement):
    for row in _render_exact_pc_batch(work,registry,evidence,cache):
        key=pc_key(row)
        if row['template_hash']!=changed[key]['template_hash']:
            raise InputError('SR_O2_F_DELTA: qualified product-template identity differs')
        replacement[key]=row


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('contract','campaign','emission','baseline','gate','output'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--construction-config',type=Path,help='predeclared source-component/native-image composition')
    p.add_argument('--owned-source-root',type=Path,help='complete frozen current-owned source qualification')
    args=p.parse_args()
    existed=args.output.exists()
    try:
        images=None if args.construction_config is None else read_json(args.construction_config)['native_image_for_component']
        inputs=None if args.construction_config is None else read_json(args.construction_config)['libraries']
        publish(args.contract,args.campaign,args.emission,args.baseline,args.gate,args.output,images,inputs,args.owned_source_root)
        return 0
    except Exception as error:
        if not existed:
            args.output.mkdir(parents=True,exist_ok=True)
            write_json(args.output/'failure.json',{'decision':'STOP','gate':'sr-a9-range-optimizer-delta',
                'failure':str(error),'exact_pc_promotion':0})
        ProgressReporter(script_name='sr-o2-byte-bound-evidence').report(
            stage='sr-o2-F-delta',phase='STOP',progress=0)
        print('v2-F-delta=STOP gate=sr-a9-range-optimizer-delta failure='+str(error))
        return 1


if __name__=='__main__':raise SystemExit(main())
