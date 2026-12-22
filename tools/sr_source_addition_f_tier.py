#!/usr/bin/env python3
"""Qualify newly owned PCs using immutable accepted encoding contracts.

Preserve all baseline rows. New locations require an accepted form-ledger
contract, a byte-validated old witness, current ELF bytes and census form,
and exact agreement with canonical product encoding. No function promotion.
"""
import argparse
import heapq
import os
from pathlib import Path

from armport.sr_range_optimizer import read_range_optimizer_report
from armport.errors import InputError
from armport.io import read_json, read_jsonl, sha256_file, stable_digest, write_gzip_jsonl, write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_f_tier import _EncodingCache, _ExactPcWork, _render_exact_pc_batch
from armport.sr_function import product_registry
from armport.sr_program import _decode_packet_rows
from armport.sr_range_optimizer import RangeOptimizerTemplateRegistry
from armport.sr_template_core import TemplateContext
if __package__:
    from .sr_range_optimizer_f_tier import closure_evidence, pc_key, source_key, validate_current_closure
else:
    from sr_range_optimizer_f_tier import closure_evidence, pc_key, source_key, validate_current_closure


def validate_recovered_pc_scope(candidates, recovered, component):
    """Every source instruction of every added owner must occur exactly once."""
    from elftools.elf.elffile import ELFFile
    with Path(component['source']).open('rb') as handle:
        elf = ELFFile(handle)
        sections = {i:(int(section['sh_addr']), section.data())
                    for i,section in enumerate(elf.iter_sections())
                    if section['sh_type'] != 'SHT_NOBITS'}
    expected = {}
    for _,function,_ in _decode_packet_rows(list(enumerate(recovered)), (sections, 'recovered-functions')):
        for pc in function.pcs:
            key=(component['name'],pc.rva,pc.isa,pc.size)
            if key in expected:
                raise InputError('SR_SOURCE_F_CLOSURE: overlapping recovered source PCs')
            expected[key]=(function.function_id,pc.encoding.hex(),pc.it_cond,
                           (component['image_base']+pc.rva)&0xffffffff)
    if not expected or set(candidates) != set(expected):
        raise InputError('SR_SOURCE_F_CLOSURE: complete recovered source PC scope required')
    for key,row in candidates.items():
        if (row['function'],row['encoding'],row.get('it_cond'),row['guest_pc']) != expected[key]:
            raise InputError('SR_SOURCE_F_CLOSURE: recovered source PC binding differs')


def validate_emitted_template(row, qualified, instance, summary, version):
    if qualified['template_hash']==row['template_hash']:return False
    # F-tier records remain the independently qualified strict primitives.
    # Literal-only alignment elision is a separately proved product transform,
    # audited again by B2 and the changed-function execution gates.
    from armport.sr_templates_ctl import decode_instance
    from armport.sr_vfp_alignment import relax_vfp_alignment, VFP_ALIGNMENT_CONTRACT
    from armport.sr_range_optimizer import optimize_template
    from armport.sr_emitter import template_identity_hash
    alignment=summary.get('vfp_alignment',{})
    if (row.get('vfp_alignment')!='host' or alignment.get('policy')!='host'
            or alignment.get('contract')!=VFP_ALIGNMENT_CONTRACT
            or alignment.get('qualification')!='REQUIRED'
            or read_range_optimizer_report(summary, {}).get('version')!=version):
        raise InputError('SR_SOURCE_F_CLOSURE: current product encoding differs from qualification')
    context=TemplateContext.create(row['guest_pc'],guest_pc=row['guest_pc'])
    decoded=decode_instance(instance,row['guest_pc'])
    result,changed=relax_vfp_alignment(product_registry().emit(instance,context),decoded,context)
    if version is not None:result=optimize_template(result,instance,context,version=version).result
    if not changed or template_identity_hash(result,row['guest_pc'])!=row['template_hash']:
        raise InputError('SR_SOURCE_F_CLOSURE: unproved product alignment transform')
    return True


def source_product_policy(summaries):
    """Bind proof generation to the emitted product, not inherited metadata.

    An ownership publication can inherit an older publication whose summary
    predates optimizer metadata. Its accepted bytes remain evidence, but cannot
    choose the template policy for newly recovered source instructions.
    """
    versions={read_range_optimizer_report(row, {}).get('version') for row in summaries.values()}
    if (not summaries or any(row.get('decision')!='PASS' for row in summaries.values())
            or len(versions)!=1 or not versions <= {None,'v1','v2'}):
        raise InputError('SR_SOURCE_F_CLOSURE: consistent accepted product policy required')
    return next(iter(versions))


def publish(config, supplement, emission, baseline, output, source_evidence=()):
    if output.exists():
        raise InputError('SR_SOURCE_F_CLOSURE: fresh output required')
    reporter = ProgressReporter(script_name='sr-source-addition-f-tier')
    reporter.report(stage='source ownership closure',phase='validate accepted contracts',progress=0)
    base = read_json(baseline/'sr-a9-summary.json')
    source = baseline/'sr-f-tier-exact-pcs.jsonl.gz'
    if base.get('decision') != 'PASS' or sha256_file(source) != base['artifacts']['exact_pc_sha256']:
        raise InputError('SR_SOURCE_F_CLOSURE: accepted baseline bytes differ')
    recovered = list(read_jsonl(supplement/'recovered-functions.jsonl'))
    owners = {r['function_id'] for r in recovered}
    if not owners or len(owners) != len(recovered):
        raise InputError('SR_SOURCE_F_CLOSURE: unique recovered owners required')
    inventory = read_json(supplement/'module_inventory.json')
    if sha256_file(Path(inventory['input'])) != inventory['input_sha256']:
        raise InputError('SR_SOURCE_F_CLOSURE: original source bytes differ')
    components = [row for row in config['libraries']
                  if Path(row['source']).resolve() == Path(inventory['input']).resolve()]
    if len(components) != 1:
        raise InputError('SR_SOURCE_F_CLOSURE: unique source component binding required')
    candidates = {}
    for component in components:
        name = component['name']
        for row in read_jsonl(emission/name/'sr-map.jsonl.gz'):
            if row['function'] not in owners:
                continue
            if row['ownership'] != 'owned_packet':
                raise InputError('SR_SOURCE_F_CLOSURE: owned source instruction required')
            row = {**row,'library':name}
            key = pc_key(row)
            if key in candidates:
                raise InputError('SR_SOURCE_F_CLOSURE: duplicate recovered PC')
            candidates[key] = row
    validate_recovered_pc_scope(candidates,recovered,components[0])
    summaries={component['name']:read_json(emission/component['name']/'emit-summary.json')
               for component in components}
    registry = product_registry()
    version = source_product_policy(summaries)
    if version is not None:
        registry = RangeOptimizerTemplateRegistry(registry,version)
    # Preserve the complete static worklist when accepted source contracts are
    # missing. The failed F-tier gate must leave a concrete input for the
    # canonical source-qualification workflow, rather than requiring callers
    # to reconstruct the missing cohort from diagnostics.
    evidence = closure_evidence(baseline,base,candidates,registry,{},
        component_inputs=config['libraries'],
        request_path=output/'owned-source-contract-request.json',source_evidence=source_evidence)
    validate_current_closure(candidates,config['libraries'],evidence)
    ordered = sorted(evidence)
    slots = {key:i for i,key in enumerate(ordered)}
    work = [_ExactPcWork(row['library'],row['rva'],row['isa'],row['size'],row['guest_pc'],slots[source_key(row)])
            for _,row in sorted(candidates.items())]
    added = list(_render_exact_pc_batch(work,registry,[evidence[k] for k in ordered],_EncodingCache()))
    if len(added) != len(candidates):
        raise InputError('SR_SOURCE_F_CLOSURE: incomplete qualified source scope')
    alignment_pcs=sum(validate_emitted_template(candidates[pc_key(row)],row,
        evidence[source_key(row)].instance,summaries[row['library']],version) for row in added)
    output.mkdir(parents=True)
    reporter.report(stage='source ownership closure',phase='preserve baseline and append proved locations',progress=75)
    def old_rows():
        previous = None
        for row in read_jsonl(source):
            key = pc_key(row)
            if key in candidates:
                raise InputError('SR_SOURCE_F_CLOSURE: recovered PC already in baseline')
            if previous is not None and key <= previous:
                raise InputError('SR_SOURCE_F_CLOSURE: baseline is not canonical ordered unique evidence')
            previous = key
            yield row
    target = output/source.name
    write_gzip_jsonl(target,heapq.merge(old_rows(),sorted(added,key=pc_key),key=pc_key))
    for filename in ('form-ledger.json','mismatch-triage.jsonl.gz'):
        os.link(baseline/filename,output/filename)
    report = dict(schema='sr_source_ownership_f_closure_v1',gate='sr-a9-source-ownership-closure',
        decision='PASS',baseline=str(baseline.resolve()),baseline_report_id=base['report_id'],
        exact_pc=dict(numerator=len(added),denominator=len(added)),
        artifacts=dict(exact_pc_sha256=sha256_file(target),form_ledger_id=base['artifacts']['form_ledger_id']),
        f_tier_exact_pcs=base['f_tier_exact_pcs']+len(added),
        range_optimizer_version=version,
        source_evidence=[*base.get('source_evidence',()),*source_evidence],
        proved_literal_alignment_pcs=alignment_pcs,
        source_contracts=len(evidence),function_exact_pc_promotion=0)
    report['report_id'] = stable_digest(report)
    write_json(output/'sr-a9-summary.json',report)
    reporter.report(stage='source ownership closure',phase='PASS',progress=100)
    print('source_F_closure=PASS added_exact_pcs=%d/%d accepted_encoding_contracts=%d function_promotion=0' % (
        len(added),len(added),len(evidence)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('config','supplement','emission','baseline','output'):
        parser.add_argument('--'+key,type=Path,required=True)
    parser.add_argument('--source-evidence',nargs=2,action='append',default=[],
        metavar=('F_TIER','LEDGER'),help='accepted historical F-tier and its bound contract ledger')
    args = parser.parse_args()
    sources=[dict(f_tier=str(Path(root).resolve()),ledger=str(Path(ledger).resolve()))
             for root,ledger in args.source_evidence]
    publish(read_json(args.config),args.supplement,args.emission,args.baseline,args.output,sources)
