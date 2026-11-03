#!/usr/bin/env python3
"""Recover complete prefixes only for unchanged, closed compiled owner graphs.

An aggregate linked image may change after a targeted repair. This does not
reuse evidence for a changed owner: its entire resolved native closure must
retain exact object, assembly, entry, instruction-map and coverage-block bytes.
Both constructions and every structural/link/coverage prerequisite must pass.
The runner, source fixture, execution implementation, input contract, device
capability and complete statically predeclared cohort must remain identical.
"""
from __future__ import annotations

import argparse
import copy
import subprocess
import sys
from collections import defaultdict
from itertools import zip_longest
from pathlib import Path

from armport.errors import InputError
from armport.io import read_json, read_jsonl, stable_digest, write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_b3_pipeline import stage_checkpoint_binding, validate_checkpoint_prefix
from armport.sr_stage_checkpoint import StageCheckpointCache
from armport.sr_coverage_fn import iter_map_groups

try:
    from .sr_function_helper_checkpoint_recover import checkpoint_context
except ImportError:
    from sr_function_helper_checkpoint_recover import checkpoint_context


def same_file(left, right):
    if left.samefile(right):return True
    if left.stat().st_size != right.stat().st_size:return False
    with left.open('rb') as a,right.open('rb') as b:
        while True:
            first,second=a.read(1024*1024),b.read(1024*1024)
            if first!=second:return False
            if not first:return True


def equivalent_elf_program_image(first,second):
    fields=('e_type','e_machine','e_version','e_entry','e_phoff','e_shoff',
            'e_flags','e_ehsize','e_phentsize','e_phnum','e_shentsize',
            'e_shnum','e_shstrndx')
    if (first.elfclass!=second.elfclass or first.little_endian!=second.little_endian
            or any(first.header[field]!=second.header[field] for field in fields)):
        return False
    left_segments=list(first.iter_segments())
    right_segments=list(second.iter_segments())
    if len(left_segments)!=len(right_segments):return False
    return all(dict(a.header)==dict(b.header) and a.data()==b.data()
               for a,b in zip(left_segments,right_segments))


def same_loaded_elf_image(left,right):
    """Compare the exact ELF contract consumed by the dynamic loader.

    Debug/string tables outside program segments do not affect execution, but
    every ELF header field and every program-header byte range must match.
    This proves runner equivalence only during checkpoint recovery; normal
    work-cache identities remain full-file identities.
    """
    try:
        from elftools.elf.elffile import ELFFile
        with left.open('rb') as a,right.open('rb') as b:
            return equivalent_elf_program_image(ELFFile(a),ELFFile(b))
    except Exception:
        return False


def require_fixed_environment(old, new, libraries):
    allowed={name+'/'+label for name in libraries
             for label in ('entries','map','product','coverage','coverage-map')}
    if old.keys()!=new.keys():
        raise InputError('SR_ARTIFACT_RECOVERY: execution environment inventory differs')
    for key in sorted(old):
        if key=='runner' and same_loaded_elf_image(old[key],new[key]):continue
        if key not in allowed and not same_file(old[key],new[key]):
            raise InputError('SR_ARTIFACT_RECOVERY: fixed execution input differs: '+key)


def emission_root(root):
    config=read_json(root/'qualification-config.json')
    return Path(config.get('construction_root',root))/'emission-1'


def owner_artifacts(directory):
    entries=defaultdict(list)
    for row in read_jsonl(directory/'entries.jsonl'):entries[row['function']].append(row)
    symbols={owner:next(r['symbol'] for r in rows if r['kind']=='primary_function_entry')
             for owner,rows in entries.items()}
    return symbols,entries


def require_link_provenance(root,output,libraries,reporter):
    """Canonical builders must reproduce the actual bound images exactly.

    This prevents stale or modified object/source files from being used as a
    proxy for the bytes that produced the original checked observations.
    """
    config=read_json(root/'qualification-config.json')
    prepared=Path(config.get('preparation_root',root))
    for name in libraries:
        for kind,script,files in (
                ('target','sr_function_target_link.py',('product-intercept.so','intercepts.S')),
                ('coverage','sr_function_coverage_build.py',('coverage-intercept.so',
                    'coverage-map.jsonl.gz','coverage-intercepts.S','coverage-intercepts.o'))):
            reporter.report(phase='reproduce '+kind+' '+name,progress=40)
            destination=output/kind/name
            destination.parent.mkdir(parents=True,exist_ok=True)
            command=[sys.executable,str(Path(__file__).with_name(script)),
                     str(emission_root(root)/name),'-o',str(destination)]
            if kind=='coverage':command+=['--workers','4']
            with destination.with_suffix('.log').open('w') as log:
                result=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT)
            if result.returncode:
                raise InputError('SR_ARTIFACT_RECOVERY: canonical provenance rebuild failed')
            if any(not same_file(destination/member,prepared/kind/name/member) for member in files):
                raise InputError('SR_ARTIFACT_RECOVERY: linked artifact provenance differs')


def equivalent_owners(old_root,new_root,libraries,old_context,new_context):
    equal={}
    for name in libraries:
        old,new=emission_root(old_root)/name,emission_root(new_root)/name
        osymbols,oentries=owner_artifacts(old)
        nsymbols,nentries=owner_artifacts(new)
        if osymbols.keys()!=nsymbols.keys():
            raise InputError('SR_ARTIFACT_RECOVERY: source owner inventory differs')
        seen=set()
        for before,after in zip_longest(iter_map_groups(old/'sr-map.jsonl.gz'),
                                        iter_map_groups(new/'sr-map.jsonl.gz')):
            if before is None or after is None or before[0]!=after[0]:
                raise InputError('SR_ARTIFACT_RECOVERY: map group inventory/order differs')
            symbol,omaps=before
            _,nmaps=after
            owner=omaps[0]['function']
            if owner in seen or osymbols.get(owner)!=symbol:
                raise InputError('SR_ARTIFACT_RECOVERY: duplicate or unbound map owner')
            seen.add(owner)
            key=name,owner
            equal[key]=(nsymbols[owner]==symbol and oentries[owner]==nentries[owner]
                and omaps==nmaps
                and bool(old_context['coverage_blocks'].get(key))
                and old_context['coverage_blocks'].get(key)==new_context['coverage_blocks'].get(key)
                and all(same_file(old/'functions'/(symbol+suffix),new/'functions'/(symbol+suffix))
                        for suffix in ('.s','.o')))
        if seen!=osymbols.keys():raise InputError('SR_ARTIFACT_RECOVERY: incomplete maps')
    return equal


def unchanged_prefix(records,old_index,new_index,equivalent):
    # Freeze the complete static partition before reading any outcomes.
    unchanged=[]
    for record in records:
        key=record['library'],record['function_id']
        before,after=old_index.owners(*key),new_index.owners(*key)
        unchanged.append(before==after and bool(before) and
                         all(equivalent.get((key[0],owner),False) for owner in before))
    prefix=next((index for index,same in enumerate(unchanged) if not same),len(unchanged))
    return prefix,sum(not same for same in unchanged)


def require_preparation(root):
    config=read_json(root/'qualification-config.json')
    constructed=Path(config.get('construction_root',root))
    if read_json(constructed/'construction-status.json').get('decision')!='PASS':
        raise InputError('SR_ARTIFACT_RECOVERY: construction has not passed')
    state=read_json(root/'qualification-status.json')
    required={'affected-plan','static-admission'}
    for row in config['libraries']:
        name=row['name']
        required.update(('b2-'+name,'target-'+name,'coverage-'+name))
        for path in (root/'b2'/name/'sr-b2-summary.json',root/'target'/name/'link-summary.json',
                     root/'coverage'/name/'coverage-summary.json'):
            if read_json(path).get('decision')!='PASS':
                raise InputError('SR_ARTIFACT_RECOVERY: static prerequisite has not passed')
    if not required<=set(state.get('completed',())):
        raise InputError('SR_ARTIFACT_RECOVERY: canonical static prerequisites are incomplete')
    return [row['name'] for row in config['libraries']]


def recovery_run_settings(old_root,new_root):
    """Reuse the frozen stage settings when a not-yet-started run has none.

    The affected-plan path is the sole run-local setting. If the new run has
    already materialized its settings, they must match the prior contract
    after normalizing that path; otherwise it is unsafe to recover evidence.
    """
    old_path=old_root/'function-run-config.json'
    old=read_json(old_path)
    plan_key='native_helper_plan'
    expected_old=(old_root/'affected-plan').resolve()
    if plan_key not in old or Path(old[plan_key]).resolve()!=expected_old:
        raise InputError('SR_ARTIFACT_RECOVERY: previous helper plan path is not canonical')
    new_path=new_root/'function-run-config.json'
    if new_path.is_file():
        new=read_json(new_path)
        if plan_key not in new or Path(new[plan_key]).resolve()!=(new_root/'affected-plan').resolve():
            raise InputError('SR_ARTIFACT_RECOVERY: current helper plan path is not canonical')
        old_contract=dict(old);new_contract=dict(new)
        old_contract.pop(plan_key);new_contract.pop(plan_key)
        if old_contract!=new_contract:
            raise InputError('SR_ARTIFACT_RECOVERY: function run settings differ')
    else:
        new=copy.deepcopy(old)
        new[plan_key]=str((new_root/'affected-plan').resolve())
    return old,new


def equivalent_input_contract(old,new):
    """The aggregate plan is replaced only by the complete owner closure proof."""
    left,right=copy.deepcopy(old),copy.deepcopy(new)
    try:
        for value in (left,right):
            composition=value['native_helper_composition']
            if 'plan' not in composition:return False
            composition['plan']='<validated-owner-closures>'
    except (KeyError,TypeError):
        return False
    return left==right


def recover(args):
    old_root,new_root=args.previous.resolve(),args.current.resolve()
    output=args.output.resolve()
    if output.exists():raise InputError('SR_ARTIFACT_RECOVERY: fresh proof output required')
    output.mkdir(parents=True)
    reporter=ProgressReporter(script_name='sr-artifact-checkpoint-recovery')
    reporter.report(phase='validate canonical static prerequisites',progress=0)
    libraries=require_preparation(new_root)
    if require_preparation(old_root)!=libraries:
        raise InputError('SR_ARTIFACT_RECOVERY: library inventory differs')
    old_settings,new_settings=recovery_run_settings(old_root,new_root)
    old_options,old,old_paths=checkpoint_context(old_root,output/'previous',reporter,old_settings)
    options,new,new_paths=checkpoint_context(new_root,output/'current',reporter,new_settings)
    require_fixed_environment(old_paths,new_paths,libraries)
    if (old['pilot_records']!=new['pilot_records'] or not equivalent_input_contract(old['input_contract'],new['input_contract'])
            or old['capability_identity']!=new['capability_identity']):
        raise InputError('SR_ARTIFACT_RECOVERY: source cohort/input/device contract differs')
    changed_libraries=[name for name in libraries if any(
        not same_file(old_paths[name+'/'+label],new_paths[name+'/'+label])
        for label in ('product','coverage'))]
    require_link_provenance(old_root,output/'previous-provenance',changed_libraries,reporter)
    require_link_provenance(new_root,output/'current-provenance',changed_libraries,reporter)
    reporter.report(phase='compare complete compiled owner graphs',progress=60)
    equal=equivalent_owners(old_root,new_root,libraries,old,new)
    prefix,changed=unchanged_prefix(new['pilot_records'],old['native_helpers'],new['native_helpers'],equal)
    selected=tuple(enumerate(new['pilot_records']))
    before=stage_checkpoint_binding(old_options,old,selected)
    after=stage_checkpoint_binding(options,new,selected)
    previous=StageCheckpointCache(old_options.stage_checkpoint_cache).load(before)
    if previous is None:raise InputError('SR_ARTIFACT_RECOVERY: exact original checkpoint absent')
    evidence=validate_checkpoint_prefix(previous,selected,old)
    count=min(prefix,len(evidence))
    recovered=copy.deepcopy(evidence[:count])
    for item in recovered:
        item['input_contract']=copy.deepcopy(new['input_contract'])
    validate_checkpoint_prefix(dict(evidence=recovered,complete=False),selected,new)
    proof=dict(schema='sr-artifact-checkpoint-recovery-v1',decision='READY',
        scope='checkpoint_recovery_only',exact_pcs_promoted=0,previous_binding=before,new_binding=after,
        functions_planned=len(selected),original_completed=len(evidence),unchanged_prefix=prefix,
        changed_static_closures=changed,changed_compiled_owners=sum(not x for x in equal.values()),
        recovered_functions=count,remaining_functions=len(selected)-count,
        requirements=['passed deterministic construction and canonical static prerequisites',
            'identical execution implementation, source fixture, runner and worker capability',
            'identical complete predeclared cohort and input contract',
            'identical resolved native owner closures',
            'exact object, source, entry, map and coverage-block equivalence for every recovered closure',
            'validated complete original evidence; no changed owner evidence carried'])
    proof['artifact_identity']=stable_digest(proof)
    write_json(output/'recovery-proof.json',proof)
    if args.publish:
        if not count:raise InputError('SR_ARTIFACT_RECOVERY: no equivalent prefix')
        cache=StageCheckpointCache(options.stage_checkpoint_cache)
        proof['publication']=cache.store(after,recovered,complete=count==len(selected))
        published=validate_checkpoint_prefix(cache.load(after),selected,new)
        if len(published)<count or published[:count]!=recovered:
            raise InputError('SR_ARTIFACT_RECOVERY: publication did not retain the verified prefix')
        write_json(output/'recovery-publication.json',proof)
    reporter.report(phase='compiled artifact recovery validated',progress=100)
    print('artifact-recovery=READY recovered=%d remaining=%d changed_owners=%d changed_closures=%d published=%s promotion=0' % (
        count,len(selected)-count,proof['changed_compiled_owners'],changed,args.publish),flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--previous',type=Path,required=True)
    parser.add_argument('--current',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--publish',action='store_true')
    recover(parser.parse_args())


if __name__=='__main__':main()
