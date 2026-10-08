"""Load frozen integer extension contracts and require complete native evidence."""
from pathlib import Path
from .errors import InputError
from .io import read_json, read_jsonl, stable_digest
from .sr_qualify import SrQualificationCase, _template_hash
from .sr_template_core import TemplateInstance, TemplateContext
from .sr_templates_int import integer_template_registry
from .sr_range_optimizer import RangeOptimizerTemplateRegistry


def restore_integer_case(record):
    row=dict(record);instance=dict(row.pop('template_instance'))
    instance['encoding']=bytes.fromhex(instance['encoding'])
    for key in ('oracle_landings','host_landings'):
        if row[key]: raise InputError('SR_REPLAY_EXTENSION: unsupported landings')
        row[key]=()
    if row['memory_vector_profile'] is not None or row['control_vector_profile'] is not None:
        raise InputError('SR_REPLAY_EXTENSION: non-integer contract')
    return SrQualificationCase(template_instance=TemplateInstance(**instance),**row)


def load_integer_extension(plan_dir: Path, results_dir: Path):
    plan=read_json(plan_dir/'replay-plan.json')
    preserved=list(read_jsonl(plan_dir/'preserved-cases.jsonl'))
    fresh=list(read_jsonl(plan_dir/'extension-cases.jsonl'))
    if (plan.get('decision')!='READY' or plan.get('schema')!='sr_o2_source_extension_v1'
            or stable_digest(dict(preserved=preserved,fresh=fresh,shards=plan['shards']))!=plan['contract_identity']):
        raise InputError('SR_REPLAY_EXTENSION: frozen contract changed')
    old=tuple(map(restore_integer_case,preserved));new=tuple(map(restore_integer_case,fresh))
    ids=[c.instance_id for c in (*old,*new)]
    shard_ids=[i for s in plan['shards'] for i in s]
    if len(set(ids))!=len(ids) or sorted(shard_ids)!=sorted(c.instance_id for c in new):
        raise InputError('SR_REPLAY_EXTENSION: duplicate or incomplete cases/shards')
    summary=read_json(results_dir/'summary.json')
    if (summary.get('decision')!='PASS' or summary.get('qualified_instances')!=len(new)
            or Path(summary.get('replay_plan','')).resolve()!=(plan_dir/'replay-plan.json').resolve()
            or summary.get('exact_pc_numerator')!=sum(c.accepted_pc_count for c in new)
            or summary.get('exact_pc_denominator')!=plan['exact_pc_denominator']):
        raise InputError('SR_REPLAY_EXTENSION: complete source evidence missing')
    ledger=read_json(results_dir/'merged/form-ledger.json')
    if stable_digest({k:v for k,v in ledger.items() if k!='form_ledger_id'})!=ledger.get('form_ledger_id'):
        raise InputError('SR_REPLAY_EXTENSION: merged ledger changed')
    entries={}
    for form in ledger['forms']:
        for record in form['instances']:
            i=record['instance_id']
            if i in entries:raise InputError('SR_REPLAY_EXTENSION: repeated ledger case')
            entries[i]=(form,record)
    if set(entries)!={c.instance_id for c in new}:
        raise InputError('SR_REPLAY_EXTENSION: incomplete ledger')
    registry=RangeOptimizerTemplateRegistry(integer_template_registry(),'v1')
    for c in new:
        form,r=entries[c.instance_id];inst=c.template_instance
        expected=registry.emit(inst,TemplateContext.create(c.instance_id,guest_pc=c.guest_pc))
        digest=r.get('device_result_digest')
        if (r.get('status')!='qualified' or r.get('vector_count')!=c.vector_count
                or r.get('accepted_pc_count')!=c.accepted_pc_count or r.get('fallback_pc_count')!=0
                or r.get('instance')!=dict(isa=inst.isa,encoding=inst.encoding.hex(),it_cond=inst.it_cond)
                or form['form_key']!=dict(c.form_key) or r.get('template_hash')!=_template_hash(expected)
                or not isinstance(digest,str) or len(digest)!=64
                or any(x not in '0123456789abcdef' for x in digest)
                or digest!=r.get('host_result_digest')):
            raise InputError('SR_REPLAY_EXTENSION: independent case evidence differs')
    index={c.instance_id:c for c in new}
    return old,new,tuple(tuple(index[i] for i in s) for s in plan['shards'])
