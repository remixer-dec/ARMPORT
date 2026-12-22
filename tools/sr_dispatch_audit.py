#!/usr/bin/env python3
"""Audit every statically affected jump binding without publishing qualification.

Uses the frozen construction inputs and baseline map. Assembling a binding
checks its encoding and local branch distances; it does not replace ARM32
source replay, complete emission, A9, B2 or function-level qualification.
"""
from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path
import subprocess
import time

from armport.errors import InputError
from armport.io import read_json, read_jsonl, write_json, write_jsonl
from armport.progress_reporting import ProgressReporter
from armport.sr_contract import get_sr_contract
from armport.sr_emitter import FunctionEmitter, template_identity_hash
from armport.sr_function import product_registry
from armport.sr_program import EmitLibrary, _Resolver, load_library_functions
from armport.sr_jump_tables import LINEAR_JUMP_TABLE_MAX_TARGETS
from armport.sr_template_core import TemplateContext, TemplateInstance
from armport.sr_templates_ctl import control_template, harness_binding


def audit(config_path: Path, baseline: Path, output: Path) -> dict:
    if output.exists():
        raise InputError('SR_DISPATCH_AUDIT: fresh output required')
    config = read_json(config_path)
    output.mkdir(parents=True)
    reporter = ProgressReporter(script_name='SR-F2 dispatch static audit')
    contract = get_sr_contract()
    registry = product_registry()
    rows, components = [], []
    started = time.monotonic()
    for component in config['libraries']:
        name = component['name']
        reporter.report(stage='dispatch static audit', phase='source ownership: '+name,
                        items_completed=len(components), items_total=len(config['libraries']))
        library = EmitLibrary(**{
            key: Path(value) if key in {'source', 'packets', 'census', 'executable_ownership'}
            else value for key, value in component.items()})
        functions, plt, shared = load_library_functions(library)
        resolver = _Resolver(library, functions, plt, shared)
        resolver.build()
        selected = [(function, pc, tuple(sorted(set(targets))))
                    for function in functions for pc, targets in sorted(function.jump_tables.items())
                    if len(set(targets)) > LINEAR_JUMP_TABLE_MAX_TARGETS]
        keys = {(function.function_id, pc) for function, pc, _ in selected}
        prior = {}
        if keys:
            for record in read_jsonl(baseline/name/'sr-map.jsonl.gz'):
                key = (record['function'], record['rva'])
                if key in keys:
                    if key in prior:
                        raise InputError('SR_DISPATCH_AUDIT: duplicate baseline binding')
                    prior[key] = record
        if set(prior) != keys:
            raise InputError('SR_DISPATCH_AUDIT: baseline binding cohort differs')
        directory = output/name
        directory.mkdir()
        reasons, exact = Counter(), set()
        for ordinal, (function, rva, targets) in enumerate(selected):
            pc = next(pc for pc in function.pcs if pc.rva == rva)
            old = prior[(function.function_id, rva)]
            if (old['encoding'], old['isa'], old['size'], old['transfer']) != (
                    pc.encoding.hex(), pc.isa, pc.size, 'jump_table'):
                raise InputError('SR_DISPATCH_AUDIT: baseline source or transfer differs')
            instance = TemplateInstance(pc.isa, pc.encoding, pc.it_cond, {}, library=name)
            guest = resolver.guest(rva)
            template = control_template(instance, TemplateContext(guest, contract, guest_pc=guest))
            identity = template_identity_hash(harness_binding(template, guest)[0], guest)
            if identity != old['template_hash']:
                raise InputError('SR_DISPATCH_AUDIT: instruction value template changed')
            emitter = FunctionEmitter(resolver, function, {}, registry, contract)
            lines = emitter.transfers.jump_table(pc, guest, targets)
            other = FunctionEmitter(resolver, function, {}, registry, contract)
            if lines != other.transfers.jump_table(pc, guest, tuple(reversed(targets))):
                raise InputError('SR_DISPATCH_AUDIT: target order changes dispatch')
            # Each binding is assembled separately: function-local destination
            # labels may be shared by several dispatch PCs in the same owner.
            text = '\n'.join(('.arch armv8-a', '.text', *lines, *emitter.transfers.trailer,
                              *(f'.Lg_{target:08x}:\nnop' for target in targets)))+'\n'
            stem = f'{ordinal:04d}-{rva:08x}'
            source, obj = directory/(stem+'.s'), directory/(stem+'.o')
            source.write_text(text)
            result = subprocess.run(['aarch64-linux-gnu-as', '-o', str(obj), str(source)],
                                    capture_output=True, text=True)
            if result.returncode:
                (directory/(stem+'.assembler.log')).write_text(result.stderr)
                raise InputError('SR_DISPATCH_AUDIT: binding assembly failed; input retained '+str(source))
            for index, line in enumerate(lines):
                if line.startswith('cbnz ') and lines[index+2] != line.rsplit(', ', 1)[1]+':':
                    raise InputError('SR_DISPATCH_AUDIT: nonlocal equality branch')
                if line.startswith('tbnz ') and lines[index+2] != line.rsplit(', ', 1)[1]+':':
                    raise InputError('SR_DISPATCH_AUDIT: nonlocal ordering branch')
            count = len(targets)
            row = dict(library=name, function_id=function.function_id, rva=rva,
                       guest_pc=guest, isa=pc.isa, encoding=pc.encoding.hex(),
                       targets=list(targets), target_count=count, max_comparisons=count.bit_length(),
                       control_source=template.source, condition=template.condition,
                       owner_source_pcs=len(function.pcs), has_calls=bool(function.call_branches),
                       has_returns=bool(function.returns), has_tail_edges=bool(function.tail_edges),
                       binding_object=str(obj), source_template_unchanged=True)
            rows.append(row)
            exact.add(rva)
            reasons[pc.isa] += 1
            reporter.report(stage='dispatch static audit', phase='assemble: '+name,
                            items_completed=ordinal+1, items_total=len(selected))
        components.append(dict(library=name, bindings=len(selected), exact_pcs=len(exact),
                               owners=len({f.function_id for f, _, _ in selected}), shapes=dict(reasons)))
        print('dispatch_static library=%s bindings=%d exact_pcs=%d owners=%d' %
              (name, len(selected), len(exact), components[-1]['owners']), flush=True)
    write_jsonl(output/'bindings.jsonl', rows)
    denominator = len({(row['library'], row['rva']) for row in rows})
    summary = dict(decision='STATIC_CHECKS_PASS', qualification='NOT_RUN',
                   config=str(config_path), baseline=str(baseline), components=components,
                   bindings=len(rows), candidate_exact_pcs=denominator,
                   max_targets=max((row['target_count'] for row in rows), default=0),
                   max_comparisons=max((row['max_comparisons'] for row in rows), default=0),
                   promotion_exact_pc=dict(numerator=0, denominator=denominator),
                   source_replay='NOT_RUN', a9='NOT_RUN', b2='NOT_RUN', apk='NOT_RUN',
                   wall_seconds=round(time.monotonic()-started, 3))
    write_json(output/'summary.json', summary)
    reporter.report(stage='dispatch static audit', phase='complete; qualification pending', progress=100)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    summary = audit(args.config, args.baseline, args.output)
    print('dispatch_static=%s bindings=%d candidate_exact_pcs=%d promotion=0/%d max_comparisons=%d' %
          (summary['decision'], summary['bindings'], summary['candidate_exact_pcs'],
           summary['candidate_exact_pcs'], summary['max_comparisons']))


if __name__ == '__main__':
    main()
