#!/usr/bin/env python3
"""Retain the first callback-binding failure from an existing sr emit command.

This diagnostic only loads the original source packets. It never emits, repairs,
filters a cohort, changes an oracle, or promotes execution evidence.
"""
import argparse
import json
import shutil
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB

from armport.errors import InputError
from armport.io import read_jsonl, write_json
from armport.sr_function import EmitLibrary, load_library_functions
from armport.sr_product import load_product_profile, product_image_bases
from armport.workflow_progress import WorkflowProgress


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--command', type=Path, required=True)
    parser.add_argument('--library', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    command = json.loads(args.command.read_text())
    values = command['arguments']
    cwd = Path(command['cwd'])
    def path(value):
        value = Path(value)
        return value if value.is_absolute() else cwd / value
    profile = load_product_profile(path(values[values.index('--product-profile') + 1]))
    specs = [values[i+1].split(':') for i, value in enumerate(values) if value == '--library']
    selected = [spec for spec in specs if spec[0] == args.library]
    if len(selected) != 1 or len(selected[0]) not in (4, 5):
        parser.error('one explicit source/packet/census library is required')
    spec = selected[0]
    library = EmitLibrary(spec[0], path(spec[1]), path(spec[2]), path(spec[3]),
        product_image_bases(profile)[spec[0]], path(spec[4]) if len(spec) == 5 else None)
    args.output.mkdir(parents=True, exist_ok=False)
    workflow = WorkflowProgress(args.output/'progress.json', campaign='sr-callback-first-failure',
        stages=('read-only-reproduction',))
    with workflow.stage('read-only-reproduction'):
        workflow.reporter.report(phase='reproduce original callback binding; no emission', progress=0, cpus_active=1)
        try:
            load_library_functions(library)
        except InputError as error:
            trace = error.__traceback__
            binding = None
            while trace:
                if trace.tb_frame.f_code.co_name == 'bind_callback_entries':
                    binding = trace.tb_frame.f_locals
                trace = trace.tb_next
            if binding is None or 'row' not in binding:
                raise
            row = binding['row']
            escape = row.get('escape_pc', row.get('call_pc'))
            matches = binding['owners'].get(escape, ())
            targets = binding['owners'].get(binding['address'], ())
            def owner_record(owner, pc):
                return dict(symbol=owner.symbol, ordinal=owner.ordinal, start=owner.start,
                    mode=owner.mode, pc=pc.rva, isa=pc.isa, encoding=pc.encoding.hex())
            result = dict(decision='REPRODUCED', reason=str(error), reference=dict(row),
                target_address=binding['address'], pointer_mode=binding['mode'],
                source_owners=[owner_record(*x) for x in matches],
                target_owners=[owner_record(*x) for x in targets], emission='NOT_RUN',
                exact_pc_promotion='UNMEASURED', cache_reads=0, cache_hits=0)
            write_json(args.output/'first-failure.json', result)
            ordinals = {owner.ordinal for owner, _ in (*matches, *targets)}
            with (args.output/'original-packets.jsonl').open('w') as out:
                for ordinal, packet in enumerate(read_jsonl(library.packets)):
                    if ordinal in ordinals:
                        out.write(json.dumps(packet, separators=(',', ':'))+'\n')
                    if ordinals and ordinal >= max(ordinals):
                        break
            lines = []
            for label, pairs, center in (('source', matches, escape),
                                          ('target', targets, binding['address'])):
                for owner, _ in pairs:
                    for pc in [p for p in owner.pcs if center-64 <= p.rva <= center+16]:
                        decoder = Cs(CS_ARCH_ARM, CS_MODE_ARM if pc.isa == 'A32' else CS_MODE_THUMB)
                        instruction = next(decoder.disasm(pc.encoding, pc.rva), None)
                        text = instruction.mnemonic+' '+instruction.op_str if instruction else 'undecoded'
                        lines.append(f'{label} {pc.rva:#010x} {pc.isa} {pc.encoding.hex()} {text}')
            (args.output/'source-context.txt').write_text('\n'.join(lines)+'\n')
            for relative in ('src/armport/sr_function.py', 'src/armport/sr_callback_entries.py',
                             'src/armport/sr_address_taken_entries.py'):
                dest = args.output/'source-snapshot'/relative
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(cwd/relative, dest)
            actual = ','.join(pc.isa for _, pc in targets) or 'unowned'
            print(f'callback_failure=REPRODUCED escape={escape:#x} pointer={row["pointer"]:#x} '
                  f'pointer_mode={binding["mode"]} owned_isa={actual} source_owners={len(matches)} '
                  f'target_owners={len(targets)} packets={len(ordinals)}')
        else:
            raise RuntimeError('original callback-binding failure did not reproduce; no emission attempted')


if __name__ == '__main__':
    main()
