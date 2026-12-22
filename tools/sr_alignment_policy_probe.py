#!/usr/bin/env python3
"""Predeclare and measure ARM32 alignment policy without translating the probe."""

from __future__ import annotations

import argparse
import os
import subprocess
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.io import write_json
from armport.sr_device_oracle import SrOraclePage
from armport.sr_qualify import SrOracleHttpClient, SrQualificationCase, compare_observations
from armport.sr_template_core import TemplateInstance
from armport.sr_vectors import SrMemoryVectorProfile, NativeVectorGenerator, build_native_vector_generator
from armport.sr_function_abi import SrFunctionIntercept, SR_FUNCTION_INTERCEPT_SENTINEL
from armport.sr_verify_fn import SrFunctionHttpClient
if __package__:
    from .sr_function_worker_canary import HEAP, SENTINEL, batch
else:
    from sr_function_worker_canary import HEAP, SENTINEL, batch


DATA = 0x28002000
CODE_PAGE = 0x14001000
# The instance oracle owns an optional four-byte STREX prefix and a Thumb
# IT prefix before the instruction. Keep both inside the executable mapping.
CODE = CODE_PAGE + 16


@dataclass(frozen=True)
class Form:
    label: str
    mode: str
    instruction: str
    alignment: int
    base: int = 2


def forms() -> tuple[Form, ...]:
    result = []
    for mode in ('arm', 'thumb'):
        def add(label, instruction, alignment=4, base=2):
            result.append(Form(mode + '-' + label, mode, instruction, alignment, base))
        for operation in ('vldr', 'vstr'):
            for width in ('s', 'd'):
                for base in (2, 13):
                    add(f'{operation}-{width}-r{base}', f'{operation} {width}0, [r{base}]', base=base)
        for operation in ('vldm', 'vstm'):
            for addressing in ('ia', 'db'):
                for width in ('s', 'd'):
                    # Decrement-before without writeback is not an encoding.
                    for writeback in (('', '!') if addressing == 'ia' else ('!',)):
                        add(f'{operation}{addressing}-{width}-wb{bool(writeback)}',
                            f'{operation}{addressing} r2{writeback}, {{{width}0-{width}1}}')
        for operation in ('vpush', 'vpop'):
            for width in ('s', 'd'):
                add(f'{operation}-{width}', f'{operation} {{{width}0-{width}1}}', base=13)
        for operation in ('ldrd', 'strd'):
            for base in (2, 13):
                add(f'{operation}-r{base}', f'{operation} r0, r1, [r{base}]', base=base)
        for operation in ('ldm', 'stm'):
            for addressing in (('ia', 'ib', 'da', 'db') if mode == 'arm' else ('ia', 'db')):
                for base in (2, 13):
                    suffix = '.w' if mode == 'thumb' else ''
                    add(f'{operation}{addressing}-r{base}',
                        f'{operation}{addressing}{suffix} r{base}!, {{r0, r1}}', base=base)
        for operation in ('push', 'pop'):
            add(operation, f'{operation} {{r0, r1}}', base=13)
        for operation in ('ldrex', 'strex'):
            for suffix, alignment in (('', 4), ('b', 1), ('h', 2), ('d', 8)):
                operands = ('r0, r1' if suffix == 'd' else 'r0')
                if operation == 'strex':
                    operands = 'r3, ' + operands
                add(operation + suffix, f'{operation}{suffix} {operands}, [r2]', alignment)
        # Every explicit alignment supported by the structure-memory emitters;
        # no-hint controls distinguish an alignment hint from element width.
        for operation in ('vld1', 'vst1'):
            for count, hints in ((1, (0, 64)), (2, (0, 64, 128)), (4, (0, 64, 128, 256))):
                registers = '{d0}' if count == 1 else '{d0-d' + str(count - 1) + '}'
                for hint in hints:
                    address = '[r2]' if not hint else f'[r2:{hint}]'
                    add(f'{operation}-multi{count}-hint{hint}', f'{operation}.8 {registers}, {address}', hint // 8 or 1)
            for bits, hint in ((8, 0), (16, 0), (16, 16), (32, 0), (32, 32)):
                address = '[r2]' if not hint else f'[r2:{hint}]'
                add(f'{operation}-lane{bits}-hint{hint}', f'{operation}.{bits} {{d0[0]}}, {address}', hint // 8 or 1)
        for operation in ('vld2', 'vst2'):
            for count, hints in ((2, (0, 64, 128)), (4, (0, 64, 128, 256))):
                for hint in hints:
                    address = '[r2]' if not hint else f'[r2:{hint}]'
                    add(f'{operation}-multi{count}-hint{hint}',
                        f'{operation}.8 {{d0-d{count - 1}}}, {address}', hint // 8 or 1)
            for bits, hint in ((8, 0), (8, 16), (16, 0), (16, 32), (32, 0), (32, 64)):
                address = '[r2]' if not hint else f'[r2:{hint}]'
                add(f'{operation}-lane{bits}-hint{hint}', f'{operation}.{bits} {{d0[0], d1[0]}}, {address}', hint // 8 or 1)
        for operation, count, hints in (('vld3', 3, (0, 64)), ('vst3', 3, (0, 64)),
                                        ('vld4', 4, (0, 64, 128, 256)), ('vst4', 4, (0, 64, 128, 256))):
            for hint in hints:
                address = '[r2]' if not hint else f'[r2:{hint}]'
                add(f'{operation}-multi{count}-hint{hint}', f'{operation}.8 {{d0-d{count - 1}}}, {address}', hint // 8 or 1)
        for operation in ('vld4', 'vst4'):
            for bits, hint in ((8, 0), (8, 32), (16, 0), (16, 64), (32, 0), (32, 64), (32, 128)):
                address = '[r2]' if not hint else f'[r2:{hint}]'
                add(f'{operation}-lane{bits}-hint{hint}',
                    f'{operation}.{bits} {{d0[0], d1[0], d2[0], d3[0]}}, {address}', hint // 8 or 1)
    return tuple(result)


def prepare(output: Path):
    declared = forms()
    assembly = ['.syntax unified', '.arch armv7-a', '.fpu neon', '.text']
    for i, form in enumerate(declared):
        assembly.extend(('.' + form.mode, '.p2align 2', f'.global probe_{i}',
                         f'probe_{i}:', form.instruction, f'.size probe_{i}, .-probe_{i}'))
    source = output / 'probe.S'
    source.write_text('\n'.join(assembly) + '\n')
    obj = output / 'probe.o'
    completed = subprocess.run(['arm-linux-gnueabihf-as', '-o', str(obj), str(source)], capture_output=True, text=True)
    if completed.returncode:
        raise InputError('ALIGNMENT_PROBE_CONSTRUCTION: ' + completed.stderr[:2000])
    cases = []
    with obj.open('rb') as stream:
        elf = ELFFile(stream)
        text = elf.get_section_by_name('.text').data()
        symbols = {s.name: s for s in elf.get_section_by_name('.symtab').iter_symbols()}
        for i, form in enumerate(declared):
            symbol = symbols[f'probe_{i}']
            address, size = int(symbol['st_value']), int(symbol['st_size'])
            isa = 'A32' if form.mode == 'arm' else 'T16' if size == 2 else 'T32'
            if size != (2 if isa == 'T16' else 4):
                raise InputError('ALIGNMENT_PROBE_CONSTRUCTION: each form must be one instruction')
            key = {'isa': isa, 'base_mnemonic': form.instruction.split()[0].removesuffix('.w').split('.')[0]}
            instance = TemplateInstance(isa, text[address:address + size], None, key, 'alignment-probe')
            cases.append(SrQualificationCase(i + 1, CODE, 0xA1100000 + i, 4, instance, key, 0, 0,
                                            memory_vector_profile=SrMemoryVectorProfile(form.base, minimum_alignment=1)))
    # Three pages allow decrement-before and all transfer extents to stay mapped.
    pages = tuple(SrOraclePage(address, bytes((j * 37 + (address >> 12)) & 255 for j in range(4096)), 3)
                  for address in (DATA - 4096, DATA, DATA + 4096))
    pages = (SrOraclePage(CODE_PAGE, bytes(4096), 5),) + pages
    write_json(output / 'probe-plan.json', {
        'schema': 'sr-alignment-policy-probe-v1', 'forms': [
            {'label': form.label, 'instruction': form.instruction, 'alignment': form.alignment,
             'isa': case.template_instance.isa, 'encoding': case.template_instance.encoding.hex(),
             'base_register': form.base} for form, case in zip(declared, cases)],
        'offsets': [0, 1, 2, 3], 'fresh_children_per_form': 2,
        'vectors_per_child_per_form': 4, 'cache_read_policy': 'fresh',
        'vector_indices': [0, 1, 2, 3], 'exclusive_monitor': 'unseeded; no seeded STR/MOV surrogate',
        'exact_pc_promotion': 0, 'promotion_scope': 'source-only diagnostic; no game PCs promoted',
    })
    return declared, tuple(cases), pages


def classify(form: Form, left, right):
    if len(left) != 4 or len(right) != 4:
        raise InputError('ALIGNMENT_PROBE_INCOMPLETE')
    records = []
    for offset, (a, b) in enumerate(zip(left, right)):
        if compare_observations(a, b):
            raise InputError('ORACLE_NONDETERMINISTIC: ' + form.label + f' offset={offset}')
        if a.signal_number == 7 and a.outcome == 3:
            outcome = 'SIGBUS'
        elif not a.signal_number and a.outcome == 1:
            outcome = 'COMPLETE'
        else:
            raise InputError('ALIGNMENT_PROBE_UNEXPECTED_OUTCOME: ' + form.label +
                             f' offset={offset} outcome={a.outcome} signal={a.signal_number}')
        if offset == 0 and outcome != 'COMPLETE':
            raise InputError('ALIGNMENT_PROBE_ALIGNED_CONTROL: ' + form.label)
        records.append({'offset': offset, 'result': outcome, 'core': list(a.core),
                        'vectors_hex': a.vectors.hex(), 'memory_delta': list(a.memory_delta),
                        'fault_guest_address': a.fault_guest_address})
    return {'label': form.label, 'alignment': form.alignment, 'children_agree': True, 'observations': records}


def read_alignment_file(output: Path, endpoint: str):
    """Read only /proc/cpu/alignment inside a fresh original-ARM child.

    No Android shell or worker update is needed. SVCs here are real read-only
    Linux open/read/close operations, not deterministic imported-call stubs.
    """
    source = output / 'read-alignment.S'
    source.write_text('''.syntax unified
.arch armv7-a
.arm
.text
adr r0, filename
mov r1, #0
mov r2, #0
mov r7, #5
svc #0
cmp r0, #0
bmi done
mov r4, r0
movw r1, #0x300
movt r1, #0x2800
mov r2, #1024
mov r7, #3
svc #0
mov r5, r0
mov r0, r4
mov r7, #6
svc #0
mov r0, r5
done:
bx lr
filename:
.asciz "/proc/cpu/alignment"
''')
    obj = output / 'read-alignment.o'
    subprocess.run(['arm-linux-gnueabihf-as', '-o', str(obj), str(source)], check=True, capture_output=True)
    with obj.open('rb') as stream:
        code = ELFFile(stream).get_section_by_name('.text').data()
    encoded = batch(0xA110, code, (SrFunctionIntercept(SENTINEL, 1, SR_FUNCTION_INTERCEPT_SENTINEL, SENTINEL),))
    (output / 'read-alignment-input.bin').write_bytes(encoded)
    client = SrFunctionHttpClient(endpoint, os.environ['ARMPORT_TOKEN'],
                                  Path('armport-workspace/cache/sr-function-results'), cache_read_policy='fresh')
    result, hit, seconds = client.execute(encoded, run_label=output.name + '-read-proc-alignment')
    if result.status or len(result.results) != 8:
        raise InputError('ALIGNMENT_FILE_PROBE_FAILED: source-child admission')
    records = []
    generator = None
    for vector in result.results:
        observation = vector.final
        if observation.signal_number:
            raise InputError('ALIGNMENT_FILE_PROBE_FAILED: signal')
        count = observation.core[0]
        count = count if count < 0x80000000 else count - 0x100000000
        if count < 0:
            records.append({'status': 'unreadable', 'errno': -count})
        else:
            if count > 1024:
                raise InputError('ALIGNMENT_FILE_PROBE_FAILED: oversized read')
            # Unchanged bytes must be reconstructed from the actual initial
            # vector memory; a delta alone is not a complete read buffer.
            if generator is None:
                generator = NativeVectorGenerator(build_native_vector_generator(output / 'vectors.so'))
            data = bytearray(generator.fill_function_memory(seed=0xB300000000000000 + 0xA110,
                             vector_index=vector.vector_index, guest_address=HEAP, size=4096))
            for address, value in observation.memory_delta:
                if HEAP <= address < HEAP + 4096:
                    data[address - HEAP] = value
            records.append({'status': 'readable', 'text': bytes(data[0x300:0x300 + count]).decode('ascii', 'replace')})
    record = {'path': '/proc/cpu/alignment', 'cache_hit': hit, 'seconds': round(seconds, 6), 'reads': records}
    write_json(output / 'proc-alignment.json', record)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint', default=os.environ.get("ARMPORT_ENDPOINT"))
    parser.add_argument('--cache', type=Path, default=Path('armport-workspace/cache/sr-oracle-v2'))
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--prepare-only', action='store_true')
    args = parser.parse_args()
    if args.output_dir.exists() and any(args.output_dir.iterdir()):
        parser.error('output namespace is not empty')
    args.output_dir.mkdir(parents=True, exist_ok=True)
    results = []
    report = {'decision': 'FAIL', 'gate': 'construction', 'forms_completed': 0, 'exact_pc_promotion': 0}
    try:
        declared, cases, pages = prepare(args.output_dir)
        if args.prepare_only:
            print(f'R1=PREPARED forms={len(cases)} children={2 * len(cases)} offsets=0,1,2,3')
            return 0
        client = SrOracleHttpClient(args.endpoint, os.environ['ARMPORT_TOKEN'], args.cache, cache_read_policy='fresh')
        report['proc_alignment'] = read_alignment_file(args.output_dir, args.endpoint)
        # One pair at a time: a failure cannot launch a later form or stage.
        report['gate'] = 'source-policy'
        seconds = captures = hits = 0
        for form, case in zip(declared, cases):
            observations = []
            for child in (1, 2):
                run, hit, elapsed = client.execute((case,), pages, full_observations=True,
                                                  run_label=args.output_dir.name + f'-f{case.instance_id}-c{child}')
                hits += int(hit)
                seconds += elapsed
                captures += run.vector_runs
                observations.append([r.observation for r in sorted(run.observations, key=lambda r: r.vector_index)])
            results.append(classify(form, *observations))
        counts = Counter(r['result'] for form in results for r in form['observations'])
        report.update(decision='PASS', forms_completed=len(results), forms_planned=len(cases),
                      fresh_children=2 * len(cases), captures=captures, cache_hits=hits,
                      source_seconds=round(seconds, 6), result_counts=dict(counts))
    except Exception as failure:
        report.update(error_type=type(failure).__name__, reason=str(failure), forms_completed=len(results))
    report['forms'] = results
    write_json(args.output_dir / 'probe-summary.json', report)
    print(f"R1={report['decision']} gate={report['gate']} forms={len(results)} "
          f"exact_pc_promotion=0 reason={report.get('reason', 'completed')}")
    return 0 if report['decision'] == 'PASS' else 2


if __name__ == '__main__':
    raise SystemExit(main())
