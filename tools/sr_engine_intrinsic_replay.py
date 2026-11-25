#!/usr/bin/env python3
"""Replay predeclared arithmetic contracts against the actual ARM32 image.

This bounded component check never publishes canonical promotion. Memory
imports require a concrete source implementation and are rejected here;
mocking libc would not qualify a source-bound replacement.
"""
import argparse
from collections import Counter
from dataclasses import replace
from pathlib import Path
import random
import tempfile

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection
import unicorn
from unicorn import arm_const as arm

from armport.errors import InputError
from armport.extract_elf import collect_plt_symbols
from armport.io import read_json, write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_engine_intrinsics import load_intrinsic_contracts, native_body
from armport.sr_function import EmitLibrary
from armport.sr_target_exec import (NativeTargetExecutor, SrMappedPage, assemble_template,
    build_native_executor, deterministic_selftest_state)
from armport.sr_template_core import TemplateResult

ARITHMETIC = {'sdiv32', 'udiv32', 'sdivmod32', 'udivmod32',
              's64-to-f32', 'u64-to-f32', 's32-to-f64', 's64-to-f64'}
REGISTERS = [getattr(arm, 'UC_ARM_REG_R%d' % i) for i in range(13)] + [arm.UC_ARM_REG_SP, arm.UC_ARM_REG_LR]
STACK, RETURN = 0x200000, 0x300000


def source_machine(library):
    source = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
    with library.source.open('rb') as handle:
        elf = ELFFile(handle)
        segments = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
        # One contiguous image mapping avoids overlapping ELF segment pages.
        low = min(int(s['p_vaddr']) for s in segments) & ~4095
        high = max(int(s['p_vaddr']) + int(s['p_memsz']) for s in segments)
        source.mem_map(library.image_base + low, (high-low+4095) & ~4095)
        for segment in segments:
            source.mem_write(library.image_base + int(segment['p_vaddr']), segment.data())
        symbols = {s.name: int(s['st_value']) for s in elf.get_section_by_name('.dynsym').iter_symbols()
                   if s['st_shndx'] != 'SHN_UNDEF'}
        plt = collect_plt_symbols(elf, RelocationSection, SymbolTableSection)
    source.mem_map(STACK, 4096)
    def call_local(machine, address, size, data):
        name = plt.get(address-library.image_base)
        if name is not None:
            if name not in symbols:
                raise InputError('SR_INTRINSIC_REPLAY: source reaches external import '+name)
            machine.reg_write(arm.UC_ARM_REG_PC, library.image_base + symbols[name])
    source.hook_add(unicorn.UC_HOOK_CODE, call_local)
    return source


def cases(operation, samples):
    rng = random.Random(0x5352494e)
    values = [0, 1, 2, 3, 7, 0x7fffffff, 0x80000000, 0xffffffff]
    if 'div' in operation:
        pairs = [(a,b) for a in values for b in values]
        pairs += [(rng.getrandbits(32), rng.getrandbits(32)) for _ in range(samples)]
    else:
        integers = [0, 1, -1, -(1<<63), (1<<63)-1, (1<<64)-1]
        integers += [sign*((1<<bit)+offset) for bit in (23,24,25,31,32,52,53,54,62)
                     for offset in (-1,0,1) for sign in (-1,1)]
        integers += [rng.getrandbits(64) for _ in range(samples)]
        pairs = [(n & 0xffffffff, (n>>32) & 0xffffffff) for n in integers]
    modes = [(rounding<<22)|(fz<<24)|(dn<<25) for rounding in range(4)
             for fz in range(2) for dn in range(2)]
    # Enabled-trap guard probes use exact inputs; no source FP exception is
    # suppressed by the reference (these source helpers use integer code).
    if '-to-f' in operation:
        modes += [1<<bit for bit in (8,9,10,11,12,15)]
    for mode in modes:
        for index, (a,b) in enumerate(pairs):
            initial = deterministic_selftest_state(index)
            yield replace(initial, core=(a,b,*initial.core[2:13],STACK+4096,RETURN),
                          fpscr=mode|0x6000009f)


def fallback(contract, state):
    a,b = state.core[:2]
    if 'div' in contract.operation:
        return not b or (contract.operation.startswith('s') and (a,b)==(0x80000000,0xffffffff))
    if state.fpscr & 0xc09f00:
        return True
    if contract.stack_writes:
        return a == 0 and (contract.operation == 's32-to-f64' or b == 0)
    return False


def compare(source, executor, library, contract, samples, *, progress_callback=None):
    if contract.operation not in ARITHMETIC:
        raise InputError('SR_INTRINSIC_REPLAY: concrete memory source replay is required')
    # This cohort maps one known writable stack page. Bind the bitmap to its
    # admitted permissions while retaining the real alignment/range guards.
    body = []
    for line in native_body(contract, slow='.Lslow'):
        if line == 'adrp x11, :got:sr_rt_window_permissions':
            line = 'adr x11, .Lbits'
        elif ':got_lo12:sr_rt_window_permissions' in line:
            line = 'nop'
        elif line in ('ldr x11, [x11, #0]', 'ldr x11, [x11, #8]'):
            line = 'nop'
        body.append(line)
    template = assemble_template(TemplateResult(lines=(
        *body, 'b .Ldone', '.Lslow:', 'mov w0, #123', 'b .Ldone',
        '.p2align 3', '.Lbits:', '.quad -1', '.Ldone:')))
    states = list(cases(contract.operation, samples))
    initial_stack = bytes((i*37+13)&255 for i in range(4096))
    actual = executor.execute(template, states, guest_pc=int(contract.symbol[5:],16),
        guest_instruction_size=4, pages=[SrMappedPage(STACK, initial_stack)])
    counts = Counter()
    if progress_callback:progress_callback(0,len(states))
    for index, (state, observed) in enumerate(zip(states, actual, strict=True)):
        if progress_callback and index % max(1,len(states)//20)==0:
            progress_callback(index,len(states))
        if observed.outcome != 1:
            raise InputError('SR_INTRINSIC_REPLAY: native outcome at case %d' % index)
        if fallback(contract, state):
            want = (123,*state.core[1:])
            expected = (want, state.vectors, state.fpscr, state.nzcv, state.q_flag,
                        state.ge_bits, ())
            seen = (observed.core[:15], observed.vectors, observed.fpscr, observed.nzcv,
                    observed.q_flag, observed.ge_bits, tuple(observed.memory_delta))
            if expected != seen:
                raise InputError('SR_INTRINSIC_REPLAY: fallback changed state at case %d' % index)
            counts['fallback'] += 1
            continue
        source.mem_write(STACK, initial_stack)
        source.reg_write(arm.UC_ARM_REG_CPSR, 0x10 | state.nzcv<<28 |
                         state.q_flag<<27 | state.ge_bits<<16)
        source.reg_write(arm.UC_ARM_REG_FPEXC, 0x40000000)
        source.reg_write(arm.UC_ARM_REG_FPSCR, state.fpscr)
        if source.reg_read(arm.UC_ARM_REG_FPSCR) != state.fpscr:
            raise InputError('SR_INTRINSIC_REPLAY: reference cannot represent the declared initial FPSCR')
        for reg,value in zip(REGISTERS, state.core):
            source.reg_write(reg,value)
        for q in range(16):
            source.reg_write(getattr(arm,'UC_ARM_REG_Q%d'%q),
                             int.from_bytes(state.vectors[16*q:16*q+16],'little'))
        source.emu_start(int(contract.symbol[5:],16), RETURN, count=10000)
        if source.reg_read(arm.UC_ARM_REG_PC) != RETURN:
            raise InputError('SR_INTRINSIC_REPLAY: source did not return')
        wanted_core = tuple(source.reg_read(reg) for reg in REGISTERS)
        # Omitted caller clobbers must be killed by the caller before an
        # observation. Every other register, including declared outputs, is exact.
        failures = ['r%d'%i for i,(a,b) in enumerate(zip(wanted_core,observed.core))
                    if 'r%d'%i not in contract.omitted_clobbers and a != b]
        wanted_vectors = b''.join(source.reg_read(getattr(arm,'UC_ARM_REG_Q%d'%q)).to_bytes(16,'little') for q in range(16))
        cpsr = source.reg_read(arm.UC_ARM_REG_CPSR)
        delta = tuple((STACK+i,b) for i,(a,b) in enumerate(zip(initial_stack,source.mem_read(STACK,4096))) if a!=b)
        fields = {'vectors': (wanted_vectors,observed.vectors),
                  'fpscr': (source.reg_read(arm.UC_ARM_REG_FPSCR),observed.fpscr),
                  'Q': ((cpsr>>27)&1,observed.q_flag), 'GE': ((cpsr>>16)&15,observed.ge_bits),
                  'memory': (delta,tuple(observed.memory_delta))}
        if 'nzcv' not in contract.omitted_clobbers:
            fields['nzcv'] = (cpsr>>28,observed.nzcv)
        failures += [name for name,(a,b) in fields.items() if a!=b]
        if failures:
            raise InputError('SR_INTRINSIC_REPLAY: case %d differs: %s' % (index,','.join(failures)))
        counts['source_compared'] += 1
    if progress_callback:progress_callback(len(states),len(states))
    return dict(counts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--contracts', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--samples', type=int, default=128)
    args = parser.parse_args()
    args.output.mkdir(exist_ok=False, parents=True)
    report = dict(decision='RUNNING', canonical_promotion='NOT_RUN', accepted_exact_pcs=0,
                  samples=args.samples, seed='SRIN', source_fpscr_modes=16,
                  source_trap_enables='DISABLED_UNICORN_CANNOT_REPRESENT',
                  conversion_trap_guard_probes=6, contracts=[])
    reporter = ProgressReporter(script_name='Source-bound ABI helper replay')
    completed_contracts=0
    total_contracts=0
    progress=0
    try:
        config = read_json(args.config)
        libraries = {row['name']: EmitLibrary(**{k:Path(v) if k in {
            'source','packets','census','executable_ownership'} else v for k,v in row.items()})
            for row in config['libraries']}
        bound = load_intrinsic_contracts(args.contracts, libraries)
        rows = read_json(args.contracts)['contracts']
        total_contracts=len(rows)
        with tempfile.TemporaryDirectory(prefix='sr-intrinsic-source-') as directory:
            executor = NativeTargetExecutor(build_native_executor(Path(directory)/'exec.so'))
            machines = {}
            for row in rows:
                owner,target,call = row['caller_library'],row['target_library'],row['call_symbol']
                contract = bound[owner][call]
                def tick(done,total):
                    nonlocal progress
                    progress=100*(completed_contracts+done/max(1,total))/max(1,total_contracts)
                    reporter.report_work(stage='source-bound-replay',phase=(contract.operation+
                        '; contracts %d/%d; cases %d/%d' % (completed_contracts,total_contracts,done,total)),
                        completed=completed_contracts+done/max(1,total),total=total_contracts,unit='contracts',
                        progress=progress)
                tick(0,1)
                if target not in machines:
                    machines[target] = source_machine(libraries[target])
                counts = compare(machines[target], executor, libraries[target], contract,args.samples,progress_callback=tick)
                completed_contracts+=1
                report['contracts'].append(dict(operation=contract.operation,caller=owner,target=target,**counts))
                print('source_replay=PASS operation=%s compared=%d fallback=%d' % (
                    contract.operation,counts.get('source_compared',0),counts.get('fallback',0)),flush=True)
        report['decision'] = 'BOUNDED_SOURCE_REPLAY_PASS'
    except BaseException as error:
        report.update(decision='STOP', failure=str(error)[:500])
        raise
    finally:
        write_json(args.output/'replay.json', report)
        reporter.report(stage='source-bound-replay',phase=report['decision'],
            progress=100 if report['decision']=='BOUNDED_SOURCE_REPLAY_PASS' else progress,
            items_completed=completed_contracts,items_total=total_contracts,cpus_active=0,eta=0)


if __name__ == '__main__':
    main()
