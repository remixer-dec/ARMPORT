#!/usr/bin/env python3
"""Bounded diagnostic replay of one emitted A32 leaf; never promotes evidence.

The symbol selects a source input, not a lowering rule. Full architectural
outputs and changed memory are compared against independent Unicorn ARM32.
The policy guard is locally bound for execution, so this is not a timing tool.
"""
import argparse
from dataclasses import replace
from pathlib import Path
import random
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile
import unicorn
from unicorn import arm_const as arm

from armport.sr_target_exec import (AssembledTemplate, NativeTargetExecutor,
    SrMappedPage, build_native_executor, deterministic_selftest_state)
if __package__:
    from .sr_leaf_diagnostic import bind_leaf
else:
    from sr_leaf_diagnostic import bind_leaf


def validate_leaf_entry(path, guest_entry):
    entries = [line[:-1] for line in path.read_text().splitlines()
               if line.startswith('sr_f_') and line.endswith(':')]
    if entries != [f'sr_f_{guest_entry:08x}']:
        raise ValueError('SR_LEAF_BINDING: assembly entry differs from the selected source symbol')


def assemble(path, directory, cold):
    from armport.sr_engine_ir import force_cold_region_guards
    lines = path.read_text().splitlines()
    start = next(i for i,line in enumerate(lines) if line.startswith('sr_f_') and line.endswith(':'))
    end = next(i for i,line in enumerate(lines[start:],start) if line.startswith('.size '))
    body = []
    for line in lines[start:end]:
        if line == 'adrp x11, :got:sr_rt_region_cache_enabled':
            line = 'adr x11, .Lreplay_policy'
        elif ':got_lo12:sr_rt_region_cache_enabled' in line:
            line = 'nop'
        body.append(line)
    if cold:
        body = list(force_cold_region_guards(body))
    body += ['.p2align 2', '.Lreplay_policy:', '.word '+str(0 if cold else 1)]
    # The raw form executor snapshots context at normal return. Full functions
    # now return through the runtime's FP observation boundary; execute that
    # same macro here rather than comparing an unobserved context or changing
    # the independent ARM expected state. Retained eager functions also use it.
    entry = lines[start][:-1]
    body[0] = '.Lreplay_guest_body:'
    source = directory/'replay.S'
    source.write_text('\n'.join(['#include "sr_runtime.h"', '#include "sr_fp_status_asm.h"',
        '.arch armv8-a', '.text', '.global '+entry, '.type '+entry+', %function', entry+':',
        'stp x29, x30, [sp, #-16]!', 'bl .Lreplay_guest_body', 'SR_FP_STATUS_OBSERVE',
        'ldp x29, x30, [sp], #16', 'ret', *body, '.size '+entry+', .-'+entry])+'\n')
    obj = directory/'replay.o'
    runtime = Path(__file__).resolve().parents[1]/'native/sr_runtime'
    subprocess.run(['gcc', '-march=armv8-a', '-I', str(runtime), '-c',
                    '-o', str(obj), str(source)],check=True)
    code,_=bind_leaf(obj,directory/'replay.elf',policy=False)
    return AssembledTemplate(code, len(code))


def main():
    from armport.progress_reporting import ProgressReporter
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--symbol',required=True)
    parser.add_argument('--assembly',type=Path,required=True)
    parser.add_argument('--policy',choices=('both','fast','cold'),default='both')
    args=parser.parse_args()
    with args.source.open('rb') as handle:
        elf=ELFFile(handle)
        matches=elf.get_section_by_name('.dynsym').get_symbol_by_name(args.symbol)
        if not matches or len(matches)!=1: raise ValueError('source symbol is not unique')
        symbol=matches[0]; section=elf.get_section(symbol['st_shndx'])
        offset=symbol['st_value']-section['sh_addr']
        code=section.data()[offset:offset+symbol['st_size']]
        entry=0x10000000+symbol['st_value']
    # A wrong retained assembly must fail at input binding, before executing
    # unrelated code and reporting a misleading architectural mismatch.
    validate_leaf_entry(args.assembly, entry)
    source=unicorn.Uc(unicorn.UC_ARCH_ARM,unicorn.UC_MODE_ARM)
    source.mem_map(entry&~4095, ((entry%4096+len(code)+4095)//4096)*4096)
    source.mem_write(entry,code)
    source.mem_map(0x2000,0x4000)
    registers=[getattr(arm,f'UC_ARM_REG_R{i}') for i in range(13)]+[arm.UC_ARM_REG_SP,arm.UC_ARM_REG_LR]
    compared=0
    reporter=ProgressReporter(script_name='SR whole matrix source replay')
    total_cases=16*6*3*(2 if args.policy=='both' else 1)
    reporter.report_work(phase='memory, alias and FP replay',completed=0,total=total_cases,unit='cases')
    with tempfile.TemporaryDirectory() as name:
        directory=Path(name)
        executor=NativeTargetExecutor(build_native_executor(directory/'exec.so'))
        templates=[assemble(args.assembly,directory,cold) for cold in (False,True)]
        for mode in ((rounding<<22)|(fz<<24)|(dn<<25)
                     for rounding in range(4) for fz in range(2) for dn in range(2)):
            for seed in range(6):
                rng=random.Random(seed)
                values=[0,0x80000000,1,0x7f7fffff,0x7f800000,0x7fc12345,0x7f812345]
                contents=b''.join(struct.pack('<I',rng.choice(values) if seed%2 else
                    struct.unpack('<I',struct.pack('<f',rng.uniform(-10,10)))[0]) for _ in range(4096))
                for output in (0x4000,0x2000,0x3000):
                    initial=deterministic_selftest_state(seed)
                    core=list(initial.core); core[:3]=[output,0x2000,0x3000]; core[13:]=[0x6000,0x10001000]
                    state=replace(initial,core=tuple(core),fpscr=mode|0x60000080)
                    source.mem_write(0x2000,contents)
                    source.reg_write(arm.UC_ARM_REG_CPSR,0x10|state.nzcv<<28)
                    source.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
                    source.reg_write(arm.UC_ARM_REG_FPSCR,state.fpscr)
                    for reg,value in zip(registers,state.core): source.reg_write(reg,value)
                    for q in range(16): source.reg_write(getattr(arm,f'UC_ARM_REG_Q{q}'),int.from_bytes(state.vectors[16*q:16*q+16],'little'))
                    source.emu_start(entry,core[14],count=4096)
                    if source.reg_read(arm.UC_ARM_REG_PC)!=core[14]: raise ValueError('source leaf did not return')
                    expected_core=tuple(source.reg_read(reg) for reg in registers)
                    expected_vectors=b''.join(source.reg_read(getattr(arm,f'UC_ARM_REG_Q{q}')).to_bytes(16,'little') for q in range(16))
                    expected_memory=source.mem_read(0x2000,len(contents))
                    expected_delta=tuple((0x2000+i,value) for i,value in enumerate(expected_memory) if value!=contents[i])
                    expected=(expected_core,expected_vectors,source.reg_read(arm.UC_ARM_REG_FPSCR),source.reg_read(arm.UC_ARM_REG_CPSR)>>28,expected_delta)
                    for cold,template in enumerate(templates):
                        if args.policy!='both' and cold!=(args.policy=='cold'): continue
                        actual=executor.execute(template,[state],guest_pc=entry,guest_instruction_size=4,
                            pages=[SrMappedPage(0x2000,contents)])[0]
                        fields=(actual.core[:15],actual.vectors,actual.fpscr,actual.nzcv,tuple(actual.memory_delta))
                        mismatch=[label for label,a,b in zip(('core','vectors','fpscr','nzcv','memory'),fields,expected) if a!=b]
                        if actual.outcome!=1 or mismatch:
                            print('STOP mode=%x seed=%d alias=%x cold=%d outcome=%d mismatch=%s' % (mode,seed,output,cold,actual.outcome,','.join(mismatch)),flush=True)
                            if actual.fpscr != expected[2]:
                                print('fpscr actual=%08x expected=%08x' % (actual.fpscr,expected[2]),flush=True)
                            for label,a,b in zip(('vectors','memory'),(actual.vectors,tuple(actual.memory_delta)),(expected_vectors,expected_delta)):
                                print(label,'first_differences',[(i,x,y) for i,(x,y) in enumerate(zip(a,b)) if x!=y][:8])
                            raise SystemExit(1)
                        compared+=1
                        if compared==total_cases or compared % max(1,total_cases//20)==0:
                            reporter.report_work(phase='memory, alias and FP replay',
                                completed=compared,total=total_cases,unit='cases')
    print('PASS diagnostic_only=1 cases=%d symbol=%s fields=core,vectors,fpscr,nzcv,memory' % (compared,args.symbol))


if __name__=='__main__': main()
