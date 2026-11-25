#!/usr/bin/env python3
"""Replay every predeclared owner's emitted atomic arithmetic DAG against ARM32.

Checks full register/FP state. This bounded diagnostic never promotes PCs or
replaces whole-function/campaign replay. Only register-only A32 DAGs qualify.
"""
import argparse
from dataclasses import replace
from pathlib import Path
import re
import struct
import tempfile

from elftools.elf.elffile import ELFFile
import unicorn
from unicorn import arm_const as arm
from armport.sr_template_core import TemplateResult
from armport.progress_reporting import ProgressReporter
from armport.sr_target_exec import (NativeTargetExecutor,assemble_template,
    build_native_executor,deterministic_selftest_state)
from armport.sr_fp_liveness import materialize_status
from armport.sr_engine_ir import force_cold_region_guards


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--assembly',type=Path,required=True)
    args=parser.parse_args()
    lines=args.assembly.read_text().splitlines()
    labels={line[:-1]:i for i,line in enumerate(lines) if line.endswith(':')}
    regions=[]
    for name,at in labels.items():
        match=re.fullmatch('sr_region_observed_([0-9a-f]{8})',name)
        if match is None:continue
        start=int(match[1],16)
        if f'.Lsr_dag_descriptor_{start:08x}' not in labels:continue
        cold=labels[f'sr_region_cold_{start:08x}']
        terminal=re.fullmatch(r'b \.Lge_([0-9a-f]{8})',lines[cold-1])
        if terminal is None:raise ValueError('DAG terminal is not a complete local boundary')
        last=int(terminal[1],16)
        if last<start or (last-start)%4 or last-start>16384:raise ValueError('DAG source span differs')
        body=lines[labels[f'.Lg_{start:08x}']:labels[f'.Lge_{last:08x}']+1]
        regions.append((start,last,body))
    if not regions:raise ValueError('no atomic DAG in declared owner')
    with args.source.open('rb') as handle:
        elf=ELFFile(handle)
        segments=[(int(s['p_vaddr']),s.data()) for s in elf.iter_segments() if s['p_type']=='PT_LOAD' and s['p_flags']&1]
    modes=[(r<<22)|(fz<<24)|(dn<<25) for r in range(4) for fz in range(2) for dn in range(2)]
    words=(0,0x80000000,1,0x3f800001,0x7f7fffff,0x7f800000,0xff800000,0x7fc12345,0x7f812345)
    states=[replace(deterministic_selftest_state(seed),fpscr=mode|0x60000080,
        vectors=struct.pack('<64I',*(words[(n+seed)%len(words)] for n in range(64))))
        for mode in modes for seed in range(len(words))]
    cases=0
    reporter=ProgressReporter(script_name='SR emitted SIMD DAG replay')
    total_cases=len(regions)*2*len(states)
    reporter.report_work(phase='full-state DAG replay',completed=0,total=total_cases,unit='cases')
    core_registers=[getattr(arm,f'UC_ARM_REG_R{i}') for i in range(13)]+[arm.UC_ARM_REG_SP,arm.UC_ARM_REG_LR]
    with tempfile.TemporaryDirectory() as directory:
        executor=NativeTargetExecutor(build_native_executor(Path(directory)/'exec.so'))
        for start,last,body in regions:
            size=last-start+4
            matches=[data[start-base:start-base+size] for base,data in segments if base<=start and start+size<=base+len(data)]
            if len(matches)!=1:raise ValueError('source span is not uniquely executable')
            machine=unicorn.Uc(unicorn.UC_ARCH_ARM,unicorn.UC_MODE_ARM)
            machine.mem_map(start&~4095,((start%4096+size+4095)//4096)*4096)
            machine.mem_write(start,matches[0])
            expected=[]
            for state in states:
                machine.reg_write(arm.UC_ARM_REG_CPSR,0x10|state.nzcv<<28)
                machine.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
                machine.reg_write(arm.UC_ARM_REG_FPSCR,state.fpscr)
                for reg,value in zip(core_registers,state.core):machine.reg_write(reg,value)
                for q in range(16):machine.reg_write(getattr(arm,f'UC_ARM_REG_Q{q}'),int.from_bytes(state.vectors[q*16:q*16+16],'little'))
                machine.emu_start(start,last+4,count=size//4)
                if machine.reg_read(arm.UC_ARM_REG_PC)!=last+4:raise ValueError('source DAG changed control flow')
                expected.append((tuple(machine.reg_read(reg) for reg in core_registers),
                    b''.join(machine.reg_read(getattr(arm,f'UC_ARM_REG_Q{q}')).to_bytes(16,'little') for q in range(16)),
                    machine.reg_read(arm.UC_ARM_REG_FPSCR),machine.reg_read(arm.UC_ARM_REG_CPSR)>>28))
            for cold in (False,True):
                bound=tuple('adr x11, .Ldag_policy' if line.startswith('adrp x11, :got:sr_rt_region_cache_enabled')
                    else 'nop' if ':got_lo12:sr_rt_region_cache_enabled' in line else line for line in body)
                if cold:
                    bound=force_cold_region_guards(bound)
                code=assemble_template(TemplateResult(lines=(*bound,*materialize_status('.Ldag_status'),
                    'b .Ldag_done','.p2align 2','.Ldag_policy:',f'.word {int(not cold)}','.Ldag_done:')))
                observed=executor.execute(code,states,guest_pc=0x10000000+start,guest_instruction_size=4)
                for state,actual,want in zip(states,observed,expected):
                    if (actual.outcome!=1 or (actual.core[:15],actual.vectors,actual.fpscr,actual.nzcv)!=want):
                        raise ValueError('DAG replay mismatch at %x mode=%x cold=%d'%(start,state.fpscr,cold))
                cases+=len(states)
                reporter.report_work(phase='full-state DAG replay',completed=cases,total=total_cases,unit='cases')
    print('PASS diagnostic_only=1 dags=%d cases=%d fields=core,vectors,fpscr,nzcv'%(len(regions),cases))
    return 0


if __name__=='__main__':raise SystemExit(main())
