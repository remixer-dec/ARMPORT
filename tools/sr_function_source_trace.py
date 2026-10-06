#!/usr/bin/env python3
"""Bounded diagnostic ARM emulation of a retained B3 source input.

Requires the optional Unicorn diagnostic environment. Never qualification or
promotion: native ARM remains the oracle. Reuses the exact shared input/callee
generator, retained pages and boundary/return declarations to locate bad links.
"""
from __future__ import annotations

import argparse
import struct
from collections import deque
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

from armport.sr_vectors import NativeVectorGenerator, SrFunctionVectorProfile
try:
    from .sr_function_failure_replay import saved_batch_bindings, saved_input_profile
except ImportError:
    from sr_function_failure_replay import saved_batch_bindings, saved_input_profile


def main():
    import unicorn as uc
    from unicorn import arm_const as reg
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input',type=Path,required=True)
    parser.add_argument('--generator',type=Path,required=True)
    parser.add_argument('--max-instructions',type=int,default=200000)
    args=parser.parse_args()
    raw=args.input.read_bytes(); h=struct.unpack_from('<16I2Q12I',raw)
    roles,_=saved_batch_bindings(raw,SimpleNamespace(entry=h[9],code_size=h[10]-h[9]))
    boundaries={(r.guest_address&~1,r.isa):r for r in roles}
    returns=set(struct.unpack_from('<' + str(h[15]) + 'I',raw,h[20]))
    generator=NativeVectorGenerator(args.generator)
    profile=saved_input_profile(h)
    state=generator.generate_function(SrFunctionVectorProfile(h[8],h[22],h[23],h[24],h[25],h[11]),
                                      h[16],h[17],1,input_profile=profile)[0]
    machine=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_ARM)
    descriptors=[]
    for index in range(h[13]):
        address,size,permissions,offset=struct.unpack_from('<4I',raw,h[18]+index*16)
        if offset==0xfffffffe:continue
        descriptors.append((address,size,permissions,offset))
    # Unicorn/QEMU has a section-table limit; map contiguous permission runs,
    # not thousands of immutable page descriptors one at a time.
    regions=[]
    for address,size,permissions,_ in descriptors:
        if regions and regions[-1][0]+regions[-1][1]==address and regions[-1][2]==permissions:
            previous=regions[-1];regions[-1]=(previous[0],previous[1]+size,permissions)
        else:regions.append((address,size,permissions))
    for address,size,permissions in regions:machine.mem_map(address,size,permissions)
    for address,size,permissions,offset in descriptors:
        content=(generator.fill_function_memory(seed=h[16],vector_index=h[17],guest_address=address,size=size,
                 input_profile=profile,heap_low=h[24],heap_high=h[25],initial_sp=state.core[13]) if offset==0xffffffff else raw[offset:offset+size])
        machine.mem_write(address,content)
    core_regs=tuple(getattr(reg,'UC_ARM_REG_R%s'%i) for i in range(13))+(reg.UC_ARM_REG_SP,reg.UC_ARM_REG_LR,reg.UC_ARM_REG_PC)
    def write_state(state):
        cpsr=0x10 | state.nzcv<<28 | state.q_flag<<27 | state.ge_bits<<16
        machine.reg_write(reg.UC_ARM_REG_CPSR,cpsr)
        machine.reg_write(reg.UC_ARM_REG_C1_C0_2,0xf<<20)
        machine.reg_write(reg.UC_ARM_REG_FPEXC,1<<30)
        machine.reg_write(reg.UC_ARM_REG_FPSCR,state.fpscr)
        for register,value in zip(core_regs[:15],state.core[:15]):machine.reg_write(register,value)
        for i in range(32):machine.reg_write(reg.UC_ARM_REG_D0+i,struct.unpack_from('<Q',state.vectors,i*8)[0])
    recent=deque(maxlen=8); reached=[]; count=0
    def instruction_hook(machine,address,size,_):
        nonlocal count
        count+=1;recent.append(address)
        isa=2 if machine.reg_read(reg.UC_ARM_REG_CPSR)&32 else 1
        boundary=boundaries.get((address,isa))
        if boundary is None and address==h[11]:boundary=boundaries.get((address,1))
        if boundary is not None:reached.append(boundary);machine.emu_stop()
        elif count>=args.max_instructions:machine.emu_stop()
    machine.hook_add(uc.UC_HOOK_CODE,instruction_hook)
    write_state(state); resume=h[8]; event_index=0; reason='instruction_limit'
    while count<args.max_instructions and event_index<=h[26]:
        reached.clear()
        try:machine.emu_start(resume,0,count=args.max_instructions-count)
        except uc.UcError as error:
            reason='emulator_fault:'+str(error);break
        if not reached:break
        boundary=reached[0]; cpsr=machine.reg_read(reg.UC_ARM_REG_CPSR)
        core=tuple(machine.reg_read(r) for r in core_regs)
        state=replace(state,core=core[:15],nzcv=cpsr>>28&15,q_flag=cpsr>>27&1,ge_bits=cpsr>>16&15,
                      fpscr=machine.reg_read(reg.UC_ARM_REG_FPSCR),
                      vectors=b''.join(struct.pack('<Q',machine.reg_read(reg.UC_ARM_REG_D0+i)) for i in range(32)))
        link=core[14]
        if event_index>=h[26]:reason='event_limit';break
        if boundary.intercept_kind==3 and boundary.isa==1:
            original=struct.unpack('<I',machine.mem_read(boundary.guest_address,4))[0]
            if original>>28!=14:
                reason='unsupported_predicated_svc';break
        try:machine.mem_read(core[13],64)
        except uc.UcError:reason='inaccessible_event_stack';break
        if boundary.intercept_kind==4:reason='sentinel_return';break
        if boundary.intercept_kind==3:
            kind='svc'; resume=(boundary.guest_address+(4 if boundary.isa==1 else 2)) | int(boundary.isa==2)
        else:
            kind='import' if boundary.intercept_kind in {2,6} else 'tail_call' if link==h[11] else 'call'
            if link!=h[11] and link not in returns:
                reason='invalid_call_link'
                print('invalid boundary pc=%08x kind=%s lr=%08x sp=%08x'%(core[15],kind,link,core[13]));break
            resume=link
        if event_index<16:print('event=%s kind=%s pc=%08x target=%08x lr=%08x sp=%08x'%(event_index,kind,core[15],boundary.target,link,core[13]))
        if boundary.intercept_kind in {5,6}:reason='noreturn_boundary';break
        state=generator.apply_abstract_callee(state,seed=h[16],vector_index=h[17],event_index=event_index,
                                            event_kind=kind,target=boundary.target)
        write_state(state);event_index+=1
    print('diagnostic-only reason=%s instructions=%s events=%s recent=%s promotion=0'%(
        reason,count,event_index,','.join('%08x'%pc for pc in recent)))
    return 0


if __name__=='__main__':raise SystemExit(main())
