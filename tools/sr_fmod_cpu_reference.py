#!/usr/bin/env python3
"""Run the unmodified ARM32 CPU getter with a supplied procfs description.

This diagnostic oracle executes original instructions in Unicorn; only libc
file/string/allocation interfaces are modeled. It does not promote source PCs.
"""
import argparse
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn import arm_const as reg
from armport.extract_elf import collect_plt_symbols


def source_cpu_features(source, getter, description):
    emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    with source.open('rb') as handle:
        elf = ELFFile(handle)
        imports = collect_plt_symbols(elf, RelocationSection, SymbolTableSection)
        segments = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
        high = max(int(s['p_vaddr'])+int(s['p_memsz']) for s in segments)
        emulator.mem_map(0, (high+4095)&~4095)
        for segment in segments:
            emulator.mem_write(int(segment['p_vaddr']), segment.data())
    heap, stack, stop = 0x200000, 0x400000, 0x500000
    emulator.mem_map(heap,0x100000);emulator.mem_map(stack,0x100000)
    emulator.mem_map(stop,0x1000)
    emulator.reg_write(reg.UC_ARM_REG_SP,stack+0x100000-16)
    emulator.reg_write(reg.UC_ARM_REG_LR,stop)
    next_heap, file_offset, calls = heap, 0, []
    def string(address):
        result=bytearray()
        while len(result)<65536:
            byte=emulator.mem_read(address+len(result),1)
            if byte==b'\0': return bytes(result)
            result.extend(byte)
        raise ValueError('unterminated source string')
    def hook(uc,address,size,user):
        nonlocal next_heap,file_offset
        if address==stop:
            uc.emu_stop();return
        name=imports.get(address)
        if not name:return
        args=[uc.reg_read(r) for r in (reg.UC_ARM_REG_R0,reg.UC_ARM_REG_R1,
                                      reg.UC_ARM_REG_R2,reg.UC_ARM_REG_R3)]
        a,b,c,d=args;calls.append(name)
        if name=='pthread_once':
            # Execute the source-supplied callback, returning to the getter.
            uc.reg_write(reg.UC_ARM_REG_PC,b);return
        if name=='open':
            if string(a)!=b'/proc/cpuinfo':raise ValueError('unexpected source file')
            file_offset=0;result=7
        elif name=='read':
            content=description[file_offset:file_offset+c]
            uc.mem_write(b,content);file_offset+=len(content);result=len(content)
        elif name in ('close','free'):result=0
        elif name=='strlen':result=len(string(a))
        elif name=='memmem':
            index=bytes(uc.mem_read(a,b)).find(bytes(uc.mem_read(c,d)))
            result=0 if index<0 else a+index
        elif name=='memchr':
            index=bytes(uc.mem_read(a,c)).find(bytes([b&255]))
            result=0 if index<0 else a+index
        elif name=='memcmp':
            left,right=bytes(uc.mem_read(a,c)),bytes(uc.mem_read(b,c))
            result=(left>right)-(left<right)
        elif name=='malloc':
            result=next_heap;next_heap=(next_heap+a+15)&~15
            if next_heap>=stack:raise ValueError('source heap exhausted')
        elif name=='memcpy':uc.mem_write(a,bytes(uc.mem_read(b,c)));result=a
        elif name=='strtol':
            raw=string(a);digits=len(raw)-len(raw.lstrip(b'0123456789'))
            result=int(raw[:digits] or b'0',c)
            if b:uc.mem_write(b,(a+digits).to_bytes(4,'little'))
        else:raise ValueError('unmodeled source import: '+name)
        uc.reg_write(reg.UC_ARM_REG_R0,result&0xffffffff)
        uc.reg_write(reg.UC_ARM_REG_PC,uc.reg_read(reg.UC_ARM_REG_LR))
    emulator.hook_add(UC_HOOK_CODE,hook)
    emulator.emu_start(getter,stop+4,count=100000)
    if emulator.reg_read(reg.UC_ARM_REG_PC)!=stop:
        raise ValueError('source CPU getter did not return within bound')
    return emulator.reg_read(reg.UC_ARM_REG_R0),emulator.reg_read(reg.UC_ARM_REG_R1),len(calls)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--getter',type=lambda s:int(s,0),required=True)
    args=parser.parse_args()
    for label,text,expected in (
        ('arm64-host','CPU architecture: 8\nFeatures\t: fp asimd\n',1),
        ('armv7-guest','CPU architecture: 7\nFeatures\t: vfp vfpv3 neon\n',15),
        ('near-miss','CPU architecture: 7\nFeatures\t: vfp_extra neon_extra\n',1)):
        low,high,calls=source_cpu_features(args.source,args.getter,text.encode())
        if (low,high)!=(expected,0):raise ValueError('source feature result differs: '+label)
        print(f'ARM32 source CPU={label} features=0x{low:x} high={high} calls={calls} PASS')


if __name__=='__main__':main()
