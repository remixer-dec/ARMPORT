#!/usr/bin/env python3
"""Replay the original ARM32 collision merge, including its stack writes.

This is a bounded source diagnostic, not translation qualification. Valid,
sorted input vectors expose whether the source itself overwrites saved state.
The output allocation is deliberately ample so the callee's own defect is
isolated from the independent fixed-size buffers in its stock callers.
"""
import argparse
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC

from armport.extract_elf import collect_plt_symbols

SYMBOL = '_ZN12rglGrid_node31merge_body_parts_with_exclusionEiPP12rglBody_partRi'
BIAS, DATA, BODIES, OUTPUT, STACK, STOP = 0x10000000, 0x30000000, 0x31000000, 0x32000000, 0x33020000, 0x34000000


def source_contract(source):
    with Path(source).open('rb') as stream:
        elf = ELFFile(stream)
        if elf['e_machine'] != 'EM_ARM':
            raise ValueError('original ARM32 source required')
        symbol = elf.get_section_by_name('.dynsym').get_symbol_by_name(SYMBOL)
        if not symbol or len(symbol) != 1:
            raise ValueError('unique body merge symbol required')
        entry, size = (int(symbol[0][field]) for field in ('st_value', 'st_size'))
        segment = next(s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD' and
                       s['p_vaddr'] <= entry and entry + size <= s['p_vaddr'] + s['p_filesz'])
        code = segment.data()[entry-segment['p_vaddr']:entry-segment['p_vaddr']+size]
        instructions = list(Cs(CS_ARCH_ARM, CS_MODE_ARM).disasm(code, entry))
        # Fail closed if the source layout or external-call contract changes.
        expected = ('push', 'sub', 'sub')
        if tuple(i.mnemonic for i in instructions[:3]) != expected or instructions[-1].mnemonic != 'pop':
            raise ValueError('unsupported source frame')
        calls = [i for i in instructions if i.mnemonic == 'bl']
        if len(calls) != 1 or instructions[2].op_str != 'sp, sp, #0x8000' or sum(i.size for i in instructions) != size:
            raise ValueError('unsupported source scratch/call contract')
        target = int(calls[0].op_str.removeprefix('#'), 0)
        imports = collect_plt_symbols(elf, RelocationSection, SymbolTableSection)
        if imports.get(target) not in ('memcpy', '__aeabi_memcpy', '__aeabi_memcpy4', '__aeabi_memcpy8'):
            raise ValueError('source call must resolve to a memcpy import')
        saved_bytes = 4 * (int.from_bytes(code[:4], 'little') & 0xffff).bit_count()
        if saved_bytes != 32 or instructions[1].op_str != 'sp, sp, #8':
            raise ValueError('unsupported source saved-register layout')
        return entry, code, target, instructions[-1].address


def replay(source, incoming, existing=(), *, excluded=()):
    incoming, existing, excluded = tuple(incoming), tuple(existing), set(excluded)
    if incoming != tuple(sorted(incoming)) or existing != tuple(sorted(existing)):
        raise ValueError('sorted source vectors required')
    if any(type(i) is not int or not 0 <= i < 50000 for i in (*incoming, *existing)):
        raise ValueError('bounded body IDs required')
    if len(incoming) + len(existing) > 32768:
        raise ValueError('source diagnostic scratch bound exceeded')
    entry, code, memcpy, epilogue = source_contract(source)
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    pages = {((BIAS+entry) & ~4095), ((BIAS+memcpy) & ~4095)}
    for page in pages:
        uc.mem_map(page, 4096)
    uc.mem_write(BIAS+entry, code)
    uc.mem_map(DATA, 0x40000)
    uc.mem_map(BODIES, 0x1000000)
    uc.mem_map(OUTPUT, 0x80000)
    uc.mem_map(STACK-0x20000, 0x40000)
    uc.mem_map(STOP, 4096)
    def word(at, value):
        uc.mem_write(at, struct.pack('<I', value))
    def read(at):
        return struct.unpack('<I', uc.mem_read(at, 4))[0]
    def body(index):
        return BODIES + index * 0x140
    vector, count = DATA+0x100, DATA+0x3fff0
    word(DATA, vector)
    word(DATA+4, vector+4*len(incoming))
    for i, value in enumerate(incoming):
        word(vector+4*i, body(value))
        word(body(value)+8, int(value in excluded))
    for i, value in enumerate(existing):
        word(OUTPUT+4*i, body(value))
    word(count, len(existing))
    for reg, value in ((UC_ARM_REG_R0, DATA), (UC_ARM_REG_R1, 1),
                       (UC_ARM_REG_R2, OUTPUT), (UC_ARM_REG_R3, count),
                       (UC_ARM_REG_SP, STACK), (UC_ARM_REG_LR, STOP)):
        uc.reg_write(reg, value)
    overwritten = set()
    finished = False
    def write(machine, access, at, size, value, user):
        pc = machine.reg_read(UC_ARM_REG_PC)
        if pc != BIAS+entry and at < STACK and at+size > STACK-32:
            overwritten.update(range(max(at, STACK-32), min(at+size, STACK)))
    def instruction(machine, at, size, user):
        nonlocal finished
        if at == BIAS+memcpy:
            dst, src, length = (machine.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2))
            # Host API memory writes do not trigger Unicorn memory hooks.
            write(machine, 0, dst, length, 0, None)
            machine.mem_write(dst, bytes(machine.mem_read(src, length)))
            machine.reg_write(UC_ARM_REG_PC, machine.reg_read(UC_ARM_REG_LR))
        elif at == BIAS+epilogue:
            finished = True
            machine.emu_stop()
    uc.hook_add(UC_HOOK_MEM_WRITE, write)
    uc.hook_add(UC_HOOK_CODE, instruction)
    uc.emu_start(BIAS+entry, STOP, count=2_000_000)
    if not finished:
        raise ValueError('source replay did not reach its epilogue')
    result_count = read(count)
    result = tuple(read(OUTPUT+4*i) for i in range(result_count))
    return dict(incoming=len(incoming), existing=len(existing), count=result_count,
                result=result, saved_bytes_overwritten=len(overwritten),
                saved_return_intact=read(STACK-4) == STOP)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    args = parser.parse_args()
    cases = [('at-capacity', range(8192), (), ()),
             ('one-over', range(8193), (), ()),
             ('reported-count', range(8190, 8290), range(8190), ()),
             ('overlap', range(100), range(8190), ()),
             ('excluded', range(9000), (), range(9000))]
    for label, incoming, existing, excluded in cases:
        row = replay(args.source, incoming, existing, excluded=excluded)
        print(f'{label}: input={row["incoming"]}+{row["existing"]} merged={row["count"]} '
              f'saved-bytes-overwritten={row["saved_bytes_overwritten"]} '
              f'return={"intact" if row["saved_return_intact"] else "CORRUPTED"}')


if __name__ == '__main__':
    main()
