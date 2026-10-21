#!/usr/bin/env python3
"""Replay MBExp's original ARM32 terrain handlers and their validation exit.

This bounded diagnostic uses the engine's original bytes. It does not qualify
or promote a translation and does not replace gameplay validation. The hook's
compiled C++ behavior is checked separately by scene-validation/test_validation.py.
"""
import argparse
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_INVALID
from unicorn.arm_const import (UC_ARM_REG_C1_C0_2, UC_ARM_REG_FPEXC, UC_ARM_REG_SP,
                               UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R11)


BIAS = 0x10000000
STACK = 0x30010000
SCRATCH = 0x31000000
STOP = 0x32000000
VALIDATOR = BIAS + 0x196718


def replay(source, code, guarded, mission_present=True):
    machine = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    with source.open('rb') as stream:
        elf = ELFFile(stream)
        if elf['e_machine'] != 'EM_ARM' or elf['e_type'] != 'ET_DYN':
            raise ValueError('original ARM32 shared library required')
        segments = [segment for segment in elf.iter_segments() if segment['p_type'] == 'PT_LOAD']
        ranges = []
        for segment in sorted(segments, key=lambda s: s['p_vaddr']):
            address = BIAS + int(segment['p_vaddr'])
            end = address + int(segment['p_memsz'])
            low, high = address & ~4095, (end + 4095) & ~4095
            if ranges and low <= ranges[-1][1]:
                ranges[-1] = (ranges[-1][0], max(high, ranges[-1][1]))
            else:
                ranges.append((low, high))
        for low, high in ranges:
            machine.mem_map(low, high - low)
        for segment in segments:
            address = BIAS + int(segment['p_vaddr'])
            machine.mem_write(address, segment.data())
        machine.mem_map(SCRATCH, 0x20000)
        machine.mem_map(STACK - 0x10000, 0x30000)
        machine.mem_map(STOP, 4096)
        for section in elf.iter_sections():
            if section['sh_type'] != 'SHT_REL':
                continue
            symbols = elf.get_section(section['sh_link'])
            for relocation in section.iter_relocations():
                address = BIAS + relocation['r_offset']
                kind = relocation['r_info_type']
                old = struct.unpack('<I', machine.mem_read(address, 4))[0]
                if kind == 23:  # R_ARM_RELATIVE
                    value = BIAS + old
                elif kind in (2, 21, 22):  # ABS32 / GLOB_DAT / JUMP_SLOT
                    symbol = symbols.get_symbol(relocation['r_info_sym'])
                    value = SCRATCH if symbol['st_shndx'] == 'SHN_UNDEF' else BIAS + int(symbol['st_value'])
                    if kind == 2:
                        value += old
                else:
                    continue
                machine.mem_write(address, struct.pack('<I', value & 0xffffffff))
        symbols = {symbol.name: int(symbol['st_value']) for symbol in elf.get_section_by_name('.dynsym').iter_symbols()}
        if symbols.get('_ZN9Operation3runEPxRKiRi') != 0x1555e0:
            raise ValueError('unsupported source engine layout')

    def word(address, value):
        machine.mem_write(address, struct.pack('<I', value & 0xffffffff))

    def read(address):
        return struct.unpack('<I', machine.mem_read(address, 4))[0]

    table = BIAS + 0x155838
    delta = struct.unpack('<i', machine.mem_read(table + (code - 30) * 4, 4))[0]
    entry = table + delta
    expected = {791: bytes.fromhex('80419ee5'), 793: bytes.fromhex('a8009de5')}
    if bytes(machine.mem_read(entry, 4)) != expected[code]:
        raise ValueError('terrain handler entry differs from source contract')
    mission = SCRATCH + 0x1000
    word(SCRATCH, 0x12345678)  # external stack guard
    word(BIAS + 0x7b9440, mission if mission_present else 0)
    for offset, value in ((0xc198, -100), (0xc19c, -100), (0xc1a0, 100), (0xc1a4, 100)):
        machine.mem_write(mission + offset, struct.pack('<f', value))
    position = BIAS + 0x7b1908 + 0xc48 + 64
    initial_position = struct.pack('<fff', 0, 0, 42)
    machine.mem_write(position, initial_position)
    word(STACK + 0x5cd0, 1)  # decoded operand zero (791)
    word(SCRATCH + 0x800, 1)  # decoded operand one (793)
    word(STACK + 0xa8, SCRATCH + 0x800)
    word(STACK + 0x40, SCRATCH + 0x900)  # run_op's error output
    word(STACK + 0x44, 1)  # nonconditional operation result
    word(STACK + 0x48, code)
    word(STACK + 0x614c, 0x12345678)  # Operation::run entry guard snapshot
    word(STACK + 0x61b4, STOP)  # 0x6154 locals + 8 D registers + 8 saved GPRs
    word(BIAS + 0x3d9e28, code)
    machine.reg_write(UC_ARM_REG_SP, STACK)
    machine.reg_write(UC_ARM_REG_LR, STACK + 0x5b50)
    machine.reg_write(UC_ARM_REG_R11, code)
    machine.reg_write(UC_ARM_REG_C1_C0_2, machine.reg_read(UC_ARM_REG_C1_C0_2) | 15 << 20)
    machine.reg_write(UC_ARM_REG_FPEXC, 1 << 30)
    faults = []

    def invalid(uc, access, address, size, value, user):
        faults.append((int(uc.reg_read(UC_ARM_REG_PC)), address, size))
        return False

    def instruction(uc, address, size, user):
        if guarded and address == VALIDATOR:
            # Model the separately compiled guard at its native validation boundary.
            current = read(BIAS + 0x7b9440)
            if current == 0 or read(current) == 0:
                uc.mem_write(BIAS + 0x3d9e3a, b'\x01')
                uc.reg_write(UC_ARM_REG_R0, 0)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    machine.hook_add(UC_HOOK_MEM_INVALID, invalid)
    machine.hook_add(UC_HOOK_CODE, instruction)
    try:
        machine.emu_start(entry, STOP, count=100000)
    except UcError:
        if not faults:
            raise
    preserved = bytes(machine.mem_read(position, len(initial_position))) == initial_position
    if guarded:
        passed = (not faults and machine.reg_read(UC_ARM_REG_PC) == STOP and preserved and
                  read(SCRATCH + 0x900) == 1 and machine.reg_read(UC_ARM_REG_R0) == 1)
        print(f'opcode={code} mission={"present" if mission_present else "absent"} guarded validation_exit={"PASS" if passed else "FAIL"} position_preserved={int(preserved)}')
    else:
        passed = faults == [(BIAS + 0x57ff8, 0x10, 4)] and preserved
        print(f'opcode={code} original null_scene_fault={"REPRODUCED" if passed else "FAIL"} position_preserved={int(preserved)}')
    if not passed:
        print('diagnostic pc=0x%x faults=%s result=%d' % (
            machine.reg_read(UC_ARM_REG_PC),
            ','.join('pc:0x%x/address:0x%x/size:%d' % fault for fault in faults) or 'none',
            machine.reg_read(UC_ARM_REG_R0)))
        raise ValueError('source replay contract failed')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('source', type=Path)
    args = p.parse_args()
    for code in (791, 793):
        replay(args.source, code, False)
        for present in (False, True):
            replay(args.source, code, True, present)
    print('source handler checks=6 PASS; exact_PC_promotion=0; game_execution=NOT_RUN')


if __name__ == '__main__':
    main()
