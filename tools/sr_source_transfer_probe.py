#!/usr/bin/env python3
"""Independently execute a bounded A32 source prefix and its final transfer.

Explicit registers and zero-filled scratch mappings describe the input state.
This read-only diagnostic creates no translation or promotion evidence.
"""
import argparse
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_REG_PC
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn import arm_const

from armport.errors import InputError
from armport.io import read_json, sha256_file, write_json
from armport.progress_reporting import ProgressReporter


def integer(value):
    return int(value, 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--inventory', type=Path, required=True)
    parser.add_argument('--start', type=integer, required=True)
    parser.add_argument('--transfer', type=integer, required=True)
    parser.add_argument('--target', type=integer, required=True,
                        help='expected code pointer, including the ISA low bit')
    parser.add_argument('--register', action='append', default=[], metavar='NAME=VALUE')
    parser.add_argument('--memory', action='append', default=[], metavar='BASE:SIZE')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    reporter = ProgressReporter(script_name='sr-source-transfer-probe')
    reporter.report(phase='source identity and bounded transfer', progress=0)
    inventory = read_json(args.inventory)
    if sha256_file(args.source) != inventory['input_sha256']:
        raise InputError('SOURCE_TRANSFER_PROBE: source identity differs')
    if args.output.exists():
        raise InputError('SOURCE_TRANSFER_PROBE: output exists')
    if args.start % 4 or args.transfer % 4 or not 0 <= args.transfer - args.start < 256:
        raise InputError('SOURCE_TRANSFER_PROBE: prefix must contain at most 64 A32 instructions')
    emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    with args.source.open('rb') as handle:
        elf = ELFFile(handle)
        if elf.elfclass != 32 or elf['e_machine'] != 'EM_ARM' or not elf.little_endian:
            raise InputError('SOURCE_TRANSFER_PROBE: little-endian ELF32 ARM required')
        segments = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD' and s['p_memsz']]
        low = min(int(s['p_vaddr']) for s in segments) & ~4095
        high = (max(int(s['p_vaddr']) + int(s['p_memsz']) for s in segments) + 4095) & ~4095
        if high - low > 256 * 1024 * 1024:
            raise InputError('SOURCE_TRANSFER_PROBE: image exceeds diagnostic mapping bound')
        emulator.mem_map(low, high - low)
        for segment in segments:
            emulator.mem_write(int(segment['p_vaddr']), segment.data())
        if not any(int(s['p_flags']) & 1 and int(s['p_vaddr']) <= args.start
                   and args.transfer + 4 <= int(s['p_vaddr']) + int(s['p_filesz'])
                   for s in segments):
            raise InputError('SOURCE_TRANSFER_PROBE: prefix is not file-backed executable source')
    for value in args.memory:
        base, size = map(integer, value.split(':'))
        emulator.mem_map(base, size)
    registers = {}
    for value in args.register:
        name, number = value.split('=')
        name = name.upper()
        if name not in {f'R{i}' for i in range(13)} | {'SP', 'LR'}:
            raise InputError('SOURCE_TRANSFER_PROBE: unsupported initial register')
        registers[name] = integer(number)
        emulator.reg_write(getattr(arm_const, 'UC_ARM_REG_' + name), registers[name])
    decoder = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    decoder.detail = True
    raw = bytes(emulator.mem_read(args.start, args.transfer - args.start + 4))
    instructions = list(decoder.disasm(raw, args.start))
    if len(instructions) * 4 != len(raw) or not instructions[-1].group(CS_GRP_CALL):
        raise InputError('SOURCE_TRANSFER_PROBE: final instruction must be an A32 call')
    for ins in instructions[:-1]:
        if ins.group(CS_GRP_CALL) or ins.group(CS_GRP_JUMP) or ARM_REG_PC in ins.regs_access()[1]:
            raise InputError('SOURCE_TRANSFER_PROBE: prefix is not straight-line')
    if args.start != args.transfer:
        emulator.emu_start(args.start, args.transfer, count=len(instructions) - 1)
    else:
        emulator.reg_write(arm_const.UC_ARM_REG_PC, args.transfer)
    if emulator.reg_read(arm_const.UC_ARM_REG_PC) != args.transfer:
        raise InputError('SOURCE_TRANSFER_PROBE: prefix did not reach transfer')
    emulator.emu_start(args.transfer, 0, count=1)
    target = emulator.reg_read(arm_const.UC_ARM_REG_PC)
    thumb = bool(emulator.reg_read(arm_const.UC_ARM_REG_CPSR) & 32)
    if target != args.target & ~1 or thumb != bool(args.target & 1):
        raise InputError('SOURCE_TRANSFER_PROBE: source transfer differs from expected target/state')
    write_json(args.output, dict(decision='PASS', source=str(args.source.resolve()),
        source_sha256=inventory['input_sha256'], initial_registers=registers,
        scratch_mappings=args.memory, target=target, mode='thumb' if thumb else 'arm',
        instructions=[dict(pc=i.address, encoding=i.bytes.hex(),
                           instruction=i.mnemonic + ' ' + i.op_str) for i in instructions],
        scope='independent_source_execution_diagnostic', exact_pc_promotion='UNMEASURED'))
    reporter.report(phase='independent source transfer confirmed', progress=100)
    print(f'source_transfer=PASS instructions={len(instructions)} target={target:#x} '
          f'mode={"thumb" if thumb else "arm"} promotion=UNMEASURED')


if __name__ == '__main__':
    main()
