#!/usr/bin/env python3
"""Audit one library for code pointers the translation cannot dispatch.

A guest indirect call or branch to an address without a dispatch entry stops
with SR_INDIRECT_MISS. This read-only audit loads the library's functions and
entries the way emission does, then reports compact counts:

- PC-relative code addresses (LDR literal + ADD PC, ADR; A32 and Thumb, flow
  insensitive within a function) that land on owned instructions without an
  entry, or in unowned executable bytes;
- relocated code pointers (RELATIVE, ABS32, GLOB_DAT, JUMP_SLOT) without an
  entry or owner;
- imported functions whose address is stored as data (GLOB_DAT, ABS32): each
  needs the C5 lent-slot dispatch row (sr_module._address_taken_import_slots);
- hidden callbacks that source callback recovery would add as new functions.

Addresses inside a function's data or padding (constant pools, tables) and
owned addresses of another ISA are only counted.
"""
import argparse
import sys
from bisect import bisect_right
from collections import Counter
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, arm
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from armport.io import read_json, read_jsonl  # noqa: E402
from armport.sr_callback_recovery import CallbackRecoveryIndex  # noqa: E402
from armport.sr_contract import get_sr_contract  # noqa: E402
from armport.sr_function import EmitLibrary, load_library_functions  # noqa: E402

RELATIVE, ABS32, GLOB_DAT, JUMP_SLOT = 23, 2, 21, 22


def pc_relative_values(functions, word):
    """Yield (value, producer rva) for PC-relative address formation."""
    a32, t32 = Cs(CS_ARCH_ARM, CS_MODE_ARM), Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    a32.detail = t32.detail = True
    for function in functions:
        literals, previous = {}, None
        for pc in sorted(function.pcs, key=lambda item: item.rva):
            thumb = pc.isa != 'A32'
            ins = next((t32 if thumb else a32).disasm(pc.encoding, pc.rva), None)
            if ins is None or pc.rva != previous:
                literals = {}
            previous = pc.rva + pc.size
            if ins is None:
                continue
            ops = ins.operands
            try:
                _, writes = ins.regs_access()
            except Exception:
                writes = ()
            here = pc.rva + (4 if thumb else 8)
            base = (here & ~3) if thumb else here
            name = ins.mnemonic.split('.')[0]
            value = None
            if (name.startswith('ldr') and len(ops) == 2 and ops[1].type == arm.ARM_OP_MEM
                    and ops[1].mem.base == arm.ARM_REG_PC and not ops[1].mem.index):
                literal = word(base + ops[1].mem.disp)
                for register in writes:
                    literals.pop(register, None)
                if literal is not None:
                    literals[ops[0].reg] = literal
                continue
            registers = [op.reg for op in ops if op.type == arm.ARM_OP_REG and not op.shift.type]
            if name.startswith('add') and len(ops) in (2, 3) and len(registers) == len(ops):
                sources = registers[1:] if len(ops) == 3 else registers
                others = [register for register in sources if register != arm.ARM_REG_PC]
                if arm.ARM_REG_PC in sources and len(others) == 1 and others[0] in literals:
                    value = (literals[others[0]] + here) & 0xffffffff
            elif name == 'adr' and len(ops) == 2 and ops[1].type == arm.ARM_OP_IMM:
                value = (ops[1].imm if not thumb else base + ops[1].imm) & 0xffffffff
            elif (name in ('add', 'sub', 'addw', 'subw') and len(ops) == 3
                  and ops[1].type == arm.ARM_OP_REG and ops[1].reg == arm.ARM_REG_PC
                  and ops[2].type == arm.ARM_OP_IMM):
                value = (base + (ops[2].imm if name.startswith('add') else -ops[2].imm)) & 0xffffffff
            for register in writes:
                literals.pop(register, None)
            if (value is not None and ops and ops[0].type == arm.ARM_OP_REG
                    and ops[0].reg != arm.ARM_REG_PC):
                yield value, pc.rva


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--source', type=Path, required=True, help='ARM32 source library')
    parser.add_argument('--scan', type=Path, required=True,
                        help='scan with functions.jsonl, executable-ownership.json, module_inventory.json')
    parser.add_argument('--census', type=Path, required=True, help='instances.jsonl.gz')
    parser.add_argument('--limit', type=int, default=12, help='addresses listed per finding')
    args = parser.parse_args()

    name = args.source.name
    bases = {item['name']: item['base'] for item in get_sr_contract()['window']['guest_images']}
    if 'sr_guest_support' in bases:
        bases['libsr_guest_support.so'] = bases['sr_guest_support']
    functions, _, _ = load_library_functions(EmitLibrary(
        name, args.source, args.scan / 'functions.jsonl', args.census, int(bases[name]),
        args.scan / 'executable-ownership.json'))
    owners, entries = {}, set()
    for function in functions:
        for pc in function.pcs:
            owners.setdefault(pc.rva, pc)
        entries.update((rva, mode) for rva, mode, _ in function.entries)

    data = args.source.read_bytes()
    elf = ELFFile(args.source.open('rb'))
    inventory = read_json(args.scan / 'module_inventory.json')
    index = CallbackRecoveryIndex(elf, inventory['module_id'])
    for packet in read_jsonl(args.scan / 'functions.jsonl'):
        index.add_packet(packet)
    spans = sorted(index.spans)
    span_starts, span_ends = [low for low, _ in spans], []
    for _, high in spans:
        span_ends.append(max(high, span_ends[-1] if span_ends else high))

    def in_function(address):
        position = bisect_right(span_starts, address) - 1
        return position >= 0 and span_ends[position] > address
    segments = [(s['p_vaddr'], s['p_offset'], s['p_filesz']) for s in elf.iter_segments()
                if s['p_type'] == 'PT_LOAD']
    executable = [(s['sh_addr'], s['sh_addr'] + s['sh_size']) for s in elf.iter_sections()
                  if s['sh_flags'] & 4 and s['sh_type'] == 'SHT_PROGBITS']

    def word(address):
        for vaddr, offset, size in segments:
            if vaddr <= address and address + 4 <= vaddr + size:
                return int.from_bytes(data[offset + address - vaddr:offset + address - vaddr + 4], 'little')
        return None

    def classify(value):
        address, mode = value & ~1, 'thumb' if value & 1 else 'arm'
        if not any(low <= address < high for low, high in executable):
            return None, address
        pc = owners.get(address)
        if pc is None:
            return ('function data' if in_function(address) else 'unowned'), address
        if (address, mode) in entries:
            return 'has entry', address
        if (pc.isa == 'A32') != (mode == 'arm'):
            return 'owned, other ISA', address
        return 'no entry', address

    findings = {}

    def note(kind, label, address, where):
        counts, listed = findings.setdefault(kind, (Counter(), {}))
        counts[label] += 1
        if label in ('no entry', 'unowned'):
            listed.setdefault(address, where)

    for value, producer in pc_relative_values(functions, word):
        label, address = classify(value)
        if label:
            note('PC-relative code addresses', label, address, f'formed at {producer:#x}')

    symbols = elf.get_section_by_name('.dynsym')
    imported_addresses = set()
    for section in elf.iter_sections():
        if not isinstance(section, RelocationSection):
            continue
        for relocation in section.iter_relocations():
            kind = relocation['r_info_type']
            if kind == RELATIVE:
                value = word(relocation['r_offset'])
            elif kind in (ABS32, GLOB_DAT, JUMP_SLOT) and relocation['r_info_sym']:
                symbol = symbols.get_symbol(relocation['r_info_sym'])
                if (symbol['st_shndx'] == 'SHN_UNDEF' and kind != JUMP_SLOT
                        and symbol['st_info']['type'] not in ('STT_OBJECT', 'STT_TLS')):
                    imported_addresses.add(symbol.name)
                if symbol['st_shndx'] == 'SHN_UNDEF' or symbol['st_info']['type'] != 'STT_FUNC':
                    continue
                value = symbol['st_value']
            else:
                continue
            label, address = classify(value) if value is not None else (None, 0)
            if label:
                note('relocated code pointers', label, address, f"relocation at {relocation['r_offset']:#x}")

    print(f'{name}: functions={len(functions)}')
    for kind, (counts, listed) in findings.items():
        print(f'  {kind}: ' + ', '.join(f'{label}={count}' for label, count in sorted(counts.items())))
        for address, where in sorted(listed.items())[:args.limit]:
            print(f'    {address:#x} {"unowned" if address not in owners else "no entry"}, {where}')

    if imported_addresses:
        print(f'  imported function addresses in data: {len(imported_addresses)} '
              f'({", ".join(sorted(imported_addresses)[:args.limit])})')
    recovered = index.recover()
    print(f'  recoverable callbacks: {len(recovered)}')
    for packet in recovered[:args.limit]:
        proof = packet['extraction_evidence']['callback_branch_recovery']
        print(f"    {proof['address']:#x} {proof['method']} instructions={len(packet['instructions'])}")
    if recovered:
        print('  add them with tools/sr_callback_source_recover.py --scan SCAN -o NEW_SCAN')


if __name__ == '__main__':
    main()
