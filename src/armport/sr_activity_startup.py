"""Prove NVIDIA's ARM32 NativeActivity publication/query protocol.

This is a lifecycle ABI repair, not a translation rule. Source symbols select
the API roles; decoded data flow supplies every address and field offset.
Unknown protocols fail closed rather than receiving a scheduling workaround.
"""
import json
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from capstone.arm import (ARM_OP_REG, ARM_OP_IMM, ARM_OP_MEM, ARM_REG_R0,
                          ARM_REG_PC, ARM_REG_SP, ARM_REG_LR, ARM_CC_AL)
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection

from .extract import _collect_plt_symbols


def _instructions(data, address):
    decoder = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    decoder.detail = True
    return list(decoder.disasm(data, address))


def _reg(operand, value=None):
    return operand.type == ARM_OP_REG and (value is None or operand.reg == value)


def _imm(operand, value=None):
    return operand.type == ARM_OP_IMM and (value is None or operand.imm == value)


def _memory(instruction, mnemonic, base=None, offset=None):
    op = instruction.operands
    return (instruction.mnemonic == mnemonic and instruction.cc == ARM_CC_AL and
            not instruction.writeback and len(op) == 2 and _reg(op[0]) and
            op[1].type == ARM_OP_MEM and not op[1].mem.index and
            op[1].mem.disp >= 0 and op[1].mem.disp % 4 == 0 and
            (base is None or op[1].mem.base == base) and
            (offset is None or op[1].mem.disp == offset))


def _call(instruction, name, imports):
    return (instruction.mnemonic == 'bl' and instruction.cc == ARM_CC_AL and
            len(instruction.operands) == 1 and _imm(instruction.operands[0]) and
            imports.get(instruction.operands[0].imm) == name)


def prove_nv_activity_protocol(query, constructor, *, constructor_address, imports):
    instructions = _instructions(query, 0)
    if (len(query) != 12 or len(instructions) != 3 or
            not _memory(instructions[0], 'ldr', ARM_REG_R0) or
            not _reg(instructions[0].operands[0], ARM_REG_R0)):
        raise ValueError('ACTIVITY_STATUS_QUERY_UNPROVED')
    load, mask, ret = instructions
    if (mask.mnemonic != 'and' or mask.cc != ARM_CC_AL or len(mask.operands) != 3 or
            not _reg(mask.operands[0], ARM_REG_R0) or not _reg(mask.operands[1], ARM_REG_R0) or
            not _imm(mask.operands[2]) or ret.mnemonic != 'bx' or ret.cc != ARM_CC_AL or
            len(ret.operands) != 1 or not _reg(ret.operands[0], ARM_REG_LR)):
        raise ValueError('ACTIVITY_STATUS_QUERY_UNPROVED')
    bit = mask.operands[2].imm & 0xffffffff
    if not bit or bit & (bit-1):
        raise ValueError('ACTIVITY_STATUS_QUERY_UNPROVED')
    status_offset = load.operands[1].mem.disp
    code = _instructions(constructor, constructor_address)
    prior = {instruction.address: j for j, instruction in enumerate(code)}
    matches = []
    for i in range(6, len(code) - 5):
        read, modify, write = code[i:i+3]
        if not _memory(read, 'ldr', offset=status_offset):
            continue
        app = read.operands[1].mem.base
        value = read.operands[0].reg
        if (modify.mnemonic != 'orr' or modify.cc != ARM_CC_AL or len(modify.operands) != 3 or
                not _reg(modify.operands[0], value) or not _reg(modify.operands[1], value) or
                (modify.operands[2].type != ARM_OP_IMM or modify.operands[2].imm & 0xffffffff != bit) or
                not _memory(write, 'str', app, status_offset) or
                not _reg(write.operands[0], value) or not _call(code[i-1], 'pthread_mutex_unlock', imports)):
            continue
        # onCreate waits for readiness, then only unlocks, publishes the bit
        # and instance, and returns. There is no later worker dependency.
        ready, compare, branch, argument = code[i-5:i-1]
        if (not _memory(ready, 'ldr', app) or compare.mnemonic != 'cmp' or compare.cc != ARM_CC_AL or
                len(compare.operands) != 2 or not _reg(compare.operands[0], ready.operands[0].reg) or
                not _imm(compare.operands[1], 0) or branch.mnemonic != 'beq' or
                len(branch.operands) != 1 or not _imm(branch.operands[0]) or
                argument.mnemonic != 'mov' or argument.cc != ARM_CC_AL or len(argument.operands) != 2 or
                not _reg(argument.operands[0], ARM_REG_R0) or not _reg(argument.operands[1])):
            continue
        wait_address = branch.operands[0].imm
        wait_index = prior.get(wait_address, -1)
        if (wait_index < 0 or wait_index + 3 != i-5 or
                not _call(code[wait_index+2], 'pthread_cond_wait', imports) or
                any(ins.mnemonic != 'mov' or ins.cc != ARM_CC_AL or len(ins.operands) != 2
                    for ins in code[wait_index:wait_index+2]) or
                not _reg(code[wait_index].operands[0], ARM_REG_R0) or
                not _reg(code[wait_index+1].operands[0], _register_number('r1')) or
                not _reg(code[wait_index+1].operands[1], argument.operands[1].reg)):
            continue
        instance, stack, return_ = code[i+3:i+6]
        if (not _memory(instance, 'str', offset=28) or not _reg(instance.operands[0], app) or
                stack.mnemonic != 'add' or stack.cc != ARM_CC_AL or len(stack.operands) != 3 or
                not _reg(stack.operands[0], ARM_REG_SP) or not _reg(stack.operands[1], ARM_REG_SP) or
                not _imm(stack.operands[2]) or return_.mnemonic != 'pop' or return_.cc != ARM_CC_AL or
                not any(_reg(operand, ARM_REG_PC) for operand in return_.operands)):
            continue
        activity = instance.operands[1].mem.base
        preserved = {_register_number('r'+str(n)) for n in range(4, 12)}
        if app not in preserved or activity not in preserved or app == activity:
            continue
        # ARM32 parameter provenance, fresh allocated object, and immutable
        # callee-saved owner registers; no borrowed same-named layout.
        origins = {ARM_REG_R0: ('activity',)}
        owner_fields = []
        for instruction in code[:i-5]:
            op = instruction.operands
            if instruction.mnemonic == 'mov' and instruction.cc == ARM_CC_AL and len(op) == 2 and _reg(op[0]):
                origins[op[0].reg] = origins.get(op[1].reg) if _reg(op[1]) else ('integer', op[1].imm) if _imm(op[1]) else None
            elif instruction.mnemonic == 'bl':
                extent = origins.get(ARM_REG_R0)
                fresh = (_call(instruction, 'malloc', imports) and extent and extent[0] == 'integer')
                # ARM's caller-clobbered register set is r0-r3, r12 and lr.
                for reg in ('r0', 'r1', 'r2', 'r3', 'r12', 'lr'):
                    origins.pop(_register_number(reg), None)
                if fresh:
                    origins[ARM_REG_R0] = ('allocation', extent[1])
            elif _memory(instruction, 'str', app) and _reg(op[0], activity):
                if origins.get(activity) == ('activity',) and origins.get(app, (None,))[0] == 'allocation':
                    owner_fields.append((op[1].mem.disp, origins[app][1]))
            else:
                _, written = instruction.regs_access()
                for reg in written:
                    origins.pop(reg, None)
        if (len(owner_fields) != 1 or origins.get(activity) != ('activity',) or
                origins.get(app, (None,))[0] != 'allocation'):
            continue
        activity_offset, extent = owner_fields[0]
        ready_offset = ready.operands[1].mem.disp
        if (len({activity_offset, ready_offset, status_offset}) != 3 or
                min(activity_offset, ready_offset, status_offset) < 0 or
                max(activity_offset, ready_offset, status_offset) + 4 > extent):
            continue
        matches.append(dict(activity_offset=activity_offset, ready_offset=ready_offset,
                            status_offset=status_offset, source_object_bytes=extent,
                            source_bit_mask=bit))
    if len(matches) != 1:
        raise ValueError('ACTIVITY_PUBLICATION_PROTOCOL_UNPROVED')
    return matches[0]


def _register_number(name):
    # Register IDs are Capstone enums, not architectural integer indices.
    from capstone import arm
    return getattr(arm, 'ARM_REG_' + name.upper())


def product_activity_startup(configuration, hook_map):
    source = Path(configuration['mb_source'])
    image_path = Path(configuration['prelink_dir']) / 'libMBExpMobile.so.srimg'
    image = json.loads(image_path.with_name(image_path.name+'.json').read_text())
    with source.open('rb') as stream:
        elf = ELFFile(stream)
        if elf.elfclass != 32 or elf['e_machine'] != 'EM_ARM':
            raise ValueError('ACTIVITY_SOURCE_ARM32_REQUIRED')
        symbols = {}
        for item in elf.get_section_by_name('.dynsym').iter_symbols():
            if item['st_info']['type'] == 'STT_FUNC' and item['st_shndx'] != 'SHN_UNDEF':
                symbols.setdefault(item.name, []).append(item)
        if 'nv_app_status_running' not in symbols:
            return None
        if any(len(symbols.get(name, ())) != 1 for name in ('nv_app_status_running', 'ANativeActivity_onCreate')):
            raise ValueError('ACTIVITY_SOURCE_SYMBOLS_REQUIRED')
        contents = image_path.read_bytes()
        code = []
        for name in ('nv_app_status_running', 'ANativeActivity_onCreate'):
            symbol = symbols[name][0]
            address, size = int(symbol['st_value']), int(symbol['st_size'])
            section = elf.get_section(symbol['st_shndx'])
            data = section.data()[address-section['sh_addr']:address-section['sh_addr']+size]
            if address & 3 or not size or data != contents[address:address+size]:
                raise ValueError('ACTIVITY_SOURCE_IMAGE_BINDING')
            code.append((address, data))
        imports = _collect_plt_symbols(elf, RelocationSection, SymbolTableSection)
        contract = prove_nv_activity_protocol(code[0][1], code[1][1],
            constructor_address=code[1][0], imports=imports)
    guest = image['guest_base'] + code[0][0]
    routes = [entry for entry in hook_map['map'] if entry['guest'] == guest and entry['isa'] == 'arm']
    if len(routes) != 1:
        raise ValueError('ACTIVITY_STATUS_ENTRY_REQUIRED')
    return dict(contract, guest=guest, host_offset=routes[0]['arm64_offset'])
