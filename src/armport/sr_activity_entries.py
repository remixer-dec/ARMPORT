"""Recover NativeActivity callbacks from source ABI stores, without PC guesses."""
from __future__ import annotations

from typing import Any

from .errors import InputError
from .extract_elf import (
    _arm_architecture_contract, _collect_address_relocations, collect_plt_symbols,
    _executable_sections, _hidden_name, _load_dependencies,
)
from .extract_function import _admit_reachable_with_deferred_unreachable, _extract_function
from .extract_decode import _decode_reachable
from .extract_elf import _collect_relocations, _collect_symbols
from .extract_models import _Symbol


def activity_callback_stores(body: bytes, start: int, *, read_only_calls=()) -> list[dict]:
    """Evaluate an unconditional A32 initialization prefix conservatively.

    r0 is the activity argument; activity->callbacks is its first pointer field.
    Only literal constants, register copies and unshifted ADD are propagated.
    NativeActivity callback slots establish function-pointer type and its ISA
    bit. Unknown values at a callback store fail closed. A call other than the
    supplied read-only logging imports ends the prefix, as does control flow.
    """
    capstone, arm, _ = _load_dependencies()
    decoder = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    decoder.detail = True
    values: dict[str, Any] = {"r0": "activity"}
    rows = {}
    for instruction in decoder.disasm(body, start):
        if instruction.cc not in (arm.ARM_CC_AL, arm.ARM_CC_INVALID):
            break
        ops = instruction.operands
        name = instruction.mnemonic.lower()
        if instruction.group(capstone.CS_GRP_CALL):
            if len(ops) != 1 or ops[0].type != arm.ARM_OP_IMM or ops[0].imm not in read_only_calls:
                break
            for register in ("r0", "r1", "r2", "r3", "ip", "lr"):
                values.pop(register, None)
            continue
        if instruction.group(capstone.CS_GRP_JUMP):
            break
        try:
            _, writes = instruction.regs_access()
        except Exception as error:
            raise InputError("SR_ACTIVITY_ENTRY: unknown register effects") from error
        before = dict(values)
        for register in writes:
            values.pop(instruction.reg_name(register), None)

        def operand_value(op):
            if op.type == arm.ARM_OP_IMM:
                return op.imm & 0xffffffff
            if op.type == arm.ARM_OP_REG and not op.shift.type:
                reg = instruction.reg_name(op.reg)
                return instruction.address + 8 if reg == "pc" else before.get(reg)
            return None

        result = None
        if name == "mov" and len(ops) == 2:
            result = operand_value(ops[1])
        elif name == "add" and len(ops) == 3:
            left, right = operand_value(ops[1]), operand_value(ops[2])
            if type(left) is int and type(right) is int:
                result = (left + right) & 0xffffffff
        elif name == "ldr" and len(ops) == 2 and not instruction.writeback:
            mem = ops[1]
            if mem.type == arm.ARM_OP_MEM and not mem.mem.index:
                base = instruction.reg_name(mem.mem.base)
                if before.get(base) == "activity" and mem.mem.disp == 0:
                    result = "callbacks"
                elif base == "pc":
                    offset = instruction.address + 8 + mem.mem.disp - start
                    if offset >= 0 and offset + 4 <= len(body) and offset % 4 == 0:
                        result = int.from_bytes(body[offset:offset+4], "little")
        elif name == "str" and len(ops) == 2:
            mem = ops[1]
            if mem.type == arm.ARM_OP_MEM and before.get(instruction.reg_name(mem.mem.base)) == "callbacks":
                if instruction.writeback or mem.mem.index or mem.mem.disp % 4 or not 0 <= mem.mem.disp < 64:
                    raise InputError("SR_ACTIVITY_ENTRY: unsupported callback slot store")
                value = operand_value(ops[0])
                if type(value) is not int:
                    raise InputError("SR_ACTIVITY_ENTRY: unknown callback pointer")
                slot = mem.mem.disp // 4
                if slot in rows and rows[slot]["pointer"] != value:
                    raise InputError("SR_ACTIVITY_ENTRY: callback slot overwritten")
                rows[slot] = dict(slot=slot, pointer=value, store_pc=instruction.address)
        if result is not None and ops and ops[0].type == arm.ARM_OP_REG:
            values[instruction.reg_name(ops[0].reg)] = result
    if not rows:
        raise InputError("SR_ACTIVITY_ENTRY: no statically proved callback stores")
    return [rows[slot] for slot in sorted(rows)]


def recover_activity_entries(elf, *, module_id, packets) -> tuple[list[dict], list[dict]]:
    """Append entries only in existing deferred extents; old packets stay intact."""
    capstone, arm, types = _load_dependencies()
    _, symbol_type, relocation_type = types
    sections = {i: (int(s['sh_addr']), s.data()) for i, s in enumerate(elf.iter_sections())}
    _, _, mappings, names = _collect_symbols(elf, symbol_type)
    plt = collect_plt_symbols(elf, relocation_type, symbol_type)
    logging = {pc for pc, name in plt.items() if name == '__android_log_print'}
    sources = [p for p in packets if p.get('symbol') == 'ANativeActivity_onCreate' and p.get('exported')]
    if len(sources) != 1 or sources[0].get('source_isa') != 'arm':
        raise InputError('SR_ACTIVITY_ENTRY: unique A32 activity source required')
    source = sources[0]
    boundary = source['extraction_evidence']['boundary']
    base, data = sections[boundary['section_index']]
    offset = boundary['section_offset']
    stores = activity_callback_stores(data[offset:offset+boundary['size']], base+offset, read_only_calls=logging)
    owned, deferred, declared = [], [], set()
    for packet in packets:
        if packet['module_id'] != module_id:
            raise InputError('SR_ACTIVITY_ENTRY: source packet binding differs')
        b = packet['extraction_evidence']['boundary']
        lo = sections[b['section_index']][0] + b['section_offset']
        declared.update((lo+entry['offset'], entry['mode'])
                        for entry in packet['extraction_evidence'].get('ownership', {}).get('entries', ()))
        for region in packet['extraction_evidence'].get('regions', ()):
            span = (lo+region['offset'], lo+region['offset']+region['size'], b['section_index'])
            if region['kind'] in ('code', 'data', 'padding'):
                owned.append(span)
            elif region['kind'] == 'deferred_unreachable':
                deferred.append(span)
    relocations = _collect_relocations(elf, relocation_type, symbol_type)
    address_relocations = _collect_address_relocations(elf, relocation_type, symbol_type)
    known_names = {**names, **plt}
    entries = sorted({r['pointer'] & ~1 for r in stores if r['pointer']})
    recovered = []
    for address in entries:
        proof_stores = [r for r in stores if r['pointer'] & ~1 == address]
        modes = {bool(r['pointer'] & 1) for r in proof_stores}
        if len(modes) != 1 or address % (2 if next(iter(modes)) else 4):
            raise InputError('SR_ACTIVITY_ENTRY: callback ISA conflict/alignment')
        mode = 'thumb' if next(iter(modes)) else 'arm'
        if any(lo <= address < hi for lo, hi, _ in owned):
            if (address, mode) not in declared:
                raise InputError('SR_ACTIVITY_ENTRY: owned callback lacks matching declared entry')
            continue
        extents = {(lo, hi, si) for lo, hi, si in deferred if lo <= address < hi}
        if len(extents) != 1:
            raise InputError('SR_ACTIVITY_ENTRY: no unique deferred callback extent')
        _, high, si = next(iter(extents))
        high = min([high, *(pc for pc in entries if address < pc < high)])
        section = elf.get_section(si)
        relative = address - int(section['sh_addr'])
        symbol = _Symbol(_hidden_name(section.name, relative), si, address, high-address,
            next(iter(modes)), False, identity_source='hidden',
            boundary_source='native_activity_callback_deferred_extent',
            seed_sources=('native_activity_callback_pointer',), section_offset=relative)
        decoded = _decode_reachable(elf=elf, symbol=symbol, mappings=mappings.get(si, []),
            relocations=relocations.get(si, {}), address_relocations=address_relocations,
            address_names=names, capstone=capstone, arm_const=arm,
            executable_sections=_executable_sections(elf), symbol_by_address=known_names,
            architecture=_arm_architecture_contract(elf))
        decoded = _admit_reachable_with_deferred_unreachable(symbol=symbol, decoded=decoded, mappings=mappings.get(si, []))
        if decoded.error:
            raise InputError('SR_ACTIVITY_ENTRY: '+decoded.error)
        packet = _extract_function(elf=elf, module_id=module_id, symbol=symbol,
            mappings=mappings.get(si, []), relocations=relocations.get(si, {}),
            address_relocations=address_relocations, address_names=names,
            symbol_by_address=known_names, capstone=capstone, arm_const=arm,
            duplicate_symbol_names=set(), decoded=decoded).to_dict()
        proof = dict(method='native_activity_source_abi_pointer_stores_v1',
            source_symbol='ANativeActivity_onCreate', stores=proof_stores,
            address=address, mode='thumb' if symbol.thumb else 'arm')
        packet['extraction_evidence']['activity_callback_recovery'] = proof
        for region in packet['extraction_evidence']['regions']:
            if region['kind'] in ('code','data','padding'):
                low, hi = address+region['offset'], address+region['offset']+region['size']
                if any(low < old_hi and old_low < hi for old_low, old_hi, _ in owned):
                    raise InputError('SR_ACTIVITY_ENTRY: recovery overlaps old ownership')
                owned.append((low, hi, si))
        recovered.append(packet)
    return recovered, stores
