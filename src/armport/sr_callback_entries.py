"""Prove A32 callback arguments within a straight-line basic block.

Only source bytes establish constants. Branch destinations, predication,
unknown register writes, and calls end or weaken a proof. Dynamic callbacks
remain unresolved; they are never guessed from executable-looking numbers.
"""
from __future__ import annotations

import multiprocessing

from capstone import CS_GRP_CALL, CS_GRP_JUMP
from capstone import arm

from .sr_address_taken_entries import (CAPSTONE_CORE, decode_a32, formed_pointers, names_a_function,
                                       pic_pointer_escapes)

# AAPCS core-register positions for callback-bearing C interfaces.
CALLBACK_ARGUMENTS = {
    'pthread_once': (1,), 'pthread_create': (2,),
    'pthread_key_create': (1,), 'qsort': (3,), 'bsearch': (4,),
    'signal': (1,), 'ALooper_addFd': (4,),
}


def callback_arguments(pcs, imports, read_word, *, instructions=None):
    """Return source-proved pointers; stack arguments are not admitted here."""
    decoded = decode_a32(pcs) if instructions is None else instructions
    # Only a direct call to one of these imports can produce a row.
    if not any(imports.get(ops[0].imm) in CALLBACK_ARGUMENTS
               for ins in decoded.values() if ins.group(CS_GRP_CALL)
               for ops in (ins.operands,) if ops and ops[0].type == arm.ARM_OP_IMM):
        return []
    leaders = {ops[0].imm & ~1 for ins in decoded.values()
               if ins.group(CS_GRP_JUMP) or ins.group(CS_GRP_CALL)
               for ops in (ins.operands,) if ops and ops[0].type == arm.ARM_OP_IMM}
    values, rows, previous = {}, [], None
    for address, ins in sorted(decoded.items()):
        if address != previous or address in leaders:
            values = {}
        previous = address + ins.size
        before = dict(values)
        ops = ins.operands
        def value(op):
            if op.type == arm.ARM_OP_IMM:
                return op.imm & 0xffffffff
            if op.type == arm.ARM_OP_REG and not op.shift.type:
                return address + 8 if op.reg == arm.ARM_REG_PC else before.get(op.reg)
            return None
        if ins.group(CS_GRP_CALL):
            if ins.cc in (arm.ARM_CC_AL, arm.ARM_CC_INVALID) and ops and ops[0].type == arm.ARM_OP_IMM:
                name = imports.get(ops[0].imm)
                for argument in CALLBACK_ARGUMENTS.get(name, ()):
                    if argument < 4:
                        pointer = before.get((arm.ARM_REG_R0, arm.ARM_REG_R1,
                                              arm.ARM_REG_R2, arm.ARM_REG_R3)[argument])
                        if type(pointer) is int and pointer not in (0, 1, 0xffffffff):
                            rows.append(dict(call_pc=address, import_name=name,
                                             argument=argument, pointer=pointer))
            for reg in (arm.ARM_REG_R0, arm.ARM_REG_R1, arm.ARM_REG_R2,
                        arm.ARM_REG_R3, arm.ARM_REG_R12, arm.ARM_REG_LR):
                values.pop(reg, None)
            continue
        if ins.group(CS_GRP_JUMP):
            values = {}
            continue
        _, writes = ins.regs_access()
        for reg in writes:
            values.pop(reg, None)
        if ins.cc not in (arm.ARM_CC_AL, arm.ARM_CC_INVALID):
            # Conditional POP/MOV/LDR into PC can bypass the remaining block
            # even when the decoder does not classify them as jumps.
            if arm.ARM_REG_PC in writes:
                values = {}
            continue
        result = None
        if ins.mnemonic in ('mov', 'movw') and len(ops) == 2:
            result = value(ops[1])
        elif ins.mnemonic == 'movt' and len(ops) == 2 and ops[0].reg in before:
            result = (before[ops[0].reg] & 0xffff) | ((value(ops[1]) & 0xffff) << 16)
        elif ins.mnemonic in ('add', 'sub') and len(ops) == 3:
            left, right = value(ops[1]), value(ops[2])
            if type(left) is int and type(right) is int:
                result = (left + right if ins.mnemonic == 'add' else left - right) & 0xffffffff
        elif ins.mnemonic == 'ldr' and len(ops) == 2 and not ins.writeback:
            mem = ops[1]
            if (mem.type == arm.ARM_OP_MEM and mem.mem.base == arm.ARM_REG_PC
                    and not mem.mem.index and not mem.shift.type):
                result = read_word(address + 8 + mem.mem.disp)
        if result is not None and ops and ops[0].type == arm.ARM_OP_REG:
            values[ops[0].reg] = result
        if arm.ARM_REG_PC in writes:
            values = {}
    return rows


_SCAN = None


def _scan_functions(bounds):
    """Return callback and escape rows for one slice of the bound functions."""
    functions, imports, read_word = _SCAN
    proofs, escapes, formed = [], [], {}
    for function in functions[slice(*bounds)]:
        instructions = decode_a32(function.pcs)
        proofs.extend(callback_arguments(function.pcs, imports, read_word,
                                         instructions=instructions))
        escapes.extend(pic_pointer_escapes(function.pcs, read_word,
                       getattr(function, 'indirect_call_idioms', ()), instructions=instructions))
        words = {pc.rva: int.from_bytes(pc.encoding, 'little') for pc in function.pcs if pc.isa == 'A32'}
        formed.update(formed_pointers(
            ((address, words[address], [CAPSTONE_CORE[r] for r in ins.regs_access()[1] if r in CAPSTONE_CORE])
             for address, ins in sorted(instructions.items())), read_word))
    return proofs, escapes, formed


def _scan_all(functions, imports, read_word, workers):
    """Scan every function, in order; forked workers inherit the inputs."""
    global _SCAN
    size = 64
    chunks = [(start, start + size) for start in range(0, len(functions), size)]
    _SCAN = (functions, imports, read_word)
    try:
        if workers == 1 or len(chunks) < 2:
            results = [_scan_functions(chunk) for chunk in chunks]
        else:
            with multiprocessing.get_context('fork').Pool(min(workers, len(chunks))) as pool:
                results = list(pool.imap(_scan_functions, chunks))
    finally:
        _SCAN = None
    return ([row for proofs, _, _ in results for row in proofs],
            [row for _, escapes, _ in results for row in escapes],
            {address: at for _, _, formed in results for address, at in formed.items()})


def bind_callback_entries(functions, imports, sections, *, executable_sections=None,
                          noncode_ranges=(), workers=1):
    """Add only unique, already owned instruction entries with matching ISA."""
    from .errors import InputError
    owners = {}
    for function in functions:
        for pc in function.pcs:
            owners.setdefault(pc.rva, []).append((function, pc))
    def read_word(address):
        for base, data in sections.values():
            offset = address - base
            if offset >= 0 and offset + 4 <= len(data) and not address % 4:
                return int.from_bytes(data[offset:offset+4], 'little')
        return None
    proofs, escapes, formed = _scan_all(functions, imports, read_word, workers)
    for row in proofs:
        pointer = row['pointer']
        address, mode = pointer & ~1, 'thumb' if pointer & 1 else 'arm'
        matches = owners.get(address, ())
        if len(matches) != 1:
            raise InputError('SR_CALLBACK_ENTRY: callback target has no unique instruction owner')
        owner, pc = matches[0]
        if (pc.isa == 'A32') != (mode == 'arm') or address % (4 if mode == 'arm' else 2):
            raise InputError('SR_CALLBACK_ENTRY: callback target ISA/alignment differs')
        if not any(rva == address and isa == mode for rva, isa, _ in owner.entries):
            owner.entries.append((address, mode, 'abi_callback_entry'))
    for row in escapes:
        pointer = row['pointer']
        address, mode = pointer & ~1, 'thumb' if pointer & 1 else 'arm'
        matches = owners.get(address, ())
        if not matches:
            # Legacy packets can omit a hidden callback and its branch stub.
            # Require source recovery and a fresh census; never silently add
            # instructions here or reinterpret an owned literal as code.
            if executable_sections is not None and mode == 'arm':
                from .sr_callback_recovery import a32_branch_target
                word = read_word(address)
                raw = b'' if word is None else word.to_bytes(4, 'little')
                if (a32_branch_target(raw, address) is not None
                        and any(si in executable_sections and base <= address
                                and address + 4 <= base + len(data)
                                for si, (base, data) in sections.items())
                        and not any(low < address + 4 and address < high
                                    for low, high in noncode_ranges)):
                    raise InputError('SR_CALLBACK_ENTRY: escaped executable branch lacks ownership; '
                                     'recover source callbacks and regenerate the census')
            # PIC data/string addresses are also stored and passed to calls.
            # They do not establish an executable entry.
            continue
        if len(matches) != 1:
            raise InputError('SR_CALLBACK_ENTRY: escaped code address has ambiguous ownership')
        owner, pc = matches[0]
        if (pc.isa == 'A32') != (mode == 'arm') or address % (4 if mode == 'arm' else 2):
            raise InputError('SR_CALLBACK_ENTRY: escaped code address ISA/alignment differs')
        if not any(rva == address and isa == mode for rva, isa, _ in owner.entries):
            owner.entries.append((address, mode, 'address_taken_entry'))
    proofs.extend(escapes)
    # Code that only a pointer reaches can lie inside the extent of the
    # function before it. Calling it still needs an entry of its own.
    for address in sorted(formed):
        matches = owners.get(address, ())
        if len(matches) != 1 or matches[0][1].isa != 'A32' or address % 4:
            continue
        owner = matches[0][0]
        if (names_a_function(read_word(address) or 0, read_word(address - 4) or 0)
                and not any(rva == address for rva, _, _ in owner.entries)):
            owner.entries.append((address, 'arm', 'address_taken_entry'))
    return proofs
