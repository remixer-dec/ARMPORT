"""Recover bounded-table facts and emit exact local destination dispatch.

Fresh extraction and legacy SR loading share the same owned-source proof.
This pass creates local binding facts, never arbitrary dispatch entries.
"""
from collections.abc import Sequence
from functools import reduce
from math import gcd

import capstone
from capstone import arm

from .extract_instructions import _a32_immediate_control_target, _thumb_immediate_control_target
from .extract_idioms import recover_owned_a32_branch_veneer_tables
from .extract_models import _Entry


LINEAR_JUMP_TABLE_MAX_TARGETS = 8


def balanced_jump_dispatch(
    targets: Sequence[tuple[int, int]], *, prefix: str, failure: str,
    compact: bool = False,
) -> tuple[str, ...]:
    """Dispatch exact uint32 guest addresses without changing guest NZCV.

    Subtract zero-extended addresses at 64 bits so the sign correctly orders
    even addresses across bit 31. Conditional branches only cross adjacent
    instructions; distant subtrees and guest labels use full-range B.
    """
    ordered = sorted(set(targets))
    lines = ['mov w12, w16']

    def dense(low: int, high: int) -> bool:
        # Relative words are local to this function, with no dynamic pointer
        # relocation. Holes contain zero and retain exact target rejection.
        # Search subtrees independently, so sparse sets may contain dense islands.
        cohort = ordered[low:high]
        if not compact or len(cohort) < 8:
            return False
        if any(not 0 <= guest <= 0xffffffff for guest, _ in cohort):
            return False
        addresses = [guest for guest, _ in cohort]
        if len(set(addresses)) != len(addresses):
            return False
        spacing = reduce(gcd, (b-a for a, b in zip(addresses, addresses[1:])))
        stride = spacing & -spacing
        # At least the ISA bit must be checked; never mix ARM and Thumb keys.
        if stride < 2 or stride > 65536:
            return False
        shift = stride.bit_length()-1
        slots = (addresses[-1]-addresses[0]) // stride + 1
        if slots > 8192 or slots > 2*len(cohort):
            return False
        # Include every guard, table word and alignment in the size decision.
        # An ordinary tree emits >=6 instructions per target even at its leaves.
        if 4*(slots+18) >= 24*len(cohort):
            return False
        tag = f'{prefix}_dense_{low:x}_{high:x}'
        table, failed = tag+'_table', tag+'_failed'
        base = addresses[0]
        lines.extend((
            f'movz w17, #0x{base & 0xffff:x}',
            f'movk w17, #0x{base >> 16:x}, lsl #16',
            'sub x13, x12, x17',
            f'and x17, x13, #{stride-1}',
            f'cbnz x17, {failed}',
            f'lsr x13, x13, #{shift}',
            f'movz x17, #{slots}',
            'sub x17, x13, x17',
            f'tbz x17, #63, {failed}',
            f'adr x14, {table}',
            'ldrsw x17, [x14, x13, lsl #2]',
            f'cbz x17, {failed}',
            'add x17, x14, x17',
            'br x17',
            f'{failed}:', f'b {failure}',
            '.p2align 2', f'{table}:',
        ))
        destinations = {(guest-base)//stride: rva for guest, rva in cohort}
        lines.extend(f'.word .Lg_{destinations[index]:08x} - {table}'
                     if index in destinations else '.word 0' for index in range(slots))
        return True

    def emit(low: int, high: int) -> None:
        if low == high:
            lines.append(f'b {failure}')
            return
        if dense(low, high):
            return
        middle = (low + high) // 2
        guest, rva = ordered[middle]
        missed = f'{prefix}_miss_{middle:x}'
        lines.extend((
            f'movz w17, #0x{guest & 0xffff:x}',
            f'movk w17, #0x{guest >> 16:x}, lsl #16',
            'sub x13, x12, x17',
            f'cbnz x13, {missed}',
            f'b .Lg_{rva:08x}',
            f'{missed}:',
        ))
        if high - low == 1:
            lines.append(f'b {failure}')
            return
        lower, upper = f'{prefix}_lower_{middle:x}', f'{prefix}_upper_{middle:x}'
        lines.extend((f'tbnz x13, #63, {lower}', f'b {upper}', f'{lower}:'))
        emit(low, middle)
        lines.append(f'{upper}:')
        emit(middle + 1, high)

    emit(0, len(ordered))
    return tuple(lines)


def bind_source_jump_tables(functions):
    incoming = {rva for f in functions for rva, _, _ in f.entries}
    for f in functions:
        for pc in f.pcs:
            target = (_a32_immediate_control_target(pc.encoding, pc.rva)
                      if pc.isa == 'A32' else
                      _thumb_immediate_control_target(pc.encoding, pc.rva))
            if target is not None:
                incoming.add(target[0] & ~1)
    decoder = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    decoder.detail = True
    added = 0
    for f in functions:
        candidates = {p.rva for p in f.pcs if p.isa == 'A32' and p.size == 4
                      and int.from_bytes(p.encoding,'little') & 0xfffffff0 == 0x908ff100
                      and p.rva not in f.jump_tables}
        if not candidates:
            continue
        low = min(p.rva for p in f.pcs)
        high = max(p.rva+p.size for p in f.pcs)
        body = bytearray(high-low)
        entries = []
        for p in f.pcs:
            body[p.rva-low:p.rva-low+p.size] = p.encoding
            if p.isa != 'A32' or p.size != 4:
                continue
            # Decode only candidate dispatchers and their adjacent CMPs;
            # source bytes and ownership suffice for veneer target checks.
            ins = next(decoder.disasm(p.encoding,p.rva),None) if (
                p.rva in candidates or p.rva+4 in candidates) else None
            entries.append(_Entry(p.rva,p.size,'instruction','arm',ins))
        tables = recover_owned_a32_branch_veneer_tables(entries=entries,body=bytes(body),
            function_start=low,function_end=high,capstone=capstone,arm_const=arm,
            incoming_addresses=incoming)
        for table in tables:
            f.jump_tables[low+table['instruction_offset']] = tuple(table['targets'])
            added += 1
    return added
