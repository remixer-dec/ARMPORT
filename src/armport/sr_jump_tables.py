"""Recover omitted bounded-table facts without rewriting legacy packet bytes.

Fresh extraction and legacy SR loading share the same owned-source proof.
This pass creates local binding facts, never arbitrary dispatch entries.
"""
import capstone
from capstone import arm

from .extract import _a32_immediate_control_target, _thumb_immediate_control_target
from .extract_decode import recover_owned_a32_branch_veneer_tables
from .extract_models import _Entry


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
