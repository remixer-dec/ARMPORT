"""Refresh legacy packet call facts from owned source bytes.

The packet/cache bytes remain immutable. Only a contiguous, unconditional
MOV LR,PC + supported LDR PC pair with an owned continuation establishes a
new call. Independent entries or direct incoming edges to the transfer reject
the proof, so a control join cannot silently inherit the adjacent LR producer.
"""
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, arm

from .extract_decode import (_a32_indirect_load_call_target,
                             _a32_mov_lr_pc_call_predecessor)
from .extract_models import _Entry
from .extract import _a32_immediate_control_target, _thumb_immediate_control_target


def bind_source_indirect_calls(functions):
    incoming = {rva for f in functions for rva, _, _ in f.entries}
    for f in functions:
        for pc in f.pcs:
            target = (_a32_immediate_control_target(pc.encoding, pc.rva)
                      if pc.isa == 'A32' else
                      _thumb_immediate_control_target(pc.encoding, pc.rva))
            if target is not None:
                incoming.add(target[0] & ~1)
    decoder = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    decoder.detail = True
    added = 0
    for f in functions:
        pcs = sorted(f.pcs, key=lambda p: p.rva)
        addresses = {p.rva for p in pcs if p.isa == 'A32' and p.size == 4}
        for i, pc in enumerate(pcs):
            if (i == 0 or pc.rva in f.indirect_call_idioms or pc.rva in incoming
                    or pc.rva + 4 not in addresses or pc.isa != 'A32'
                    or pcs[i-1].rva + 4 != pc.rva or pcs[i-1].isa != 'A32'
                    or pcs[i-1].encoding != bytes.fromhex('0fe0a0e1')):
                continue
            entries = []
            for p in pcs[max(0, i-2):i+1]:
                if p.isa != 'A32' or p.size != 4:
                    continue
                ins = next(decoder.disasm(p.encoding, p.rva), None)
                if ins is not None:
                    entries.append(_Entry(p.rva, p.size, 'instruction', 'arm', ins))
            if len(entries) < 2:
                continue
            target = _a32_indirect_load_call_target(instruction=entries[-1].instruction,
                entries=entries, function_start=f.start, arm_const=arm)
            predecessor = _a32_mov_lr_pc_call_predecessor(entries=entries,
                branch_address=pc.rva, arm_const=arm) if target is not None else None
            # A constant index producer must also dominate the link/transfer.
            index = target.get('target_index_producer_instruction_offset') if target else None
            if predecessor is not None and (index is None or predecessor not in incoming):
                f.indirect_call_idioms.add(pc.rva)
                added += 1
    return added


def reject_source_call_entry_joins(functions, packet_calls):
    """Recheck source-only proofs after callback entries have been published.

    Packet facts retain their independent extraction contract. New proofs may
    not cross a newly discovered entry at their link producer or transfer.
    """
    incoming = {rva for f in functions for rva, _, _ in f.entries}
    rejected = 0
    for f in functions:
        recovered = f.indirect_call_idioms - packet_calls[f.ordinal]
        joined = {rva for rva in recovered if rva in incoming or rva-4 in incoming}
        f.indirect_call_idioms.difference_update(joined)
        rejected += len(joined)
    return rejected
