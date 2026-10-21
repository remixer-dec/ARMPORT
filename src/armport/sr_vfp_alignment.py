"""Elide VFP alignment checks only with an instruction-local proof.

Register-derived addresses, including SP and abstract call results, remain
checked. Region lowering may hoist those checks behind its exact cold path.
"""
from dataclasses import replace

from .sr_decode import Mem
from .sr_memory_alignment import memory_alignment_guard

VFP_ALIGNMENT_CONTRACT = 'source-fault-exact-v1'

def literal_vfp_alignment_proved(instruction, guest_pc):
    # A literal VLDR uses the word-aligned architectural PC plus a scaled
    # immediate. No inter-instruction or ABI alignment assumptions are valid
    # here: hooks and independent cold entries can change register values.
    if instruction is None or instruction.mnemonic != 'vldr':
        return False
    if (instruction.isa not in {'A32', 'T32'}
            or guest_pc % (4 if instruction.isa == 'A32' else 2)):
        return False
    operands = instruction.operands
    if (len(operands) != 2 or not isinstance(operands[1], Mem)
            or operands[1].base != 15 or operands[1].reg is not None
            or not operands[1].index or operands[1].wback
            or operands[1].imm is None or operands[1].imm % 4):
        return False
    return True


def relax_vfp_alignment(result, instruction, context):
    if not literal_vfp_alignment_proved(instruction, context.guest_pc):
        return result, False
    guard = memory_alignment_guard(4, context)
    lines = result.lines
    output, at, changed = [], 0, False
    while at < len(lines):
        if lines[at:at+len(guard)] == guard:
            at += len(guard)
            changed = True
        else:
            output.append(lines[at])
            at += 1
    return replace(result, lines=tuple(output)), changed
