"""Architectural memory-alignment checks shared by instruction templates."""

import re

from .sr_a64 import Name, Reg, has_immediate
from .sr_decode import Mem, decode
from .sr_template_core import TemplateContext

# Execution ABI marker, not a new unsupported-template trap or cache version.
# x12 holds the effective host address; the following word is the guest PC.
SR_MEMORY_ALIGNMENT_BRK = 0x8020
# The same trap without the guest-PC word: the handler takes the guest PC
# from the host map (``mapped-alignment-traps``). 0x8021 is the undefined trap.
SR_MAPPED_ALIGNMENT_BRK = 0x8022


def memory_alignment_guard(alignment: int, context: TemplateContext) -> tuple[str, ...]:
    if alignment not in (1, 2, 4, 8, 16, 32):
        raise ValueError("unsupported architectural alignment")
    if alignment == 1:
        return ()
    label = f".Lsr_alignment_ok_{context.instance_id:08x}_{context.guest_pc:08x}"
    return (f"and x17, x12, #{alignment - 1}", f"cbz x17, {label}",
            f"brk #{SR_MEMORY_ALIGNMENT_BRK}", f".word 0x{context.guest_pc:08x}", f"{label}:")


def structure_memory_alignment(encoding: bytes, isa: str, mnemonic: str) -> int:
    instruction = decode(isa, encoding)
    operands = [operand for operand in instruction.operands if isinstance(operand, Mem)]
    if instruction.mnemonic != mnemonic or len(operands) != 1:
        raise ValueError("structure-memory encoding differs")
    alignment = operands[0].align or 1
    if alignment not in (1, 2, 4, 8, 16, 32):
        raise ValueError("structure-memory alignment is invalid")
    return alignment


def legacy_two_lane_alignment(encoding: bytes, isa: str, mnemonic: str) -> int:
    """Classify the legacy A32 two-structure lane shape, without AD-1 admission.

    AD-1 deliberately excludes this shape; the legacy product supports it.
    This checks its complete size/index/alignment selector directly and does
    not change the decoder, translation admission, or the native reference.
    """
    if isa != "A32" or len(encoding) != 4 or mnemonic not in {"vld2", "vst2"}:
        raise ValueError("unsupported legacy lane shape")
    word = int.from_bytes(encoding, "little")
    if (word & 0xFF90_0000 != 0xF480_0000
            or bool(word & (1 << 21)) != (mnemonic == "vld2")
            or (word >> 8) & 3 != 1):
        raise ValueError("legacy lane encoding differs")
    size = (word >> 10) & 3
    first = (((word >> 22) & 1) << 4) | ((word >> 12) & 15)
    if size == 3 or first == 31 or (word >> 16) & 15 == 15:
        raise ValueError("invalid legacy lane operands")
    hint = (word >> 4) & ((1 << (size + 1)) - 1)
    if hint not in {0, 1}:
        raise ValueError("invalid legacy lane alignment selector")
    return (2 << size) if hint else 1


def word_alignment_check(insts, at=0):
    """(register number, label) of a complete word check of x12 at ``at``, or None.

    The check is ``and xT, x12, #3; cbz xT, L; brk; .word pc; L:`` with xT x16
    or x17. Whether another line names L is the caller's concern.
    """
    if at + 5 > len(insts) or insts[at].op != 'and' or insts[at + 1].op != 'cbz':
        return None
    mask, branch, trap, word, end = insts[at:at + 5]
    if (len(mask.args) != 3 or mask.args[0] not in {Reg('x', 16), Reg('x', 17)}
            or mask.args[1] != Reg('x', 12) or not has_immediate(mask, 2, 3)
            or end.kind != 'label' or branch.args != (mask.args[0], Name(end.label))
            or trap.code != f'brk #{SR_MEMORY_ALIGNMENT_BRK}' or not is_code_word(word)):
        return None
    return mask.args[0].number, end.label


def is_code_word(inst):
    return inst.op == '.word' and re.fullmatch(r'0x[0-9a-f]{8}', inst.args[0].text) is not None
