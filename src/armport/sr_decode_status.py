"""Partial semantic decoder for absence of an FPSCR transfer.

This does not admit execution of an unsupported instruction. In conditional
A32 space only coprocessor instruction classes with CP10/CP11 can transfer
VFP state to a core register. Integer, memory and branch classes, including
unpredictable members of those classes, cannot encode VMRS/VMSR. Unknown VFP,
unconditional and Thumb encodings remain unclassified here.
"""


def excludes_fp_status_access(isa, encoding, it_cond=None):
    if isa != 'A32' or len(encoding) != 4 or it_cond is not None:
        return False
    word = int.from_bytes(encoding, 'little')
    if word >> 28 == 15:
        return False
    major = (word >> 25) & 7
    return major <= 5 or ((word >> 8) & 15) not in {10, 11}
