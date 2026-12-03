"""Caller-saved core register liveness under AAPCS.

``aapcs-core-register-liveness-v1``: AAPCS (5.1.1) lets a public callee
overwrite r0-r3 and r12. A conforming caller therefore never reads them after
a call before it writes them again, except for results. Only these five
registers are tracked; every other register is always live. The solver and
the interprocedural summaries are those of sr_guest_flags:

- a public call reads r0-r3 (arguments of unknown arity) and redefines all
  five; a computed destination reads all five (it can fault before entry);
- a direct call reads the callee's entry needs and redefines all five, and
  its continuation needs become the callee's return obligation;
- a return or public tail call reads r0-r3 (results up to 128 bits);
- unknown instructions read all five. A write counts only when it is an
  unconditional, definite write of the whole register.

A fault observes only the registers live at its PC.
"""
from __future__ import annotations

from .sr_decode import Mem, Reg, RegList, Shifted
from .sr_guest_flags import _FLAG_FREE, LivenessDomain

CONTRACT = 'aapcs-core-register-liveness-v1'
R0, R1, R2, R3, R12 = 1, 2, 4, 8, 16
ALL_CORE = 0x1F
ARGUMENTS = R0 | R1 | R2 | R3
_BITS = {0: R0, 1: R1, 2: R2, 3: R3, 12: R12}
NAMES = {'r0': R0, 'r1': R1, 'r2': R2, 'r3': R3, 'r12': R12}

# Operand 0 is the only register written.
_SINGLE = frozenset({
    'add', 'adc', 'sub', 'sbc', 'rsb', 'rsc', 'neg', 'and', 'eor', 'orr', 'orn', 'bic',
    'mov', 'mvn', 'lsl', 'lsr', 'asr', 'ror', 'rrx', 'mul', 'mla', 'mls', 'sdiv', 'udiv',
    'clz', 'rev', 'rev16', 'revsh', 'rbit', 'sxtb', 'sxth', 'uxtb', 'uxth', 'uxtb16',
    'sxtb16', 'sxtab', 'sxtah', 'uxtab', 'uxtah', 'ubfx', 'sbfx', 'movw', 'ldr', 'ldrb',
    'ldrh', 'ldrsb', 'ldrsh', 'ldrt', 'ldrbt', 'ldrex', 'ldrexb', 'ldrexh', 'mrs',
    'smlabb', 'smlabt', 'smlatb', 'smlatt', 'smulbb', 'smulbt', 'smultb', 'smultt',
    'smmla', 'smmls', 'smmul', 'strex', 'strexb', 'strexh', 'strexd'})
# Operand 0 is written but keeps some of its bits: it is read as well.
_MERGED = frozenset({'movt', 'bfi', 'bfc'})
# Operands 0 and 1 are written; accumulating forms read them too.
_PAIR = frozenset({'umull', 'smull', 'ldrd', 'ldrexd'})
_ACCUMULATING_PAIR = frozenset({'umlal', 'smlal', 'umaal'})
_LOAD_MULTIPLE = frozenset({'pop', 'ldm', 'ldmia', 'ldmda', 'ldmdb', 'ldmib'})
_KNOWN = (_FLAG_FREE | {'mrs', 'ldmia'} | _ACCUMULATING_PAIR) - {'svc'}


def _mask(numbers):
    value = 0
    for number in numbers:
        value |= _BITS.get(number, 0)
    return value


def _referenced(operand):
    if isinstance(operand, Reg):
        return (operand.n,)
    if isinstance(operand, Shifted):
        return (operand.reg,) + ((operand.amount_reg,) if operand.amount_reg is not None else ())
    if isinstance(operand, Mem):
        return (operand.base,) + ((operand.reg,) if operand.reg is not None else ())
    if isinstance(operand, RegList):
        return tuple(operand.regs)
    return ()


def core_register_effects(instruction):
    """Return (reads, writes) of r0-r3 and r12 for one instruction."""
    if instruction is None or instruction.unpredictable is not None:
        return ALL_CORE, 0
    mnemonic, operands = instruction.mnemonic, instruction.operands
    if mnemonic not in _KNOWN:
        return ALL_CORE, 0
    destinations, merged = (), ()
    if mnemonic in _SINGLE | _MERGED:
        if not operands or not isinstance(operands[0], Reg):
            return ALL_CORE, 0
        destinations = (operands[0].n,)
        merged = destinations if mnemonic in _MERGED else ()
    elif mnemonic in _PAIR | _ACCUMULATING_PAIR:
        if len(operands) < 2 or not all(isinstance(item, Reg) for item in operands[:2]):
            return ALL_CORE, 0
        destinations = (operands[0].n, operands[1].n)
        merged = destinations if mnemonic in _ACCUMULATING_PAIR else ()
    elif mnemonic in {'vmov', 'vmrs'}:
        # Core registers before a VFP operand are transfer destinations.
        leading = 0
        while leading < len(operands) and isinstance(operands[leading], Reg):
            leading += 1
        if 0 < leading < len(operands):
            destinations = tuple(operand.n for operand in operands[:leading])
    reads = 0
    written = list(destinations)
    for position, operand in enumerate(operands):
        if mnemonic in _LOAD_MULTIPLE and isinstance(operand, RegList):
            written.extend(operand.regs)
            continue
        if position < len(destinations):
            continue
        reads |= _mask(_referenced(operand))
        if isinstance(operand, Mem) and operand.wback:
            written.append(operand.base)
    if instruction.writeback and operands and isinstance(operands[0], Reg) and (
            mnemonic in _LOAD_MULTIPLE or mnemonic.startswith(('stm', 'vldm', 'vstm'))):
        written.append(operands[0].n)
    reads |= _mask(merged)
    return reads, (0 if instruction.conditional else _mask(written))


REGISTER_DOMAIN = LivenessDomain(core_register_effects, all=ALL_CORE,
                                 public_reads=ARGUMENTS, return_reads=ARGUMENTS)
