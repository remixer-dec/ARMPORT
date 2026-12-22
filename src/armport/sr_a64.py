"""Typed A64 instructions for the passes that rewrite emitted assembly.

``parse`` turns one line into an opcode and typed operands, and ``make`` builds
a line back. Passes match fields, so a rule never depends on how an operand is
spelled. Register effects live here once: ``instruction_facts`` is the only
place that says what an opcode reads, writes, or may drop.

An operand or line this module does not know parses to ``Raw`` or an ``opaque``
instruction, which matches no rule and reads every register.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import re

from .sr_host_ir import numbered_registers, parse_line

_SCRATCH = frozenset({4, 5, 6, 7, 8, 11, 12, 13, 14})
ALL_HOST_REGISTERS = frozenset(range(64))
# x16/x17 can carry a batching guard or transfer operand between instructions.
_EXIT = ALL_HOST_REGISTERS - _SCRATCH - frozenset(range(48, 64))
PURE_GPR_OPS = frozenset('mov movz movn movk mvn add sub and orr eor bic orn eon '
    'lsl lsr asr ror lslv lsrv asrv rorv ubfx sbfx ubfiz sbfiz bfi bfxil extr clz rev rev16 rev32 '
    'rbit uxtb uxth sxtb sxth sxtw mul madd msub umull smull umaddl smaddl umsubl smsubl '
    'umulh smulh neg csel csinc csinv csneg cset csetm cinc cinv cneg'.split())
_DEST = PURE_GPR_OPS | frozenset('mrs adds subs ands bics adc adcs sbc sbcs lslv lsrv '
    'asrv rorv ldr ldrb ldrh ldrsb ldrsh ldrsw fmov fadd fsub fmul fnmul '
    'fdiv fabs fneg fsqrt fmadd fmsub fnmadd fnmsub fcvt fcvtzs fcvtzu '
    'fcvtas fcvtau scvtf ucvtf dup ins ld1 ld1r zip1 zip2 uzp1 uzp2 trn1 trn2 ext'.split())
_READ = frozenset('str strb strh st1 st2 st3 st4 msr cmp cmn tst fcmp fcmpe'.split())
_AVAILABLE_DEST = frozenset('ldur ldurb ldurh ldursb ldursh ldursw bfc'.split())
_AVAILABLE_READ = frozenset('stur sturb sturh'.split())
# Acquire/release word transfers that size rewrites emit after selection.
_ORDERED_DEST = frozenset('ldar ldarb ldarh'.split())
_ORDERED_READ = frozenset('stlr stlrb stlrh'.split())
# Flag-setting forms whose zero-register destination makes them cmp/cmn/tst.
_FLAG_SETTING = frozenset('adds subs ands bics'.split())
_BRANCH = frozenset({'b', 'cbz', 'cbnz', 'tbz', 'tbnz'})
# These read the destination they write.
MERGING_OPS = frozenset({'movk', 'bfi', 'bfxil', 'bfc', 'ins'})

SHIFTS = frozenset({'lsl', 'lsr', 'asr', 'ror'})
EXTENDS = frozenset({'uxtb', 'uxth', 'uxtw', 'uxtx', 'sxtb', 'sxth', 'sxtw', 'sxtx'})
INVERSE = dict(zip(('eq', 'ne', 'cs', 'cc', 'hs', 'lo', 'mi', 'pl',
                    'vs', 'vc', 'hi', 'ls', 'ge', 'lt', 'gt', 'le'),
                   ('ne', 'eq', 'cc', 'cs', 'lo', 'hs', 'pl', 'mi',
                    'vc', 'vs', 'ls', 'hi', 'lt', 'ge', 'le', 'gt')))
LANE_BYTES = {'b': 1, 'h': 2, 's': 4, 'd': 8}


@dataclass(frozen=True, slots=True)
class Reg:
    """A scalar register. The zero register is W/X 31; ``sp`` has its own kind."""
    kind: str
    number: int

    @property
    def text(self):
        if self.number == 31 and self.kind in 'wx':
            return self.kind + 'zr'
        return 'sp' if self.kind == 'sp' else f'{self.kind}{self.number}'

    @property
    def gpr(self):
        return self.kind in 'wx' and self.number != 31

    @property
    def zero(self):
        return self.kind in 'wx' and self.number == 31


@dataclass(frozen=True, slots=True)
class Imm:
    value: int
    text: str


@dataclass(frozen=True, slots=True)
class Shift:
    """A shift or extension modifier, such as ``lsl #2`` or ``uxtw``."""
    op: str
    amount: int | None
    text: str


@dataclass(frozen=True, slots=True)
class Vec:
    number: int
    arrangement: str

    @property
    def text(self):
        return f'v{self.number}.{self.arrangement}'


@dataclass(frozen=True, slots=True)
class Lane:
    number: int
    kind: str
    index: int

    @property
    def text(self):
        return f'v{self.number}.{self.kind}[{self.index}]'

    @property
    def valid(self):
        return self.index < 16 // LANE_BYTES[self.kind]


@dataclass(frozen=True, slots=True)
class ListLane:
    """The single-register structure operand ``{vN.k}[i]``."""
    number: int
    kind: str
    index: int

    @property
    def text(self):
        return f'{{v{self.number}.{self.kind}}}[{self.index}]'


@dataclass(frozen=True, slots=True)
class VecList:
    """Any other structure operand: whole registers (``4s``), or one lane of several (``s``)."""
    numbers: tuple
    arrangement: str
    index: int | None
    text: str


@dataclass(frozen=True, slots=True)
class Mem:
    """An address. ``offset`` is None, an Imm, an index Reg, or Raw."""
    base: Reg
    offset: object
    extend: Shift | None
    writeback: bool
    text: str

    @property
    def plain(self):
        """The access uses the base register's exact value."""
        return (not self.writeback and self.extend is None
                and (self.offset is None or type(self.offset) is Imm and self.offset.value == 0))


@dataclass(frozen=True, slots=True)
class Name:
    """A label, symbol, condition or system register."""
    text: str


@dataclass(frozen=True, slots=True)
class Raw:
    text: str


@dataclass(frozen=True, slots=True)
class Inst:
    """One line. ``text`` keeps its original spelling, including comments."""
    kind: str
    op: str
    args: tuple
    code: str
    text: str
    registers: frozenset

    @property
    def label(self):
        return self.code[:-1] if self.kind == 'label' else None


_REG = re.compile(r'(?:([wx])(30|[12][0-9]|[0-9])|([bhsdq])(3[01]|[12][0-9]|[0-9]))')
_SPECIAL = {'wzr': Reg('w', 31), 'xzr': Reg('x', 31), 'sp': Reg('sp', 31)}
_IMM = re.compile(r'#(-?(?:0x[0-9a-fA-F]+|[0-9]+))')
_SHIFT = re.compile(r'([a-z]+)(?: #([0-9]+))?')
_VEC = re.compile(r'v(3[01]|[12][0-9]|[0-9])\.([0-9]+[bhsdq])')
_LANE = re.compile(r'v(3[01]|[12][0-9]|[0-9])\.([bhsd])\[([0-9]+)\]')
_LIST_LANE = re.compile(r'\{v(3[01]|[12][0-9]|[0-9])\.([bhsd])\}\[([0-9]+)\]')
_LIST = re.compile(r'\{([^{}]*)\}(?:\[([0-9]+)\])?')
_LIST_ITEM = re.compile(r'v(3[01]|[12][0-9]|[0-9])\.([0-9]*[bhsdq])')
_NAME = re.compile(r'[.$A-Za-z_][.$A-Za-z_0-9]*')


def _parse_mem(text):
    writeback = text.endswith('!')
    body = text[:-1] if writeback else text
    if not body.endswith(']'):
        return Raw(text)
    parts = [part.strip() for part in body[1:-1].split(',')]
    base = _parse_operand(parts[0])
    if type(base) is not Reg or not (base.gpr or base.kind == 'sp') or len(parts) > 3:
        return Raw(text)
    offset = _parse_operand(parts[1]) if len(parts) > 1 else None
    extend = _parse_operand(parts[2]) if len(parts) > 2 else None
    if extend is not None and type(extend) is not Shift:
        return Raw(text)
    return Mem(base, offset, extend, writeback, text)


def _parse_list(match):
    numbers, arrangements = [], set()
    for item in match[1].split(','):
        ends = [_LIST_ITEM.fullmatch(end.strip()) for end in item.split('-')]
        if None in ends or len(ends) > 2:
            return Raw(match[0])
        arrangements.update(end[2] for end in ends)
        first, last = int(ends[0][1]), int(ends[-1][1])
        numbers += [(first + step) % 32 for step in range((last - first) % 32 + 1)]
    index = None if match[2] is None else int(match[2])
    # A lane index goes with an element kind, whole registers with a lane count.
    if len(arrangements) != 1 or (index is None) != min(arrangements)[0].isdigit():
        return Raw(match[0])
    return VecList(tuple(numbers), arrangements.pop(), index, match[0])


@lru_cache(maxsize=16384)
def _parse_operand(text):
    if match := _REG.fullmatch(text):
        return Reg(match[1], int(match[2])) if match[1] else Reg(match[3], int(match[4]))
    if text in _SPECIAL:
        return _SPECIAL[text]
    if text.startswith('['):
        return _parse_mem(text)
    if match := _IMM.fullmatch(text):
        return Imm(int(match[1], 0), text)
    if (match := _SHIFT.fullmatch(text)) and match[1] in SHIFTS | EXTENDS:
        return Shift(match[1], None if match[2] is None else int(match[2]), text)
    if match := _VEC.fullmatch(text):
        return Vec(int(match[1]), match[2])
    if match := _LANE.fullmatch(text):
        return Lane(int(match[1]), match[2], int(match[3]))
    if match := _LIST_LANE.fullmatch(text):
        return ListLane(int(match[1]), match[2], int(match[3]))
    if match := _LIST.fullmatch(text):
        return _parse_list(match)
    return Name(text) if _NAME.fullmatch(text) else Raw(text)


def instruction_code(line):
    return line.partition('//')[0].strip()


def host_registers(text):
    """GPRs as 0..31 and vector registers as 32..63, with width aliases merged."""
    return frozenset(number + (32 if kind in 'vsdqbh' else 0)
                     for kind, number in numbered_registers(text))


@lru_cache(maxsize=32768)
def parse(line):
    code = instruction_code(line)
    registers = host_registers(code)
    try:
        parsed = parse_line(code)
    except ValueError:
        return Inst('opaque', code.partition(' ')[0], (), code, line, registers)
    if parsed.kind != 'instruction':
        return Inst(parsed.kind, parsed.op, tuple(map(Raw, parsed.operands)), code, line, registers)
    # Admission only recognizes the emitted space-delimited spelling.
    if parsed.separator and not parsed.separator.startswith(' '):
        return Inst('opaque', parsed.op, (), code, line, registers)
    return Inst('instruction', parsed.op,
                tuple(_parse_operand(operand.strip()) for operand in parsed.operands),
                code, line, registers)


def make(op, *args):
    """Build an instruction in the emitter's canonical spelling."""
    return parse(f'{op} ' + ', '.join(arg if type(arg) is str else arg.text for arg in args))


_LOCAL_LABEL = re.compile(r'(?<![A-Za-z0-9_.$])\.L[A-Za-z0-9_.$]+')
_REGISTER_NAME = re.compile(r'(?<![A-Za-z0-9_.$])(?:[wx](?:30|[12][0-9]|[0-9])|[vbhsdq](?:3[01]|[12][0-9]|[0-9]))'
                            r'(?![A-Za-z0-9_])')


@lru_cache(maxsize=32768)
def local_labels(line):
    """Every ``.L`` label a line names, in order, including one it defines."""
    return tuple(_LOCAL_LABEL.findall(instruction_code(line)))


def rename_labels(line, names):
    return _LOCAL_LABEL.sub(lambda match: names.get(match[0], match[0]), line)


def substitute_registers(line, replace):
    """Rewrite each register name, in order, with ``replace(kind, number)``, not in comments."""
    code, marker, comment = line.partition('//')
    return _REGISTER_NAME.sub(lambda match: replace(match[0][0], int(match[0][1:])), code) + marker + comment


def vector_names(line):
    """(kind, number) of every V/Q/D/S register a line names, in order."""
    return [(kind, number) for kind, number in numbered_registers(instruction_code(line)) if kind in 'vqds']


def rename_registers(line, names):
    """Replace exact register names; ``x5`` does not cover ``w5``."""
    return substitute_registers(line, lambda kind, number: names.get(f'{kind}{number}', f'{kind}{number}'))


def unused_registers(candidates, *groups):
    """The candidate GPR numbers no line of any group names in either width."""
    used = frozenset().union(*(parse(line).registers for lines in groups for line in lines))
    return [register for register in candidates if register not in used]


def with_destination(line, register):
    inst = parse(line)
    return make(inst.op, register, *inst.args[1:]).text


def is_gpr(*args):
    return all(type(arg) is Reg and arg.gpr for arg in args)


def is_core(*args):
    """General registers or the zero register."""
    return all(type(arg) is Reg and arg.kind in 'wx' for arg in args)


def is_word(*args):
    return all(type(arg) is Reg and arg.kind == 'w' and arg.number != 31 for arg in args)


def is_wide(*args):
    return all(type(arg) is Reg and arg.kind == 'x' and arg.number != 31 for arg in args)


def same_width(*registers):
    return len({register.kind for register in registers}) == 1


def register_bits(register):
    return 32 if register.kind == 'w' else 64


def has_immediate(inst, at, value=None):
    """Whether operand ``at`` is the last one and an immediate (of ``value``)."""
    return (len(inst.args) == at + 1 and type(inst.args[at]) is Imm
            and (value is None or inst.args[at].value == value))


def is_dead_scratch(register, live):
    return register.number in _SCRATCH and register.number not in live


def is_dead_vector(number, live):
    return 16 <= number < 32 and number + 32 not in live


def lane_extract(inst):
    """Return (scalar, lane) for ``mov sN, vM.s[i]`` or its D form."""
    if inst.op == 'mov' and len(inst.args) == 2:
        scalar, lane = inst.args
        if type(scalar) is Reg and type(lane) is Lane and scalar.kind == lane.kind and lane.kind in 'sd':
            return scalar, lane
    return None


def lane_insert(inst):
    """Return (lane, scalar) for ``mov vN.s[i], vM.s[0]`` or its D form."""
    if inst.op == 'mov' and len(inst.args) == 2:
        lane, source = inst.args
        if (type(lane) is Lane and type(source) is Lane and lane.kind == source.kind
                and lane.kind in 'sd' and source.index == 0):
            return lane, Reg(source.kind, source.number)
    return None


def lane_copy(inst):
    """Return (destination lane, source lane) for a same-size lane copy."""
    if (inst.op in {'mov', 'ins'} and len(inst.args) == 2 and type(inst.args[0]) is Lane
            and type(inst.args[1]) is Lane and inst.args[0].kind == inst.args[1].kind):
        return inst.args
    return None


def flags_saved(inst):
    """The X register number of ``mrs xN, nzcv``, or None."""
    return (inst.args[0].number if inst.op == 'mrs' and len(inst.args) == 2
            and is_wide(inst.args[0]) and inst.args[1] == Name('nzcv') else None)


def flags_restored(inst):
    """The X register number of ``msr nzcv, xN``, or None."""
    return (inst.args[1].number if inst.op == 'msr' and len(inst.args) == 2
            and is_wide(inst.args[1]) and inst.args[0] == Name('nzcv') else None)


class PairRules:
    """Rewrite rules for two adjacent instructions, keyed by opcode and operand count."""

    def __init__(self):
        self._rules = []
        self._selected = {}

    def rule(self, first, first_counts, second, second_counts):
        def register(function):
            self._rules.append((frozenset(first.split()), first_counts,
                                frozenset(second.split()), second_counts, function))
            return function
        return register

    def select(self, first, second):
        """The rules that handle these two instructions, in registration order."""
        key = first.op, len(first.args), second.op, len(second.args)
        found = self._selected.get(key)
        if found is None:
            found = self._selected[key] = tuple(
                function for firsts, first_counts, seconds, second_counts, function in self._rules
                if key[0] in firsts and key[1] in first_counts and key[2] in seconds and key[3] in second_counts)
        return found


_OPAQUE = ALL_HOST_REGISTERS, frozenset(), False
_NO_EFFECT = frozenset(), frozenset(), False


@lru_cache(maxsize=32768)
def instruction_facts(line, *, available=False, ordered=False):
    """Return (uses, definitions, removable) in host_registers numbering.

    ``available`` admits richer facts for the post-selection availability pass.
    Letting them change established admission can make a formerly opaque run
    profitable and introduce unbudgeted cold copies.
    """
    inst = parse(line)
    if inst.kind == 'opaque':
        return _OPAQUE
    if inst.kind != 'instruction' or inst.op == 'nop':
        return _NO_EFFECT
    op, args = inst.op, inst.args
    if inst.code in {'brk #32800', 'brk #32802'}:
        # Architectural alignment faults observe guest homes, the fault
        # address, and the published lane descriptors. Other GPR temporaries
        # are not part of this trap ABI. Unknown traps remain fully opaque.
        return _EXIT | {12, 14, 17}, frozenset(), False
    # Address writeback needs its own old-base/new-base model. Keep such
    # unfamiliar loads AND stores conservative instead of losing a hidden
    # dependency. A vector lane index followed by a comma is not an address.
    if '!' in inst.code or any(arg.text.startswith('[') for arg in args[:-1]):
        return _OPAQUE
    if (op in _BRANCH or op.startswith('b.') or op in _READ
            or available and (op in _AVAILABLE_READ
                              or op in _FLAG_SETTING and args and type(args[0]) is Reg and args[0].zero)
            or ordered and op in _ORDERED_READ):
        return frozenset().union(*(host_registers(arg.text) for arg in args)), frozenset(), False
    if (op not in _DEST and not (available and op in _AVAILABLE_DEST)
            and not (ordered and op in _ORDERED_DEST)):
        return _OPAQUE
    definitions = host_registers(args[0].text) if args else frozenset()
    if len(definitions) != 1:
        return _OPAQUE
    uses = frozenset().union(*(host_registers(arg.text) for arg in args[1:]))
    if op in MERGING_OPS or '[' in args[0].text:
        uses |= definitions
    # Only pure GPR definitions may disappear: FP arithmetic can raise status,
    # and a load must still fault even when its scratch result is unused.
    # NZCV is a readable EL0 architectural value with no read side effect.
    # Other system-register reads (including FP status/control) stay in place.
    pure = op in PURE_GPR_OPS or (op == 'mrs' and [arg.text for arg in args[1:]] == ['nzcv'])
    return uses, definitions, pure and not any(r >= 32 for r in definitions)
