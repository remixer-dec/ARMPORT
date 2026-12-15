"""Guest VFP register layouts of an emitted library (SR_SIZE_WASTE_OPTIMIZERS #12).

``packed`` (every template): s(n) is lane n%4 of v(n/4), d(n) lane n%2 of
v(n/2), so d16-d31 live in v8-v15.

``scalar-lanes-v1`` gives s8-s15 a vector of their own. s8 and s12 stay in
lane 0 of v2 and v3; s9, s10, s11, s13, s14 and s15 move to lane 0 of v8-v13.
Lanes 1-3 of v2 and v3 and lanes 1-3 of v8-v13 hold no guest state, so a
scalar write may zero them. s0-s7 and s16-s31 keep their packed lanes, so
d0-d3 and the AAPCS callee-saved d8-d15 are unchanged and only d4-d7 split.
Guest d16-d31 have no storage: a library takes this layout only when no
emitted instruction names v8-v15.

``scalar_lanes`` rewrites one packed body. A recognised lane form maps to
the moved home. Any other instruction that names v2 or v3 runs unchanged
between a copy of the moved homes into their packed lanes and a copy of the
lanes it writes back out. Under that wrapper it sees exactly the packed
state, so the rewrite is exact for every non-branching instruction. A
reference to v8-v15, or a vector operand the parser cannot classify, raises
``VfpLayoutRefused`` and the library is emitted packed.

Metadata outside the code keeps its own coordinates. Lane descriptors in
x14/x17 name guest homes; materialization runs on the guest view after
``guest_view`` converts the host image. Re-entry recipes name host lanes;
``map_recipe`` moves them with the homes.
"""
from __future__ import annotations

import contextvars
from collections import deque
import re

from .errors import InputError
from .sr_host_ir import numbered_registers, parse_line
from .sr_instruction_optimizer import ALL_HOST_REGISTERS, instruction_facts, instruction_liveness

PACKED = 'packed'
SCALAR_LANES = 'scalar-lanes-v1'
LAYOUTS = frozenset({PACKED, SCALAR_LANES})
OPTION = 'vfp-scalar-lanes'
RULE = 'vfp-scalar-lane'
VERSION = 'vfp-scalar-lanes-v1'

# Guest s register -> host vector whose lane 0 holds it, for s8-s15.
STANDALONE = {8: 2, 9: 8, 10: 9, 11: 10, 12: 3, 13: 11, 14: 12, 15: 13}
# Packed (vector, lane) of a moved home -> its host vector.
MOVED = {(2, 1): 8, (2, 2): 9, (2, 3): 10, (3, 1): 11, (3, 2): 12, (3, 3): 13}
_SPLIT = frozenset({2, 3})
# Packed homes of guest d16-d31. Under scalar lanes v8-v13 are s9-s15.
_HIGH = frozenset(range(8, 16))
# Vectors whose only guest state is a home in lane 0.
WHOLE = frozenset(STANDALONE.values())
_SCRATCH = frozenset(range(16, 32))
VECTOR_BYTES = 256
# Guest q8-q15 (d16-d31) are not represented under scalar lanes.
UNREPRESENTED = (128, 256)


class VfpLayoutRefused(InputError):
    """The packed body cannot be expressed in the scalar-lanes layout."""

    def __init__(self, reason, line):
        # args stay (reason, line) so emission workers can pickle the refusal.
        super().__init__(reason, line)
        self.reason = reason
        self.line = line

    def __str__(self):
        return f'SR_VFP_LAYOUT_REFUSED: {self.reason}: {self.line}'


# sr_vfp_layout.h SR_VFP_LAYOUT_*: runtime image tables and the function runner.
_NATIVE_CODES = {PACKED: 0, SCALAR_LANES: 1}


def native_code(layout):
    return _NATIVE_CODES[require_layout(layout)]


def require_layout(layout):
    if layout not in LAYOUTS:
        raise InputError(f'SR_VFP_LAYOUT: unknown layout {layout!r}')
    return layout


def _position(vector, lane):
    """Host (vector, lane) of a packed 32-bit lane."""
    if vector in _SPLIT and lane:
        return MOVED[(vector, lane)], 0
    return vector, lane


# ---- host image <-> guest view --------------------------------------------

def guest_view(host, layout=SCALAR_LANES):
    """The packed guest q0-q15 image of a 256-byte host v0-v15 image.

    Unrepresented q8-q15 read as zero.
    """
    host = bytes(host)
    if len(host) != VECTOR_BYTES:
        raise InputError('SR_VFP_LAYOUT: vector image must contain 256 bytes')
    if require_layout(layout) == PACKED:
        return host
    view = bytearray(host)
    for (vector, lane), home in MOVED.items():
        view[16 * vector + 4 * lane:16 * vector + 4 * lane + 4] = host[16 * home:16 * home + 4]
    view[UNREPRESENTED[0]:UNREPRESENTED[1]] = bytes(UNREPRESENTED[1] - UNREPRESENTED[0])
    return bytes(view)


def host_image(view, layout=SCALAR_LANES):
    """The host v0-v15 image that holds a packed guest q0-q15 image."""
    view = bytes(view)
    if len(view) != VECTOR_BYTES:
        raise InputError('SR_VFP_LAYOUT: vector image must contain 256 bytes')
    if require_layout(layout) == PACKED:
        return view
    host = bytearray(view)
    for (vector, lane), home in MOVED.items():
        host[16 * home:16 * home + 4] = view[16 * vector + 4 * lane:16 * vector + 4 * lane + 4]
    return bytes(host)


def comparable_view(view, layout):
    """Clear what a layout does not represent, on either side of a comparison."""
    view = bytes(view)
    if require_layout(layout) == PACKED:
        return view
    return view[:UNREPRESENTED[0]] + bytes(UNREPRESENTED[1] - UNREPRESENTED[0])


# ---- operand classification ------------------------------------------------

_BYTES = {'b': 1, 'h': 2, 's': 4, 'd': 8, 'q': 16}
_ELEMENT = re.compile(r'v(\d+)\.([bhsd])\[(\d+)\]')
_ARRANGEMENT = re.compile(r'v(\d+)\.(\d+)([bhsd])')
_SCALAR = re.compile(r'([bhsdq])(\d+)')
_ITEM = re.compile(r'v(\d+)\.(\d*)([bhsdq])')
_LANE_LIST = re.compile(r'\{([^{}]*)\}\[(\d+)\]')
_LIST = re.compile(r'\{([^{}]*)\}')
_VECTOR_TOKEN = frozenset('vbhsdq')
# Destination-free forms: their first operand is read.
_NO_DESTINATION = frozenset(
    'str stur stp stnp st1 st2 st3 st4 fcmp fcmpe fccmp fccmpe cmp cmn tst prfm'.split())
# A whole-register destination these forms do not also read.
_WRITE_ONLY = frozenset(
    'ldr ldur ldp ldnp ld1 ld2 ld3 ld4 ld1r ld2r ld3r ld4r movi mvni fmov dup mov '
    'fadd fsub fmul fnmul fdiv fabs fneg fsqrt fmax fmin fmaxnm fminnm fcsel '
    'fmadd fmsub fnmadd fnmsub fcvt fcvtzs fcvtzu fcvtas fcvtau fcvtns fcvtnu fcvtms '
    'fcvtmu fcvtps fcvtpu scvtf ucvtf frinta frinti frintm frintn frintp frintx frintz '
    'zip1 zip2 uzp1 uzp2 trn1 trn2 ext'.split())
_PAIR_DESTINATION = frozenset({'ldp', 'ldnp'})
_CONTROL = frozenset('b bl blr br ret cbz cbnz tbz tbnz brk svc hvc smc eret'.split())


class _Ref:
    """One vector register named by an operand, as the packed lanes it covers."""
    __slots__ = ('vector', 'lanes', 'element', 'form')

    def __init__(self, vector, lanes, element, form):
        self.vector, self.lanes, self.element, self.form = vector, frozenset(lanes), element, form


def _element_lanes(kind, index):
    size = _BYTES[kind]
    first = index * size
    if first + size > 16:
        return None
    return range(first // 4, (first + size - 1) // 4 + 1)


def _width_lanes(bits):
    return range(2) if bits <= 64 else range(4)


def _list_items(text):
    """(vectors, (count, kind)) of a register list, or None."""
    expanded, arrangements = [], set()
    for item in (item.strip() for item in text.split(',')):
        first, dash, last = item.partition('-')
        low = _ITEM.fullmatch(first.strip())
        high = _ITEM.fullmatch(last.strip()) if dash else low
        if low is None or high is None:
            return None
        arrangements.update({low.group(2, 3), high.group(2, 3)})
        count = (int(high[1]) - int(low[1])) % 32 + 1
        expanded += [(int(low[1]) + step) % 32 for step in range(count)]
    if len(arrangements) != 1:
        return None
    return expanded, arrangements.pop()


def _operand_refs(operand):
    """Vector refs of one operand; None when a vector token is unclassified."""
    text = operand.strip()
    tokens = [(kind, number) for kind, number in numbered_registers(text) if kind in _VECTOR_TOKEN]
    if not tokens:
        return []
    if match := _ELEMENT.fullmatch(text):
        lanes = _element_lanes(match[2], int(match[3]))
        return None if lanes is None else [_Ref(int(match[1]), lanes, True, text)]
    if match := _ARRANGEMENT.fullmatch(text):
        bits = int(match[2]) * 8 * _BYTES[match[3]]
        if bits not in {64, 128}:
            return None
        return [_Ref(int(match[1]), _width_lanes(bits), False, text)]
    if match := _SCALAR.fullmatch(text):
        lanes = range(4) if match[1] == 'q' else range(2) if match[1] == 'd' else range(1)
        return [_Ref(int(match[2]), lanes, False, text)]
    if match := _LANE_LIST.fullmatch(text):
        parsed = _list_items(match[1])
        if parsed is None or parsed[1][0]:
            return None
        lanes = _element_lanes(parsed[1][1], int(match[2]))
        return None if lanes is None else [_Ref(vector, lanes, True, text) for vector in parsed[0]]
    if match := _LIST.fullmatch(text):
        parsed = _list_items(match[1])
        if parsed is None or not parsed[1][0]:
            return None
        bits = int(parsed[1][0]) * 8 * _BYTES[parsed[1][1]]
        if bits not in {64, 128}:
            return None
        return [_Ref(vector, _width_lanes(bits), False, text) for vector in parsed[0]]
    return None


def _analysis(code):
    """(op, operands, refs per operand, destination operand indexes) or a refusal."""
    try:
        parsed = parse_line(code)
    except ValueError:
        named = {number for kind, number in numbered_registers(code) if kind in _VECTOR_TOKEN}
        if named & (_SPLIT | _HIGH):
            raise VfpLayoutRefused('unparsed line', code) from None
        return None
    if parsed.kind == 'directive':
        # Raw encodings may name any register.
        if parsed.op == '.inst':
            raise VfpLayoutRefused('raw instruction word', code)
        return None
    if parsed.kind != 'instruction':
        return None
    refs = [_operand_refs(operand) for operand in parsed.operands]
    if any(item is None for item in refs):
        named = {number for operand in parsed.operands
                 for kind, number in numbered_registers(operand) if kind in _VECTOR_TOKEN}
        if named & (_SPLIT | _HIGH):
            raise VfpLayoutRefused('unclassified vector operand', code)
        return None
    if any(ref.vector in _HIGH for group in refs for ref in group):
        raise VfpLayoutRefused('guest d16-d31', code)
    if not any(ref.vector in _SPLIT for group in refs for ref in group):
        return None
    op = parsed.op
    if op in _CONTROL or op.startswith('b.'):
        raise VfpLayoutRefused('control instruction names a guest vector', code)
    first_vector = bool(refs) and bool(refs[0])
    if op in _NO_DESTINATION or not first_vector:
        destinations = ()
    elif op in _PAIR_DESTINATION:
        destinations = (0, 1)
    else:
        destinations = (0,)
    return op, parsed.operands, refs, destinations


# ---- one-line rewrite --------------------------------------------------------

_LANE_MOVE = re.compile(r'mov (?:s(\d+)|v(\d+)\.s\[([0-3])\]), v(\d+)\.s\[([0-3])\]')
_LANE_ACCESS = re.compile(r'(ld1|st1) \{v(\d+)\.s\}\[([0-3])\], (\[x(?:\d+)\])')
_TO_GPR = re.compile(r'(mov|umov) (w(?:\d+)), v(\d+)\.s\[([0-3])\]')
_FROM_GPR = re.compile(r'(mov|ins) v(\d+)\.s\[([0-3])\], (w(?:\d+)|wzr)')
_HALF_TO_SCRATCH = re.compile(r'mov d(\d+), v([23])\.d\[([01])\]')
_SCRATCH_TO_HALF = re.compile(r'mov v([23])\.d\[([01])\], v(\d+)\.d\[0\]')
_HALF_ACCESS = re.compile(r'(ld1|st1) \{v([23])\.d\}\[([01])\], (\[x(?:\d+)\])')


def _half_homes(vector, half):
    """The two single-lane homes of a split D view, as (vector, lane) pairs."""
    return _position(vector, 2 * half), _position(vector, 2 * half + 1)


def _native_half(code):
    """Lines that move a split D view between its two homes and scratch, or None.

    The low homes of v2 and v3 sit in lane 0 and lanes 1-3 of v2/v3 hold no
    guest value, so a whole write of v2 or v3 by LDP is free. Scratch reads
    zip both homes into one D; each 32-bit half stays single-copy atomic in
    memory, as in the guest's VLDR/VSTR doubleword.
    """
    if match := _HALF_TO_SCRATCH.fullmatch(code):
        scratch = int(match[1])
        if scratch not in _SCRATCH:
            return None
        (low, _), (high, _) = _half_homes(int(match[2]), int(match[3]))
        return (f'zip1 v{scratch}.2s, v{low}.2s, v{high}.2s',)
    if match := _SCRATCH_TO_HALF.fullmatch(code):
        scratch = int(match[3])
        if scratch not in _SCRATCH:
            return None
        (low, low_lane), (high, high_lane) = _half_homes(int(match[1]), int(match[2]))
        return (f'mov v{low}.s[{low_lane}], v{scratch}.s[0]',
                f'mov v{high}.s[{high_lane}], v{scratch}.s[1]')
    if match := _HALF_ACCESS.fullmatch(code):
        (low, _), (high, _) = _half_homes(int(match[2]), int(match[3]))
        return (f"{'ldp' if match[1] == 'ld1' else 'stp'} s{low}, s{high}, {match[4]}",)
    return None


def _native(code):
    """The scalar-lanes lines of a recognised lane instruction, or None."""
    if (half := _native_half(code)) is not None:
        return half
    single = _native_lane(code)
    return None if single is None else (single,)


def _native_lane(code):
    """The one-line scalar-lanes form of a recognised lane instruction, or None."""
    if match := _LANE_MOVE.fullmatch(code):
        scalar, vector, lane, source, source_lane = match.groups()
        if scalar is not None and int(scalar) in _SPLIT:
            return None
        to, at = _position(int(source), int(source_lane))
        if scalar is not None:
            return f'mov s{scalar}, v{to}.s[{at}]'
        into, into_lane = _position(int(vector), int(lane))
        return f'mov v{into}.s[{into_lane}], v{to}.s[{at}]'
    if match := _LANE_ACCESS.fullmatch(code):
        vector, lane = _position(int(match[2]), int(match[3]))
        return f'{match[1]} {{v{vector}.s}}[{lane}], {match[4]}'
    if match := _TO_GPR.fullmatch(code):
        vector, lane = _position(int(match[3]), int(match[4]))
        return f'{match[1]} {match[2]}, v{vector}.s[{lane}]'
    if match := _FROM_GPR.fullmatch(code):
        vector, lane = _position(int(match[2]), int(match[3]))
        return f'{match[1]} v{vector}.s[{lane}], {match[4]}'
    return None


def _unchanged(analysis):
    """Every split-vector ref is lane 0 only and no write reaches lanes 1-3."""
    _op, _operands, refs, destinations = analysis
    for index, group in enumerate(refs):
        for ref in group:
            if ref.vector not in _SPLIT:
                continue
            if ref.lanes != {0}:
                return False
            if index in destinations and not ref.element:
                # A scalar write zeroes lanes 1-3: packed s9-s11 or s13-s15.
                return False
    return True


def _wrapped(code, analysis):
    """Run ``code`` on the packed lanes: copy moved homes in, written lanes out."""
    op, _operands, refs, destinations = analysis
    reads, writes = {}, {}
    for index, group in enumerate(refs):
        for ref in group:
            if ref.vector not in _SPLIT:
                continue
            moved = ref.lanes - {0}
            if index in destinations:
                if ref.element:
                    writes.setdefault(ref.vector, set()).update(moved)
                    continue
                # A whole-register write sets or zeroes every lane.
                writes.setdefault(ref.vector, set()).update({1, 2, 3})
                if op in _WRITE_ONLY:
                    continue
            reads.setdefault(ref.vector, set()).update(moved)
    before = [f'mov v{vector}.s[{lane}], v{MOVED[(vector, lane)]}.s[0]'
              for vector in sorted(reads) for lane in sorted(reads[vector])]
    after = [f'mov v{MOVED[(vector, lane)]}.s[0], v{vector}.s[{lane}]'
             for vector in sorted(writes) for lane in sorted(writes[vector])]
    return (*before, code, *after)


def classify(line):
    """'unchanged', 'native' (one line), 'expanded' (several native lines)
    or 'wrapped'; raises VfpLayoutRefused."""
    code = line.partition('//')[0].strip()
    if not code or code.endswith(':'):
        return 'unchanged'
    analysis = _analysis(code)
    if analysis is None or _unchanged(analysis):
        return 'unchanged'
    native = _native(code)
    if native is None:
        return 'wrapped'
    return 'native' if len(native) == 1 else 'expanded'


def map_line(line):
    """The scalar-lanes lines of one packed line."""
    code = line.partition('//')[0].strip()
    if not code or code.endswith(':'):
        return (line,)
    analysis = _analysis(code)
    if analysis is None or _unchanged(analysis):
        return (line,)
    native = _native(code)
    if native is not None:
        return native
    return _wrapped(code, analysis)


def map_lines(lines):
    """(lines, changed) of a packed body in the scalar-lanes layout, no folds."""
    output, changed = [], False
    for line in lines:
        mapped = map_line(line)
        changed |= mapped != (line,)
        output.extend(mapped)
    return tuple(output), changed


# ---- folds on the standalone homes -----------------------------------------

_EXTRACT = re.compile(r'mov s(\d+), v(\d+)\.s\[0\]')
_INSERT = re.compile(r'mov v(\d+)\.s\[0\], v(\d+)\.s\[0\]')


def _code(line):
    return line.partition('//')[0].strip()


def _source_substitution(code, scratch, home):
    """``code`` reading home lane 0 instead of scratch lane 0, or None.

    Only exact 32-bit lane-0 reads in source operands are replaced.
    """
    try:
        parsed = parse_line(code)
    except ValueError:
        return None
    if parsed.kind != 'instruction' or parsed.op in _CONTROL or parsed.op.startswith('b.'):
        return None
    operands = list(parsed.operands)
    destination = 0 if parsed.op not in _NO_DESTINATION and operands else None
    replaced = False
    for index, operand in enumerate(operands):
        text = operand.strip()
        names = [number for kind, number in numbered_registers(text) if kind in _VECTOR_TOKEN]
        if scratch not in names:
            continue
        if index == destination:
            return None
        if text == f's{scratch}':
            operands[index] = operand.replace(text, f's{home}')
        elif text == f'v{scratch}.s[0]':
            operands[index] = operand.replace(text, f'v{home}.s[0]')
        else:
            return None
        replaced = True
    if not replaced:
        return None
    return parsed.op + parsed.separator + ','.join(operands)


def _forward_extract(lines, live, facts):
    """Drop one ``mov sT, vH.s[0]`` whose uses can read the home itself."""
    for at, line in enumerate(lines):
        match = _EXTRACT.fullmatch(_code(line))
        if match is None:
            continue
        scratch, home = int(match[1]), int(match[2])
        if scratch not in _SCRATCH or home >= 16:
            continue
        uses, rewritten, redefined = [], {}, False
        for index in range(at + 1, len(lines)):
            code = _code(lines[index])
            if not code or code.endswith(':') or code.startswith('.'):
                break
            op = code.partition(' ')[0]
            if op in _CONTROL or op.startswith('b.'):
                break
            reads, definitions, _ = facts[index]
            if reads == set(ALL_HOST_REGISTERS) and not definitions:
                break
            if 32 + scratch in reads:
                substituted = _source_substitution(code, scratch, home)
                if substituted is None:
                    # Liveness below keeps the extract.
                    uses.append(index)
                    break
                uses.append(index)
                rewritten[index] = substituted
            if 32 + scratch in definitions:
                # Only a scalar write replaces all of the old value.
                parsed = parse_line(code)
                redefined = bool(parsed.operands) and parsed.operands[0].strip() == f's{scratch}'
                break
            if 32 + home in definitions:
                break
        if not rewritten or len(rewritten) != len(uses):
            continue
        # The old scratch value must be dead after its last read.
        if not redefined and 32 + scratch in live[uses[-1]]:
            continue
        output = list(lines)
        for index, code in rewritten.items():
            output[index] = code
        del output[at]
        return tuple(output)
    return None


def _direct_write(lines, live):
    """Write a scalar result straight into a whole-vector home."""
    for at in range(1, len(lines)):
        match = _INSERT.fullmatch(_code(lines[at]))
        if match is None:
            continue
        home, scratch = int(match[1]), int(match[2])
        if home not in WHOLE or scratch not in _SCRATCH or 32 + scratch in live[at]:
            continue
        code = _code(lines[at - 1])
        if code == f'movi d{scratch}, #0':
            # Lanes 1-3 of a whole home hold no guest value.
            output = list(lines)
            output[at - 1] = f'movi d{home}, #0'
            del output[at]
            return tuple(output)
        try:
            parsed = parse_line(code)
        except ValueError:
            continue
        if (parsed.kind != 'instruction' or not parsed.operands
                or parsed.op in _NO_DESTINATION | _PAIR_DESTINATION | _CONTROL
                or parsed.op.startswith(('b.', 'ld1', 'ld2', 'ld3', 'ld4', 'st'))
                or parsed.operands[0].strip() != f's{scratch}'):
            continue
        rest = ','.join(parsed.operands[1:])
        output = list(lines)
        output[at - 1] = f'{parsed.op}{parsed.separator}s{home},{rest}'
        del output[at]
        return tuple(output)
    return None


_SCRATCH_COPY = re.compile(r'mov s(\d+), v\d+\.s\[[0-3]\]|fmov s(\d+), s\d+'
                           r'|mov v(\d+)\.s\[[0-3]\], v\d+\.s\[[0-3]\]')


def _dead_copy(lines, live):
    """Drop one lane copy into a scratch register nothing reads afterwards."""
    for at, line in enumerate(lines):
        match = _SCRATCH_COPY.fullmatch(_code(line))
        if match is None:
            continue
        target = int(match[1] or match[2] or match[3])
        if target in _SCRATCH and 32 + target not in live[at]:
            return (*lines[:at], *lines[at + 1:])
    return None


def fold_homes(lines, *, independent=True, live_out=None, label_live=None):
    """(lines, changed): read and write standalone homes without scratch copies.

    ``live_out`` and ``label_live`` (instruction_liveness) replace the
    ``independent`` assumption for bodies whose scratch values cross PCs.
    """
    if live_out is None:
        live_out = frozenset() if independent else ALL_HOST_REGISTERS
    output, changed = tuple(lines), False
    while True:
        live, facts = instruction_liveness(output, live_out=live_out, ordered=True,
                                           label_live=label_live)
        folded = _forward_extract(output, live, facts)
        if folded is None:
            folded = _direct_write(output, live)
        if folded is None:
            folded = _dead_copy(output, live)
        if folded is None:
            return output, changed
        output, changed = folded, True


def scalar_lanes(lines, *, optimize=True, independent=True):
    """(lines, changed) of one packed body in the scalar-lanes layout."""
    mapped, changed = map_lines(lines)
    if not optimize:
        return mapped, changed
    folded, refolded = fold_homes(mapped, independent=independent)
    return folded, changed or refolded


# ---- copies between scratch and whole homes across a function's hot text ---

_LOCAL_LABEL = re.compile(r'(?<![\w.$])(\.L\w+)')
_DIRECT_BRANCH = frozenset({'b', 'cbz', 'cbnz', 'tbz', 'tbnz'})
FATAL_ALIGNMENT_TRAPS = frozenset({'brk #32800', 'brk #32802'})
SCRATCH_VECTOR_REGISTERS = frozenset(32 + register for register in _SCRATCH)
_VECTOR_REGISTERS = frozenset(range(32, 64))
_VECTOR_OPAQUE = frozenset({'bl', 'blr', 'br', 'brk', 'svc', 'hvc', 'smc', 'udf', 'hlt'})
PRIVATE_TRAP = 'brk #0'


def vector_precise_facts(line, facts):
    """Narrow opaque facts to the vectors a line names (instruction_liveness refine).

    Calls, traps and register lists keep every vector; a return reads all but
    scratch; ``PRIVATE_TRAP`` marks a fatal trap after a descriptor-free body.
    """
    uses, definitions, removable = facts
    if uses != set(ALL_HOST_REGISTERS) or definitions:
        return facts
    code = _code(line)
    op = code.partition(' ')[0]
    if code == PRIVATE_TRAP or op == 'ret':
        return set(ALL_HOST_REGISTERS - SCRATCH_VECTOR_REGISTERS), set(), False
    if not code or code.endswith(':') or code.startswith('.') or op in _VECTOR_OPAQUE or '{' in code:
        return facts
    named = {32 + number for kind, number in numbered_registers(code) if kind in _VECTOR_TOKEN}
    return set(ALL_HOST_REGISTERS - _VECTOR_REGISTERS) | named, set(), False
_NO_FALLTHROUGH = frozenset({'b', 'br', 'ret', 'brk', 'udf', 'hlt', 'eret'})
_OPAQUE = frozenset({'bl', 'blr', 'svc', 'hvc', 'smc'})
_LANE_TO_SCALAR = re.compile(r'mov s(\d+), v(\d+)\.s\[0\]')
_LANE_TO_LANE = re.compile(r'mov v(\d+)\.s\[0\], v(\d+)\.s\[0\]')
_SCALAR_COPY = re.compile(r'fmov s(\d+), s(\d+)')


def _is_branch(op):
    return op in _DIRECT_BRANCH or op.startswith('b.')


def closed_labels(text, outside, entries):
    """Labels of ``text`` reached only by its own direct branches and fall-through.

    A label named anywhere in ``outside``, named by anything but a direct
    branch, listed in ``entries``, or not file-local, may be entered with
    unknown register contents.
    """
    defined = {_code(line)[:-1] for line in text if _code(line).endswith(':')}
    closed = {name for name in defined if name.startswith('.L') and name not in entries}
    for line in outside:
        closed.difference_update(_LOCAL_LABEL.findall(_code(line)))
    for line in text:
        code = _code(line)
        if code.endswith(':'):
            continue
        names = _LOCAL_LABEL.findall(code)
        if names and not (_is_branch(code.partition(' ')[0])
                          and names == [code.rsplit(' ', 1)[-1]]):
            closed.difference_update(names)
    return frozenset(closed)


def _home_copy(code):
    """(scratch, home, into_home) when ``code`` makes their lane-0 values equal."""
    match = (_LANE_TO_SCALAR.fullmatch(code) or _LANE_TO_LANE.fullmatch(code)
             or _SCALAR_COPY.fullmatch(code))
    if match is None:
        return None
    destination, source = int(match[1]), int(match[2])
    if destination in _SCRATCH and source in WHOLE:
        return (destination, source, False)
    if destination in WHOLE and source in _SCRATCH:
        return (source, destination, True)
    return None


def _copy_transfer(code, state):
    if not code or code.endswith(':'):
        return state
    uses, definitions, _ = instruction_facts(code, ordered=True)
    if code.partition(' ')[0] in _OPAQUE or (uses == set(ALL_HOST_REGISTERS) and not definitions):
        return frozenset()
    killed = {register - 32 for register in definitions if register >= 32}
    output = {pair for pair in state if pair[0] not in killed and pair[1] not in killed}
    copy = _home_copy(code)
    if copy is not None:
        output.add(copy[:2])
    return frozenset(output)


def available_home_copies(text, closed):
    """Per line, the (scratch, home) pairs with equal lane-0 values on entry.

    None marks an unreachable line. Unclosed labels start empty.
    """
    codes = [_code(line) for line in text]
    defined = {code[:-1]: at for at, code in enumerate(codes) if code.endswith(':')}
    successors = []
    for at, code in enumerate(codes):
        following = [at + 1] if at + 1 < len(codes) else []
        op = code.partition(' ')[0]
        if not code or code.endswith(':'):
            successors.append(following)
        elif code.startswith('.'):
            successors.append([])
        elif _is_branch(op):
            target = defined.get(code.rsplit(' ', 1)[-1])
            edges = [] if op == 'b' else following
            successors.append([*edges, *([target] if target is not None else [])])
        else:
            successors.append([] if op in _NO_FALLTHROUGH else following)
    predecessors = [[] for _ in codes]
    for at, edges in enumerate(successors):
        for edge in edges:
            predecessors[edge].append(at)
    entry, output = [None] * len(codes), [None] * len(codes)
    work, queued = deque(range(len(codes))), set(range(len(codes)))
    while work:
        at = work.popleft()
        queued.discard(at)
        code = codes[at]
        if at == 0 or (code.endswith(':') and code[:-1] not in closed):
            state = frozenset()
        else:
            known = [output[p] for p in predecessors[at] if output[p] is not None]
            state = frozenset.intersection(*known) if known else None
        entry[at] = state
        result = None if state is None else _copy_transfer(code, state)
        if result != output[at]:
            output[at] = result
            for edge in successors[at]:
                if edge not in queued:
                    queued.add(edge)
                    work.append(edge)
    return entry


def propagate_home_copies(text, editable, closed):
    """Read whole homes for scratch values they still equal; None drops a line.

    Only lines in ``editable`` change. Reads move from scratch to the home;
    copies into a home that already holds the value disappear.
    """
    state = available_home_copies(text, closed)
    output = list(text)
    for at in sorted(editable):
        pairs = state[at]
        if not pairs:
            continue
        code = _code(text[at])
        copy = _home_copy(code)
        if copy is not None and copy[2] and copy[:2] in pairs:
            output[at] = None
            continue
        for scratch, home in sorted(pairs):
            if 32 + scratch in instruction_facts(code, ordered=True)[0]:
                code = _source_substitution(code, scratch, home) or code
        if code != _code(text[at]):
            output[at] = code
    return output


# Region rules whose scratch lanes hold guest values the trap handler reads
# through published lane descriptors (sr_fp_status.h). Liveness cannot see
# those reads, so their members keep the mapped form.
_DESCRIPTOR_RULES = frozenset({'atomic-simd-dag', 'native-simd-expression',
                               'reentrant-low-lanes'})
_DESCRIPTOR_WRITE = re.compile(r'(?:movz|movn|movk) x1[47], |ldr x1[47], \[x16, :lo12:')


def descriptor_free(record, lines):
    """Whether no lane descriptor can name scratch values during this body.

    Its alignment traps then observe only what instruction_facts lists.
    """
    region = record.get('engine_region') or {}
    rules = set(record.get('engine_lowering', {}).get('rules', ()))
    if 'observation_offset' in region or rules & _DESCRIPTOR_RULES:
        return False
    if region and 'source-ordered-low-lanes' in rules and 'write-through-fp-registers' not in rules:
        return False
    return not any(_DESCRIPTOR_WRITE.match(_code(line)) for line in lines)


def region_member_foldable(record, lines):
    """Whether a hot region member may fold with region-wide liveness.

    Only write-through value templates qualify: their homes are current at
    every source PC. Re-entry members keep the bodies their recipes name.
    """
    return ('engine_region' in record and record.get('transfer') == 'template'
            and 'engine_reentry' not in record and descriptor_free(record, lines))


def fold_region_members(bodies, records, pcs, *, entries, outside):
    """(bodies, changed indexes): eligible hot region members fold together.

    ``bodies`` are a function's hot PC bodies in the scalar-lanes layout, in
    text order, with their map ``records``; ``pcs`` holds (rva, size) pairs.
    Region members carry scratch values into later PCs. Their reads move to
    whole homes that still hold the same value on every path through the
    hot text, and their copies fold with that text's liveness. Labels that
    ``entries`` (dispatch) or ``outside`` lines can reach start with no facts
    and keep every register live.
    """
    final = [list(body) for body in bodies]
    members = [index for index, (body, record) in enumerate(zip(final, records))
               if region_member_foldable(record, body)]
    if not members:
        return final, []
    free = [descriptor_free(record, body) for body, record in zip(final, records)]

    def hot_text():
        text, spans = [], []
        for index, ((rva, size), body) in enumerate(zip(pcs, final)):
            text.append(f'.Lg_{rva:08x}:')
            spans.append((len(text), len(text) + len(body)))
            text += body
            text.append(f'.Lge_{rva:08x}:')
            following = pcs[index + 1][0] if index + 1 < len(pcs) else None
            if following != rva + size:
                # The fall-off trap stub is fatal.
                text.append(PRIVATE_TRAP if free[index] else 'brk #1')
        return text, spans

    # Dispatch entries and patch islands (every PC without a cold region
    # copy) can enter a PC's hot label.
    entry_labels = {f'.Lg_{rva:08x}' for (rva, _size), record in zip(pcs, records)
                    if rva in entries
                    or not {'cold_symbol', 'cold_offset'} & set(record.get('engine_region') or ())}
    text, spans = hot_text()
    closed = closed_labels(text, outside, entry_labels)
    editable = {at for index in members for at in range(*spans[index])}
    propagated = propagate_home_copies(text, editable, closed)
    before = [list(body) for body in final]
    for index in members:
        final[index] = [line for line in propagated[slice(*spans[index])] if line is not None]
    text, spans = hot_text()
    # Alignment traps are fatal. Without lane descriptors they observe only
    # guest homes and the fault address (instruction_facts).
    traps = frozenset([*(at for index in range(len(final)) if free[index]
                         for at in range(*spans[index])
                         if _code(text[at]) in FATAL_ALIGNMENT_TRAPS),
                       *(at for at, line in enumerate(text) if line == PRIVATE_TRAP)])
    # Scratch values are private to this hot text: cold copies, trap stubs,
    # callers and callees never read them. Lane descriptors are the
    # exception, so only branches from descriptor-free bodies count.
    private = ALL_HOST_REGISTERS - SCRATCH_VECTOR_REGISTERS
    defined = {_code(line)[:-1] for line in text if _code(line).endswith(':')}
    targets = {}
    for index, body in enumerate(final):
        for line in body:
            code = _code(line)
            target = code.rsplit(' ', 1)[-1]
            if _is_branch(code.partition(' ')[0]) and target not in defined:
                targets[target] = targets.get(target, True) and free[index]
    exits = {target: private for target, only_free in targets.items() if only_free}
    live, _ = instruction_liveness(text, live_out=ALL_HOST_REGISTERS, ordered=True,
                                   terminal=traps, label_live=exits, return_live=private,
                                   refine=vector_precise_facts)
    labels = {code[:-1]: live[at] for at, line in enumerate(text)
              if (code := _code(line)).endswith(':')}
    for index in members:
        final[index] = list(fold_homes(final[index], live_out=live[spans[index][1]],
                                       label_live=labels)[0])
    return final, [index for index in members if final[index] != before[index]]


def names_layout_homes(lines):
    """Whether packed text names v2, v3 or v8-v15 in a form the layout changes."""
    try:
        return any(classify(line) != 'unchanged' for line in lines)
    except VfpLayoutRefused:
        return True


def require_layout_text(lines):
    """Lines outside PC bodies must not name a guest vector in v2, v3 or v8-v15."""
    for line in lines:
        if classify(line) != 'unchanged':
            raise VfpLayoutRefused('vector use outside a PC body', line)


# ---- re-entry recipes --------------------------------------------------------

def map_recipe(recipe):
    """A packed re-entry recipe in scalar-lanes host coordinates, or None."""
    if recipe[0] != 'lane':
        return recipe
    _kind, home, size, lane = recipe
    if home in _HIGH:
        return None
    if home not in _SPLIT:
        return recipe
    if size != 's':
        return None
    vector, at = _position(home, lane)
    return ('lane', vector, 's', at)


def map_recipe_rows(rows):
    """Mapped rows, or None when a recipe reads a split D view."""
    mapped = []
    for row in rows:
        items = []
        for register, recipe in row:
            moved = map_recipe(recipe)
            if moved is None:
                return None
            items.append((register, tuple(moved)))
        mapped.append(tuple(items))
    return tuple(mapped)


# The emitting library's layout while its regions are lowered.
EMISSION_LAYOUT = contextvars.ContextVar('sr_vfp_emission_layout', default=PACKED)


def reentrant_under_layout(bodies, recipes):
    """Whether a re-entrant region keeps exact recipes after the layout rewrite.

    Under scalar lanes, re-entry members are mapped line by line. Re-deriving
    their recipes then gives ``map_recipe_rows(recipes)`` only when every
    line maps one to one and every recipe has a scalar-lanes home.
    """
    if EMISSION_LAYOUT.get() == PACKED:
        return True
    try:
        if any(classify(line) in {'wrapped', 'expanded'} for body in bodies for line in body):
            return False
    except VfpLayoutRefused:
        return False
    return map_recipe_rows(recipes) is not None


# ---- library gate ------------------------------------------------------------

# Tag_ABI_VFP_args: 0 base AAPCS (core registers), 3 no FP arguments at all.
_CORE_REGISTER_ARGUMENTS = frozenset({0, 3})


def library_gate(source):
    """None when the library may take scalar lanes, else the reason.

    S8-S15 are caller-saved and carry no arguments or results unless the
    library passes FP values in VFP registers (Tag_ABI_VFP_args). Other
    libraries keep the packed layout, so values may cross a library
    boundary only in core registers. Guest d16-d31 use is refused per line.
    """
    from elftools.elf.elffile import ELFFile
    with open(source, 'rb') as stream:
        elf = ELFFile(stream)
        section = elf.get_section_by_name('.ARM.attributes')
        if section is None or not hasattr(section, 'iter_subsections'):
            return 'no ARM build attributes'
        arguments = 0
        for subsection in section.iter_subsections():
            for subsubsection in subsection.iter_subsubsections():
                for attribute in subsubsection.iter_attributes():
                    if attribute.tag == 'TAG_ABI_VFP_ARGS':
                        arguments = attribute.value
    if arguments not in _CORE_REGISTER_ARGUMENTS:
        return f'Tag_ABI_VFP_args={arguments}'
    return None
