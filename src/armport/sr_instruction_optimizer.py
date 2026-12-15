"""Cost-reducing A64 combinations within one original guest instruction.

Ordinary callers retain no scratch values at the next guest PC. Regional
callers declare additional live outputs. A closed register-use vocabulary and
local CFG liveness protect aliases, branches and scratch uses on cold paths.
Unknown operations read every register; memory operations are never deleted or
reordered. Older emission versions do not call this pass.
"""
from collections import Counter, deque
import re

from .sr_range_optimizer import (_NZCV_PRESERVING_OPS, _addsub_immediate,
                                 _logical_immediate, _shortest_move)
from .sr_engine_ir import _EXTRACT, _INSERT
from .sr_instruction_shuffles import combine_lane_copies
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
# Acquire/release word transfers that size rewrites emit after this pass.
_ORDERED_DEST = frozenset('ldar ldarb ldarh'.split())
_ORDERED_READ = frozenset('stlr stlrb stlrh'.split())
# Flag-setting forms whose zero-register destination makes them cmp/cmn/tst.
_ZR_COMPARE = re.compile(r'(?:adds|subs|ands|bics) [wx]zr, ')
_BRANCH = frozenset({'b', 'cbz', 'cbnz', 'tbz', 'tbnz'})
_GPR = r'[wx](?:[0-9]|[12][0-9]|30)'
_W = r'w(?:[0-9]|[12][0-9]|30)'
_X = r'x(?:[0-9]|[12][0-9]|30)'
_CONDITION = r'eq|ne|cs|cc|hs|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le'
_INVERSE = dict(zip(('eq', 'ne', 'cs', 'cc', 'hs', 'lo', 'mi', 'pl',
                     'vs', 'vc', 'hi', 'ls', 'ge', 'lt', 'gt', 'le'),
                    ('ne', 'eq', 'cc', 'cs', 'lo', 'hs', 'pl', 'mi',
                     'vc', 'vs', 'ls', 'hi', 'lt', 'ge', 'le', 'gt')))


def instruction_code(line):
    return line.partition('//')[0].strip()


def _registers(text):
    return {number + (32 if kind in 'vsdqbh' else 0)
            for kind, number in numbered_registers(text)}


def instruction_facts(line, *, available=False, ordered=False):
    # Richer facts belong to the post-selection availability pass. Letting
    # them change the established admission parser can make a formerly
    # opaque run profitable and introduce unbudgeted cold copies.
    code = instruction_code(line)
    try:
        parsed = parse_line(code)
    except ValueError:
        return set(ALL_HOST_REGISTERS), set(), False
    op = parsed.op
    if parsed.kind != 'instruction' or op == 'nop':
        return set(), set(), False
    # Existing admission only recognizes the emitted space-delimited spelling.
    if parsed.separator and not parsed.separator.startswith(' '):
        return set(ALL_HOST_REGISTERS), set(), False
    operands = ','.join(parsed.operands)
    if code in {'brk #32800', 'brk #32802'}:
        # Architectural alignment faults observe guest homes, the fault
        # address, and the published lane descriptors. Other GPR temporaries
        # are not part of this trap ABI. Unknown traps remain fully opaque.
        return set(_EXIT | {12, 14, 17}), set(), False
    # Address writeback needs its own old-base/new-base model. Keep such
    # unfamiliar loads AND stores conservative instead of losing a hidden
    # dependency. A vector lane index followed by a comma is not an address.
    if '!' in operands or re.search(r'\[(?:[wx]\d+|sp)\b[^]]*\]\s*,', operands):
        return set(ALL_HOST_REGISTERS), set(), False
    if (op in _BRANCH or op.startswith('b.') or op in _READ
            or available and (op in _AVAILABLE_READ or _ZR_COMPARE.match(code))
            or ordered and op in _ORDERED_READ):
        return _registers(operands), set(), False
    if (op not in _DEST and not (available and op in _AVAILABLE_DEST)
            and not (ordered and op in _ORDERED_DEST)):
        return set(ALL_HOST_REGISTERS), set(), False
    first, *remaining = parsed.operands or ('',)
    rest = ','.join(remaining)
    definitions = _registers(first)
    if len(definitions) != 1:
        return set(ALL_HOST_REGISTERS), set(), False
    uses = _registers(rest)
    if op in {'movk', 'bfi', 'bfxil', 'bfc', 'ins'} or '[' in first:
        uses.update(definitions)
    # Only pure GPR definitions may disappear: FP arithmetic can raise status,
    # and a load must still fault even when its scratch result is unused.
    # NZCV is a readable EL0 architectural value with no read side effect.
    # Other system-register reads (including FP status/control) stay in place.
    pure = op in PURE_GPR_OPS or (op == 'mrs' and rest.strip() == 'nzcv')
    removable = pure and not any(r >= 32 for r in definitions)
    return uses, definitions, removable


def instruction_liveness(lines, *, live_out=frozenset(), ordered=False, label_live=None,
                         terminal=frozenset(), return_live=None, refine=None):
    """Worklist liveness over labels in this PC body; external edges exit it.

    ``label_live`` gives the live-in of external labels; other external
    edges, and the fall-through end, see ``live_out``. Lines in ``terminal``
    (fatal traps) read only their own uses; ``ret`` sees ``return_live``.
    ``refine(line, facts)`` may narrow conservative instruction facts.
    """
    exits = _EXIT | frozenset(live_out)
    labels = {instruction_code(line)[:-1]: i for i, line in enumerate(lines) if instruction_code(line).endswith(':')}
    external = []
    successors, predecessors, facts = [], [[] for _ in lines], []
    for i, line in enumerate(lines):
        code = instruction_code(line)
        op = code.partition(' ')[0]
        following = i + 1 if i + 1 < len(lines) else -1
        if i in terminal:
            edges = set()
        elif op == 'ret' and return_live is not None:
            external.append(_EXIT | frozenset(return_live))
            edges = {-1 - len(external)}
        elif op in _BRANCH or op.startswith('b.'):
            name = code.rsplit(' ', 1)[-1]
            target = labels.get(name, -1)
            if target < 0 and label_live is not None and name in label_live:
                external.append(_EXIT | frozenset(label_live[name]))
                target = -1 - len(external)
            edges = {target} if op == 'b' else {following, target}
        elif op in {'br', 'blr', 'bl', 'ret', 'brk'}:
            edges = {-1}
        else:
            edges = {following}
        successors.append(edges)
        fact = instruction_facts(line, ordered=ordered)
        facts.append(refine(line, fact) if refine is not None else fact)
        for edge in edges:
            if edge >= 0:
                predecessors[edge].append(i)
    before, after = [set() for _ in lines], [set() for _ in lines]
    work, queued = deque(reversed(range(len(lines)))), set(range(len(lines)))
    while work:
        i = work.popleft()
        queued.remove(i)
        out = set().union(*(before[edge] if edge >= 0 else exits if edge == -1
                            else external[-2 - edge] for edge in successors[i]))
        uses, definitions, _ = facts[i]
        incoming = uses | (out - definitions)
        after[i] = out
        if incoming != before[i]:
            before[i] = incoming
            for predecessor in predecessors[i]:
                if predecessor not in queued:
                    queued.add(predecessor)
                    work.append(predecessor)
    return after, facts


def _dead(register, live):
    return int(register[1:]) in _SCRATCH and int(register[1:]) not in live


def _combine_select(first, second, live):
    select = re.fullmatch(r'csel ('+_GPR+r'), ('+_GPR+r'|[wx]zr), '
                          r'('+_GPR+r'|[wx]zr), ('+_CONDITION+r')', second)
    if select:
        destination, true, false, condition = select.groups()
        width = destination[0]
        if true[0] != width or false[0] != width:
            return None
        # A dead scratch producer can supply either arm, provided that the
        # other arm does not also consume its newly produced value.
        move = re.fullmatch(r'mov ('+_GPR+r'), ('+_GPR+r'|[wx]zr)', first)
        if move and move[1][0] == move[2][0] == width and _dead(move[1], live):
            if true == move[1] and false != move[1]:
                return (f'csel {destination}, {move[2]}, {false}, {condition}',), 'conditional-copy'
            if false == move[1] and true != move[1]:
                return (f'csel {destination}, {true}, {move[2]}, {condition}',), 'conditional-copy'
        choice = re.fullmatch(r'(add|mvn|neg) ('+_GPR+r'), ('+_GPR+r'|[wx]zr)(, #1)?', first)
        if (choice and choice[2][0] == choice[3][0] == width
                and (choice[1] == 'add') == bool(choice[4]) and _dead(choice[2], live)):
            temporary, source = choice[2], choice[3]
            if true == temporary and false != temporary:
                other, transformed_when = false, condition
            elif false == temporary and true != temporary:
                other, transformed_when = true, _INVERSE[condition]
            else:
                return None
            if other == source:
                op = {'add': 'cinc', 'mvn': 'cinv', 'neg': 'cneg'}[choice[1]]
                return (f'{op} {destination}, {source}, {transformed_when}',), 'conditional-arithmetic'
            op = {'add': 'csinc', 'mvn': 'csinv', 'neg': 'csneg'}[choice[1]]
            return (f'{op} {destination}, {other}, {source}, {_INVERSE[transformed_when]}',), 'conditional-arithmetic'
        constant = re.fullmatch(r'(movz|movn|mov) ('+_GPR+r'), #(-?0x[0-9a-f]+|-?\d+)', first)
        if constant and constant[2][0] == width and _dead(constant[2], live):
            bits = 32 if width == 'w' else 64
            value = int(constant[3], 0)
            if constant[1] in {'movz', 'movn'} and not 0 <= value <= 0xffff:
                return None
            value = (~value if constant[1] == 'movn' else value) & ((1 << bits)-1)
            zero = width+'zr'
            if true == constant[2] and false == zero:
                chosen_when = condition
            elif false == constant[2] and true == zero:
                chosen_when = _INVERSE[condition]
            else:
                return None
            if value in {1, (1 << bits)-1}:
                op = 'cset' if value == 1 else 'csetm'
                return (f'{op} {destination}, {chosen_when}',), 'conditional-constant'
    boolean = re.fullmatch(r'(cset|csetm) ('+_GPR+r'), ('+_CONDITION+r')', first)
    if boolean and _dead(boolean[2], live):
        negate = re.fullmatch(r'neg ('+_GPR+r'), ('+_GPR+r')', second)
        mask = re.fullmatch(r'and ('+_GPR+r'), ('+_GPR+r'), #(?:1|0x0*1)', second)
        if (boolean[1] == 'cset' and negate and negate[2] == boolean[2]
                and negate[1][0] == boolean[2][0]):
            return (f'csetm {negate[1]}, {boolean[3]}',), 'conditional-boolean'
        if (boolean[1] == 'csetm' and mask and mask[2] == boolean[2]
                and mask[1][0] == boolean[2][0]):
            return (f'cset {mask[1]}, {boolean[3]}',), 'conditional-boolean'
    return None


def _memory_scale(op, data):
    """Validate the data width and return log2(access bytes)."""
    if op in {'ldrb', 'ldrh', 'strb', 'strh'}:
        return (0 if op.endswith('b') else 1) if data[0] == 'w' else None
    if op in {'ldrsb', 'ldrsh'}:
        return (0 if op.endswith('b') else 1) if data[0] in 'wx' else None
    if op == 'ldrsw':
        return 2 if data[0] == 'x' else None
    return {'b': 0, 'h': 1, 's': 2, 'w': 2, 'd': 3, 'x': 3, 'q': 4}.get(data[0])


def _combine_address(first, second, live):
    memory = re.fullmatch(r'(ldr|str|ldrb|ldrh|ldrsb|ldrsh|ldrsw|strb|strh) '
        r'('+_GPR+r'|[wx]zr|[bhsdq](?:[0-9]|[12][0-9]|3[01])), '
        r'\[('+_X+r')(?:, #0)?\]', second)
    if memory is None:
        return None
    op, data, address = memory.groups()
    scale = _memory_scale(op, data)
    if (scale is None or not _dead(address, live)
            or (op.startswith('str') and _registers(data) & _registers(address))):
        return None
    # The exact same 64-bit effective address must be formed. Guest W-register
    # offset arithmetic is never moved past its 32-bit wrap into a host address.
    indexed = re.fullmatch(r'add ('+_X+r'), ('+_X+r'), ('+_GPR+r')'
                           r'(?:, (uxtw|sxtw|sxtx|lsl)(?: #(\d+))?)?', first)
    if indexed and indexed[1] == address:
        base, index, extension, shift = indexed[2], indexed[3], indexed[4], int(indexed[5] or 0)
        if shift not in {0, scale}:
            return None
        if index[0] == 'w' and extension in {'uxtw', 'sxtw'}:
            offset = f'{index}, {extension}'+(f' #{shift}' if shift else '')
        elif index[0] == 'x' and extension in {None, 'lsl', 'sxtx'}:
            offset = index+(f', {extension} #{shift}' if extension else '')
        else:
            return None
        return (f'{op} {data}, [{base}, {offset}]',), 'addressed-memory'
    immediate = re.fullmatch(r'add ('+_X+r'), ('+_X+r'), #(0x[0-9a-f]+|\d+)', first)
    if immediate and immediate[1] == address:
        offset = int(immediate[3], 0)
        if _addsub_immediate(offset) and offset % (1 << scale) == 0 and offset >> scale <= 4095:
            return (f'{op} {data}, [{immediate[2]}, #{offset}]',), 'addressed-memory'
    return None


def _same_width(*registers):
    return len({register[0] for register in registers}) == 1


def _combine_shifted(first, second, live):
    shift = re.fullmatch(r'(lsl|lsr|asr|ror) ('+_GPR+r'), ('+_GPR+r'), #(\d+)', first)
    if shift is None:
        return None
    op, temporary, source, amount = shift.groups()
    amount = int(amount)
    bits = 32 if temporary[0] == 'w' else 64
    if not _same_width(temporary, source) or not 0 <= amount < bits or not _dead(temporary, live):
        return None
    mask = re.fullmatch(r'and ('+_GPR+r'), ('+_GPR+r'), #(0x[0-9a-f]+|\d+)', second)
    if mask and mask[2] == temporary and _same_width(temporary, mask[1]):
        value = int(mask[3], 0)
        width = value.bit_length()
        if op in {'lsr', 'asr'} and value > 0 and value == (1 << width)-1 and width+amount <= bits:
            # The mask excludes every sign-filled bit of an arithmetic shift.
            return (f'ubfx {mask[1]}, {source}, #{amount}, #{width}',), 'shift-mask-bitfield'
        if op == 'lsl' and 0 < value < 1 << bits and value & ((1 << amount)-1) == 0:
            field = value >> amount
            width = field.bit_length()
            if field == (1 << width)-1:
                return (f'ubfiz {mask[1]}, {source}, #{amount}, #{width}',), 'shift-mask-bitfield'
    binary = re.fullmatch(r'(add|adds|sub|subs|and|ands|orr|eor|bic|bics|orn|eon) '
        r'('+_GPR+r'|[wx]zr), ('+_GPR+r'|[wx]zr), ('+_GPR+r'|[wx]zr)', second)
    if binary is None or not _same_width(temporary, binary[2], binary[3], binary[4]):
        return None
    operation, destination, left, right = binary.groups()
    if right == temporary and left != temporary:
        other = left
    elif left == temporary and right != temporary and operation in {'add', 'adds', 'and', 'ands', 'orr', 'eor'}:
        other = right
    else:
        return None
    if op == 'ror' and operation in {'add', 'adds', 'sub', 'subs'}:
        return None
    return (f'{operation} {destination}, {other}, {source}, {op} #{amount}',), 'shifted-operand'


def _combine_multiply(first, second, live):
    multiply = re.fullmatch(r'(mul|umull|smull) ('+_GPR+r'), ('+_GPR+r'), ('+_GPR+r')', first)
    accumulate = re.fullmatch(r'(add|sub) ('+_GPR+r'), ('+_GPR+r'|[wx]zr), ('+_GPR+r'|[wx]zr)', second)
    if multiply is None or accumulate is None:
        return None
    op, temporary, left, right = multiply.groups()
    operation, destination, first_addend, second_addend = accumulate.groups()
    if not _dead(temporary, live) or not _same_width(temporary, destination, first_addend, second_addend):
        return None
    if second_addend == temporary and first_addend != temporary:
        accumulator = first_addend
    elif operation == 'add' and first_addend == temporary and second_addend != temporary:
        accumulator = second_addend
    else:
        # product-accumulator and two uses of the new product are different
        # expressions from the supported accumulator +/- product family.
        return None
    if op == 'mul':
        if not _same_width(temporary, left, right):
            return None
        instruction = 'madd' if operation == 'add' else 'msub'
        family = 'multiply-add' if operation == 'add' else 'multiply-subtract'
    else:
        if temporary[0] != 'x' or left[0] != 'w' or right[0] != 'w':
            return None
        instruction = op[0]+('maddl' if operation == 'add' else 'msubl')
        family = 'long-multiply-add' if operation == 'add' else 'long-multiply-subtract'
    return (f'{instruction} {destination}, {left}, {right}, {accumulator}',), family


def _combine_logical_test(first, second, live):
    """Set the same N/Z and cleared C/V while retaining the logical result.

    Both operations must be adjacent in one source-PC body. Keeping the
    destination also preserves a live result (including a W write's zero
    extension); no dead-register or dead-flag assumption is needed. A CMP
    against zero is deliberately excluded because its carry is different.
    """
    logical = re.fullmatch(r'(and|bic) ('+_GPR+r'), ('+_GPR+r'|[wx]zr), '
        r'('+_GPR+r'|[wx]zr)(?:, (lsl|lsr|asr|ror) #(\d+))?', first)
    immediate = re.fullmatch(r'and ('+_GPR+r'), ('+_GPR+r'), '
                             r'#(0x[0-9a-f]+|\d+)', first)
    if logical:
        op, destination, left, right, shift, amount = logical.groups()
        bits = 32 if destination[0] == 'w' else 64
        if not _same_width(destination, left, right) or (shift and not 0 <= int(amount) < bits):
            return None
    elif immediate:
        destination, left, value = immediate.groups()
        if (destination[0] != 'w' or not _same_width(destination, left)
                or not 0 <= int(value, 0) <= 0xffffffff
                or not _logical_immediate(int(value, 0))):
            return None
        op = 'and'
    else:
        return None
    if second != f'tst {destination}, {destination}':
        return None
    return (op+'s'+first[len(op):],), 'logical-result-test'


def _canonical_lane(vector, kind, lane):
    if 0 <= int(vector) < 16 and 0 <= int(lane) < (4 if kind == 's' else 2):
        return f'v{vector}.{kind}[{lane}]'
    return None


def _combine_lane_moves(first, second, live):
    """Route bit copies directly while retaining every sibling lane."""
    extract = _EXTRACT.fullmatch(first)
    insert = _INSERT.fullmatch(second)
    if extract and 16 <= int(extract[2]) < 32 and int(extract[2]) + 32 not in live:
        kind, temporary, vector, lane = extract.groups()
        source = _canonical_lane(vector, kind, lane)
        if source is not None:
            if insert and insert[2] == kind and insert[4] == temporary:
                target = _canonical_lane(insert[1], kind, insert[3])
                if target is not None:
                    return (f'mov {target}, {source}',), 'direct-lane-move'
            to_core = re.fullmatch(r'fmov ('+_GPR+r'), '+kind+temporary, second)
            if to_core and to_core[1][0] == ('w' if kind == 's' else 'x'):
                return (f'mov {to_core[1]}, {source}',), 'direct-lane-move'
    if insert and 16 <= int(insert[4]) < 32 and int(insert[4]) + 32 not in live:
        vector, kind, lane, temporary = insert.groups()
        target = _canonical_lane(vector, kind, lane)
        from_core = re.fullmatch(r'fmov '+kind+temporary+r', ('+_GPR+r')', first)
        if target is not None and from_core and from_core[1][0] == ('w' if kind == 's' else 'x'):
            return (f'mov {target}, {from_core[1]}',), 'direct-lane-move'
    return None


def compact_cold_instruction(lines):
    """Fold address setup and register-only lane moves within a patch entry."""
    output = tuple(lines)
    while True:
        live, facts = instruction_liveness(output)
        rewritten = []
        at = 0
        while at < len(output):
            replacement = None
            if at + 1 < len(output):
                first, second = map(instruction_code, output[at:at + 2])
                # The consumer can replace the temporary with its result.
                after = live[at + 1] - facts[at + 1][1]
                replacement = (_combine_address(first, second, after)
                               or _combine_lane_moves(first, second, after))
            if replacement is None:
                rewritten.append(output[at])
                at += 1
            else:
                rewritten.extend(replacement[0])
                at += 2
        if len(rewritten) == len(output):
            return output
        output = tuple(rewritten)


def _combine(first, second, live):
    """Return (replacement, rule) only for complete, shrinking local shapes."""
    # A consumer may overwrite its temporary with the final result. Liveness
    # of that new value does not keep the producer's old scratch value alive.
    live = live - instruction_facts(second)[1]
    for combine in (_combine_select, _combine_address, _combine_shifted, _combine_multiply,
                    _combine_logical_test, _combine_lane_moves):
        combined = combine(first, second, live)
        if combined is not None:
            return combined
    constant = re.fullmatch(r'movz ('+_W+r'), #(0x[0-9a-f]+|\d+)(?:, lsl #(16))?', first)
    keep = re.fullmatch(r'movk ('+_W+r'), #(0x[0-9a-f]+|\d+), lsl #16', second)
    if constant and keep and constant[1] == keep[1]:
        value = (int(constant[2], 0) << int(constant[3] or 0)) & 0xffff
        value |= int(keep[2], 0) << 16
        replacement = ((f'orr {constant[1]}, wzr, #0x{value:08x}',)
                       if _logical_immediate(value) else _shortest_move(constant[1], value))
        if len(replacement) == 1:
            return replacement, 'constant-construction'
    consumer = re.fullmatch(r'(add|adds|sub|subs|and|ands|orr|eor|bic|bics) '
                            r'('+_W+r'|wzr), ('+_W+r'|wzr), ('+_W+r')', second)
    # Shortest-move normalization can choose ORR before exposing this consumer.
    logical_constant = re.fullmatch(r'orr ('+_W+r'), wzr, #(0x[0-9a-f]+|\d+)', first)
    literal = ((constant[1], int(constant[2],0) << int(constant[3] or 0)) if constant
               else (logical_constant[1],int(logical_constant[2],0)) if logical_constant else None)
    if (literal and consumer and literal[0] == consumer[4] and literal[0] != consumer[3]
            and 0<=literal[1]<=0xffffffff and _dead(literal[0], live)):
        value = literal[1]
        op = consumer[1]
        if op in {'add', 'adds', 'sub', 'subs'} and _addsub_immediate(value):
            return (f'{op} {consumer[2]}, {consumer[3]}, #{value}',), 'constant-operand'
        if op in {'bic', 'bics'}:
            op, value = ('and' if op == 'bic' else 'ands'), (~value) & 0xffffffff
        if op in {'and', 'ands', 'orr', 'eor'} and _logical_immediate(value):
            return (f'{op} {consumer[2]}, {consumer[3]}, #0x{value:08x}',), 'constant-operand'
    narrow = re.fullmatch(r'(ldrb|ldrh) ('+_W+r'), (\[x\d+(?:, #[0-9]+)?\])', first)
    extend_load = re.fullmatch(r'(uxtb|uxth|sxtb|sxth) ('+_W+r'), ('+_W+r')', second)
    if (narrow and extend_load and narrow[2] == extend_load[3]
            and narrow[1][-1] == extend_load[1][-1] and _dead(narrow[2], live)):
        opcode = ('ldrsb' if narrow[1] == 'ldrb' else 'ldrsh') if extend_load[1][0] == 's' else narrow[1]
        return (f'{opcode} {extend_load[2]}, {narrow[3]}',), 'extended-load'
    load = re.fullmatch(r'ldr ([bhsd])(\d+), \[('+_GPR+r')(?:, #0)?\]', first)
    insert = re.fullmatch(r'mov v(\d+)\.([bhsd])\[(\d+)\], v(\d+)\.\2\[0\]', second)
    if (load and insert and load[1] == insert[2] and load[2] == insert[4]
            and 16 <= int(load[2]) < 32 and 0 <= int(insert[1]) < 16
            and 0 <= int(insert[3]) < 16 // {'b': 1, 'h': 2, 's': 4, 'd': 8}[load[1]]
            and int(load[2])+32 not in live):
        return (f'ld1 {{v{insert[1]}.{insert[2]}}}[{insert[3]}], [{load[3]}]',), 'lane-load'
    extract = re.fullmatch(r'mov ([bhsd])(\d+), v(\d+)\.\1\[(\d+)\]', first)
    store = re.fullmatch(r'str ([bhsd])(\d+), (\['+_GPR+r'(?:, #\d+)?\])', second)
    if (extract and store and extract[1] == store[1] and extract[2] == store[2]
            and 16 <= int(extract[2]) < 32 and 0 <= int(extract[3]) < 16
            and 0 <= int(extract[4]) < 16 // {'b': 1, 'h': 2, 's': 4, 'd': 8}[extract[1]]
            and int(extract[2])+32 not in live):
        if int(extract[4]) == 0:
            return (f'str {extract[1]}{extract[3]}, {store[3]}',), 'lane-store'
        if re.fullmatch(r'\['+_GPR+r'(?:, #0)?\]', store[3]):
            address = store[3].split(',')[0].rstrip(']')+']'
            return (f'st1 {{v{extract[3]}.{extract[1]}}}[{extract[4]}], {address}',), 'lane-store'
    zero = re.fullmatch(r'(?:add|sub) ('+_W+r'), ('+_W+r'), #0', first)
    address = re.fullmatch(r'add (x\d+), (x\d+), ('+_W+r'), uxtw', second)
    if (zero and address and zero[1] == address[3] and _dead(zero[1], live)
            and int(address[2][1:]) != int(zero[1][1:])):
        return (f'add {address[1]}, {address[2]}, {zero[2]}, uxtw',), 'zero-address'
    extension = re.fullmatch(r'(uxtb|uxth|sxtb|sxth) ('+_W+r'), ('+_W+r')', first)
    add = re.fullmatch(r'add ('+_W+r'), ('+_W+r'), ('+_W+r')', second)
    if (extension and add and extension[2] == add[3] and add[2] != extension[2]
            and _dead(extension[2], live)):
        return (f'add {add[1]}, {add[2]}, {extension[3]}, {extension[1]}',), 'extended-add'
    # UBFIZ + ORR cannot become BFI without proving the destination bit
    # initially clear: ORR preserves a set bit when the inserted value is zero.
    constant = re.fullmatch(r'movz ('+_W+r'), #(0x[0-9a-f]+|\d+), lsl #16', first)
    clear = re.fullmatch(r'bic ('+_W+r'), ('+_W+r'), ('+_W+r')', second)
    if constant and clear and constant[1] == clear[3] and constant[1] != clear[2] and _dead(constant[1], live):
        mask = (~(int(constant[2], 0) << 16)) & 0xffffffff
        if _logical_immediate(mask):
            return (f'and {clear[1]}, {clear[2]}, #0x{mask:08x}',), 'immediate-mask'
    broadcast = re.fullmatch(r'dup v(\d+)\.(2s|4s|2d), v(\d+)\.([sd])\[(\d+)\]', first)
    product = re.fullmatch(r'fmul v(\d+)\.(2s|4s|2d), v(\d+)\.\2, v(\d+)\.\2', second)
    if (broadcast and product and broadcast[2] == product[2]
            and broadcast[2][-1] == broadcast[4] and broadcast[1] == product[4]
            and broadcast[1] != product[3] and 16 <= int(broadcast[1]) < 32
            and 0 <= int(broadcast[5]) < (4 if broadcast[4] == 's' else 2)
            and int(broadcast[1])+32 not in live):
        return (f'fmul v{product[1]}.{product[2]}, v{product[3]}.{product[2]}, '
                f'v{broadcast[3]}.{broadcast[4]}[{broadcast[5]}]',), 'multiply-by-lane'
    replicate = re.fullmatch(r'dup v(\d+)\.(8b|16b|4h|8h|2s|4s|2d), v(\d+)\.([bhsd])\[0\]', second)
    if (load and replicate and load[1] == replicate[4] and replicate[2][-1] == load[1]
            and load[2] == replicate[3] and 16 <= int(load[2]) < 32
            and 16 <= int(replicate[1]) < 32
            and (load[2] == replicate[1] or int(load[2])+32 not in live)):
        return (f'ld1r {{v{replicate[1]}.{replicate[2]}}}, [{load[3]}]',), 'replicate-load'
    alignment = re.fullmatch(r'and ('+_GPR+r'), ('+_GPR+r'), #(0x[0-9a-f]+|\d+)', first)
    branch = re.fullmatch(r'(cbz|cbnz) ('+_GPR+r'), (\.L[a-zA-Z0-9_]+)', second)
    if (alignment and branch and alignment[1] == branch[2] and _dead(alignment[1], live)):
        value = int(alignment[3], 0)
        width = 32 if alignment[2].startswith('w') else 64
        if value > 0 and value & (value-1) == 0 and value.bit_length() <= width:
            return (f'{"tbz" if branch[1] == "cbz" else "tbnz"} '
                    f'{alignment[2]}, #{value.bit_length()-1}, {branch[3]}',), 'single-bit-test'
    # Adjacent final commits can consume a producer directly. Read/modify/write
    # operations such as BFI and MOVK implicitly read the original destination
    # and therefore cannot be redirected by this rule.
    commit = re.fullmatch(r'mov ('+_W+r'), ('+_W+r')', second)
    producer = re.fullmatch(r'(\w+) ('+_W+r'), (.+)', first)
    if (commit and producer and producer[1] in PURE_GPR_OPS - {'movk', 'bfi', 'bfxil'}
            and producer[2] == commit[2] and _dead(producer[2], live)
            and commit[1] != commit[2]):
        return (f'{producer[1]} {commit[1]}, {producer[3]}',), 'direct-destination'
    return None


def _signed_accumulate(lines, at, live):
    """Fuse the wide arithmetic only; retain overflow, sticky Q and NZCV.

    Seed the old product destination with the signed addend, avoiding a write
    to either multiplicand. The removed temporary must die after the add.
    Both forms perform the same wrapping signed 64-bit multiply plus add.
    """
    if at+2 >= len(lines):
        return None
    product = re.fullmatch(r'smull ('+_X+r'), ('+_W+r'), ('+_W+r')', instruction_code(lines[at]))
    extend = re.fullmatch(r'sxtw ('+_X+r'), ('+_W+r')', instruction_code(lines[at+1]))
    add = re.fullmatch(r'add ('+_X+r'), ('+_X+r'), ('+_X+r')', instruction_code(lines[at+2]))
    if product is None or extend is None or add is None:
        return None
    destination, left, right = product.groups()
    temporary, accumulator = extend.groups()
    if (add.groups() != (destination, destination, temporary)
            or destination == temporary or not _dead(temporary, live)
            or int(destination[1:]) in {int(r[1:]) for r in (left, right, accumulator)}):
        return None
    return (f'sxtw {destination}, {accumulator}',
            f'smaddl {destination}, {left}, {right}, {destination}')


def _tested_commit(lines, at, live):
    """Produce directly into a commit destination across its own TST.

    ``op wT, ...; tst wT, wT; mov wD, wT`` becomes ``op wD, ...; tst wD, wD``
    when wT is a dead scratch after the commit. The test sees the same value
    and sets the same flags. Read/modify/write producers are excluded.
    """
    if at+2 >= len(lines):
        return None
    producer = re.fullmatch(r'(\w+) ('+_W+r'), (.+)', instruction_code(lines[at]))
    test = re.fullmatch(r'tst ('+_W+r'), \1', instruction_code(lines[at+1]))
    commit = re.fullmatch(r'mov ('+_W+r'), ('+_W+r')', instruction_code(lines[at+2]))
    if (producer is None or test is None or commit is None
            or producer[1] not in PURE_GPR_OPS - {'movk', 'bfi', 'bfxil'}
            or not producer[2] == test[1] == commit[2] or commit[1] == commit[2]
            or not _dead(producer[2], live)):
        return None
    return (f'{producer[1]} {commit[1]}, {producer[3]}', f'tst {commit[1]}, {commit[1]}')


def _merge_nzcv_word(lines, at, live):
    """Publish NZCV into a word's top nibble with one bit-field insert.

    ``(word & 0x0fffffff) | flags`` equals BFXIL of the word's low 28 bits
    into ``flags`` when ``flags`` comes from MRS NZCV (bits 27:0 are zero).
    The masked word and the flags register must both die at the store.
    """
    if at+2 >= len(lines):
        return None
    mask = re.fullmatch(r'and ('+_W+r'), \1, #(0x[0-9a-f]+|\d+)', instruction_code(lines[at]))
    merge = re.fullmatch(r'orr ('+_W+r'), ('+_W+r'), ('+_W+r')', instruction_code(lines[at+1]))
    store = re.fullmatch(r'(str|stur) ('+_W+r'), (\[(?:x\d+|sp)(?:, #-?\d+)?\])', instruction_code(lines[at+2]))
    if mask is None or merge is None or store is None or int(mask[2], 0) != 0x0fffffff:
        return None
    word = mask[1]
    flags = merge[3] if merge[2] == word else merge[2] if merge[3] == word else None
    if (flags is None or merge[1] != word or flags == word or store[2] != word
            or int(word[1:]) in _registers(store[3]) or int(flags[1:]) in _registers(store[3])
            or {int(word[1:]), int(flags[1:])} & live):
        return None
    # The flag register's reaching definition must be MRS NZCV in this
    # linear fragment; any label, unknown operation or other write rejects.
    for line in reversed(lines[:at]):
        code = instruction_code(line)
        if not code:
            continue
        if code == f'mrs x{flags[1:]}, nzcv':
            return (f'bfxil {flags}, {word}, #0, #28', f'{store[1]} {flags}, {store[3]}')
        uses, definitions, _ = instruction_facts(code)
        if code.endswith(':') or code.startswith('.') or uses == set(ALL_HOST_REGISTERS) or int(flags[1:]) in definitions:
            return None
    return None


def _strip_flag_roundtrip(lines):
    saves = [i for i, line in enumerate(lines) if instruction_code(line) == 'mrs x14, nzcv']
    restores = [i for i, line in enumerate(lines) if instruction_code(line) == 'msr nzcv, x14']
    preserving = _NZCV_PRESERVING_OPS | PURE_GPR_OPS | frozenset({'umaddl', 'smaddl', 'ld1', 'st1', 'ld1r', 'dup',
                                                       'zip1', 'zip2', 'uzp1', 'uzp2', 'trn1', 'trn2', 'ext'})
    if len(saves) != 1 or len(restores) != 1 or restores[0] <= saves[0]:
        return lines, False
    start, end = saves[0], restores[0]
    middle = [instruction_code(line) for line in lines[start+1:end]]
    if any(14 in _registers(line) or (line and not line.endswith(':')
            and line.partition(' ')[0] not in preserving) for line in middle):
        return lines, False
    # The saved value must not have a second use after the restore either.
    if any(14 in _registers(instruction_code(line)) for line in lines[end+1:]):
        return lines, False
    return (*lines[:start], *lines[start+1:end], *lines[end+1:]), True


def _forward_nzcv(lines):
    """Remove MSR only when its saved value equals the current host flags.

    Facts stay inside a linear segment. Joins, control transfers, unknown
    instructions and traps discard them; W/X definitions invalidate aliases.
    Nothing depends on guest flag liveness or relaxes an observation contract.
    """
    preserving = (_NZCV_PRESERVING_OPS | PURE_GPR_OPS | (_DEST - {'adds','subs','ands','bics','adcs','sbcs'})
                  | {'str','strb','strh','st1','st2','st3','st4'}) - {'mrs'}
    flags, saved, output, removed = 0, {}, [], 0
    for text in lines:
        code = instruction_code(text)
        read = re.fullmatch(r'mrs (x\d+), nzcv',code)
        write = re.fullmatch(r'msr nzcv, (x\d+)',code)
        if read:
            saved[int(read[1][1:])] = flags
        elif write:
            value = saved.get(int(write[1][1:]))
            if value is not None and value == flags:
                removed += 1
                continue
            if value is None:
                flags += 1
                saved.clear()
            else:
                flags = value
        elif not code or code.startswith('//'):
            pass
        else:
            opcode = code.partition(' ')[0]
            if opcode not in preserving or code.endswith(':') or code.startswith('.'):
                flags += 1
                saved.clear()
            else:
                uses,definitions,_ = instruction_facts(code)
                if uses == set(ALL_HOST_REGISTERS):
                    flags += 1
                    saved.clear()
                else:
                    for register in definitions:
                        saved.pop(register,None)
        output.append(text)
    return tuple(output), removed


def optimize_instruction(lines, *, fold_memory=True, live_out=frozenset()):
    """Shrink a PC body, retaining any caller-declared cross-PC live registers.

    Liveness numbers use GPR 0..31 and vector 32..63, with W/X and S/D/Q aliases
    sharing a number. The declaration augments the normal architectural exit.
    """
    output, counts = tuple(lines), Counter()
    output, forwarded = _forward_nzcv(output)
    if forwarded:
        counts['forwarded-nzcv'] += forwarded
    output, stripped = _strip_flag_roundtrip(output)
    if stripped:
        counts['redundant-flags'] += 1
    # Each sweep removes at least one instruction. Recompute liveness after
    # each sweep so a newly exposed consumer never uses stale dependency facts.
    while True:
        live, facts = instruction_liveness(output,live_out=live_out)
        rewritten, changed, i = [], False, 0
        while i < len(output):
            first = instruction_code(output[i])
            accumulate = _signed_accumulate(output, i, live[i+2]) if i+2 < len(output) else None
            if accumulate is not None:
                rewritten.extend(accumulate)
                counts['signed-wide-accumulate'] += 1
                changed, i = True, i+3
                continue
            tested = _tested_commit(output, i, live[i+2]) if i+2 < len(output) else None
            if tested is not None:
                rewritten.extend(tested)
                counts['tested-destination'] += 1
                changed, i = True, i+3
                continue
            shuffle = combine_lane_copies(output, i)
            if shuffle is not None:
                consumed, replacement, rule = shuffle
                rewritten.extend(replacement)
                if rule is not None:
                    counts[rule] += 1
                    changed = True
                i += consumed
                continue
            merged = _merge_nzcv_word(output, i, live[i+2]) if i+2 < len(output) else None
            if merged is not None:
                rewritten.extend(merged)
                counts['nzcv-word-insert'] += 1
                changed, i = True, i+3
                continue
            if i+1 < len(output):
                combined = _combine(first, instruction_code(output[i+1]), live[i+1])
                if combined is not None and combined[1] == 'addressed-memory' and not fold_memory:
                    combined = None
                if combined is not None:
                    replacement, rule = combined
                    rewritten.extend(replacement)
                    counts[rule] += 1
                    changed, i = True, i+2
                    continue
            uses, definitions, removable = facts[i]
            if removable and definitions <= _SCRATCH and not definitions & live[i]:
                counts['dead-scratch'] += 1
                changed, i = True, i+1
                continue
            rewritten.append(output[i])
            i += 1
        if not changed:
            return output, dict(sorted(counts.items()))
        output = tuple(rewritten)
