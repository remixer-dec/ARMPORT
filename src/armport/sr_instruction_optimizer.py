"""Cost-reducing A64 combinations within one original guest instruction.

Ordinary callers retain no scratch values at the next guest PC. Regional
callers declare additional live outputs. A closed register-use vocabulary and
local CFG liveness protect aliases, branches and scratch uses on cold paths.
Unknown operations read every register; memory operations are never deleted or
reordered. Older emission versions do not call this pass.
"""
from collections import Counter, deque
from functools import lru_cache

from .sr_a64 import (_BRANCH, _DEST, _EXIT, _SCRATCH, ALL_HOST_REGISTERS, INVERSE, MERGING_OPS,
                     PURE_GPR_OPS, SHIFTS, Imm, Lane, Mem, Name, PairRules, Reg, Shift, Vec,
                     flags_restored, flags_saved, has_immediate, instruction_facts, is_core, is_dead_scratch, is_dead_vector,
                     is_gpr, is_wide, is_word, make, parse, register_bits, same_width)
from .sr_instruction_shuffles import combine_lane_copies
from .sr_range_optimizer import (_NZCV_PRESERVING_OPS, _addsub_immediate,
                                 _logical_immediate, _shortest_move)


def instruction_liveness(lines, *, live_out=frozenset(), ordered=False, label_live=None,
                         terminal=frozenset(), return_live=None, refine=None):
    """Worklist liveness over labels in this PC body; external edges exit it.

    ``label_live`` gives the live-in of external labels; other external
    edges, and the fall-through end, see ``live_out``. Lines in ``terminal``
    (fatal traps) read only their own uses; ``ret`` sees ``return_live``.
    ``refine(line, facts)`` may narrow conservative instruction facts.
    """
    exits = _EXIT | frozenset(live_out)
    insts = [parse(line) for line in lines]
    labels = {inst.label: i for i, inst in enumerate(insts) if inst.kind == 'label'}
    external = []
    successors, predecessors, facts = [], [[] for _ in lines], []
    for i, (line, inst) in enumerate(zip(lines, insts)):
        op = inst.op
        following = i + 1 if i + 1 < len(lines) else -1
        if i in terminal:
            edges = set()
        elif op == 'ret' and return_live is not None:
            external.append(_EXIT | frozenset(return_live))
            edges = {-1 - len(external)}
        elif op in _BRANCH or op.startswith('b.'):
            name = inst.code.rsplit(' ', 1)[-1]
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


# Every pair rule receives two instructions and the registers live after the
# second, less that instruction's own result. It returns (replacement, rule
# name), or None for a shape it does not cover.
_RULES = PairRules()


@_RULES.rule('mov add mvn neg movz movn', {2, 3}, 'csel', {4})
def _combine_select(first, second, live):
    destination, true, false, condition = second.args
    temporary, source = first.args[:2]
    if (not is_gpr(destination, temporary) or not is_core(true, false) or condition.text not in INVERSE
            or not same_width(destination, true, false, temporary) or not is_dead_scratch(temporary, live)):
        return None
    condition = condition.text
    # A dead scratch producer can supply either arm, provided that the
    # other arm does not also consume its newly produced value.
    if true == temporary and false != temporary:
        other, chosen_when = false, condition
    elif false == temporary and true != temporary:
        other, chosen_when = true, INVERSE[condition]
    else:
        return None
    if is_core(source):
        if not same_width(temporary, source):
            return None
        if first.op == 'mov' and len(first.args) == 2:
            arms = (source, false) if true == temporary else (true, source)
            return (make('csel', destination, *arms, condition),), 'conditional-copy'
        if not (has_immediate(first, 2, 1) if first.op == 'add' else first.op in {'mvn', 'neg'} and len(first.args) == 2):
            return None
        if other == source:
            op = {'add': 'cinc', 'mvn': 'cinv', 'neg': 'cneg'}[first.op]
            return (make(op, destination, source, chosen_when),), 'conditional-arithmetic'
        op = {'add': 'csinc', 'mvn': 'csinv', 'neg': 'csneg'}[first.op]
        return (make(op, destination, other, source, INVERSE[chosen_when]),), 'conditional-arithmetic'
    if first.op not in {'movz', 'movn', 'mov'} or not has_immediate(first, 1) or not other.zero:
        return None
    value, ones = source.value, (1 << register_bits(destination)) - 1
    if first.op != 'mov' and not 0 <= value <= 0xffff:
        return None
    value = (~value if first.op == 'movn' else value) & ones
    if value in {1, ones}:
        return (make('cset' if value == 1 else 'csetm', destination, chosen_when),), 'conditional-constant'
    return None


@_RULES.rule('cset csetm', {2}, 'neg and', {2, 3})
def _combine_boolean(first, second, live):
    temporary, condition = first.args
    if (not is_gpr(temporary, *second.args[:2]) or second.args[1] != temporary
            or not same_width(temporary, second.args[0]) or not is_dead_scratch(temporary, live)):
        return None
    if first.op == 'cset' and second.op == 'neg' and len(second.args) == 2:
        return (make('csetm', second.args[0], condition),), 'conditional-boolean'
    if first.op == 'csetm' and second.op == 'and' and has_immediate(second, 2, 1):
        return (make('cset', second.args[0], condition),), 'conditional-boolean'
    return None


def _memory_scale(op, data):
    """Validate the data width and return log2(access bytes)."""
    if op in {'ldrb', 'ldrh', 'strb', 'strh'}:
        return (0 if op.endswith('b') else 1) if data.kind == 'w' else None
    if op in {'ldrsb', 'ldrsh'}:
        return (0 if op.endswith('b') else 1) if data.kind in 'wx' else None
    if op == 'ldrsw':
        return 2 if data.kind == 'x' else None
    return {'b': 0, 'h': 1, 's': 2, 'w': 2, 'd': 3, 'x': 3, 'q': 4}.get(data.kind)


@_RULES.rule('add', {3, 4}, 'ldr str ldrb ldrh ldrsb ldrsh ldrsw strb strh', {2})
def _combine_address(first, second, live):
    data, memory = second.args
    if type(data) is not Reg or type(memory) is not Mem or not memory.plain or not is_wide(memory.base):
        return None
    address, base, index = first.args[:3]
    scale = _memory_scale(second.op, data)
    if (scale is None or address != memory.base or not is_wide(base) or not is_dead_scratch(address, live)
            or (second.op.startswith('str') and data.gpr and data.number == address.number)):
        return None
    # The exact same 64-bit effective address must be formed. Guest W-register
    # offset arithmetic is never moved past its 32-bit wrap into a host address.
    if is_gpr(index):
        extend = first.args[3] if len(first.args) == 4 else None
        if extend is not None and type(extend) is not Shift:
            return None
        shift = extend.amount or 0 if extend else 0
        if shift not in {0, scale}:
            return None
        if index.kind == 'w' and extend and extend.op in {'uxtw', 'sxtw'}:
            offset = f'{index.text}, {extend.op}'+(f' #{shift}' if shift else '')
        elif index.kind == 'x' and (extend is None or extend.op in {'lsl', 'sxtx'}):
            offset = index.text+(f', {extend.op} #{shift}' if extend else '')
        else:
            return None
        return (make(second.op, data, f'[{base.text}, {offset}]'),), 'addressed-memory'
    if has_immediate(first, 2):
        offset = index.value
        if (offset >= 0 and _addsub_immediate(offset) and offset % (1 << scale) == 0
                and offset >> scale <= 4095):
            return (make(second.op, data, f'[{base.text}, #{offset}]'),), 'addressed-memory'
    return None


@_RULES.rule('lsl lsr asr ror', {3}, 'and add adds sub subs ands orr eor bic bics orn eon', {3})
def _combine_shifted(first, second, live):
    if not has_immediate(first, 2) or not is_gpr(*first.args[:2]):
        return None
    temporary, source, amount = *first.args[:2], first.args[2].value
    bits = register_bits(temporary)
    if not same_width(temporary, source) or not 0 <= amount < bits or not is_dead_scratch(temporary, live):
        return None
    destination, left, right = second.args
    if type(right) is Imm:
        if second.op != 'and' or not is_gpr(destination, left) or left != temporary or not same_width(temporary, destination):
            return None
        value = right.value
        width = value.bit_length()
        if first.op in {'lsr', 'asr'} and value > 0 and value == (1 << width)-1 and width+amount <= bits:
            # The mask excludes every sign-filled bit of an arithmetic shift.
            return (make('ubfx', destination, source, f'#{amount}', f'#{width}'),), 'shift-mask-bitfield'
        if first.op == 'lsl' and 0 < value < 1 << bits and value & ((1 << amount)-1) == 0:
            field = value >> amount
            width = field.bit_length()
            if field == (1 << width)-1:
                return (make('ubfiz', destination, source, f'#{amount}', f'#{width}'),), 'shift-mask-bitfield'
        return None
    if not is_core(destination, left, right) or not same_width(temporary, destination, left, right):
        return None
    if right == temporary and left != temporary:
        other = left
    elif left == temporary and right != temporary and second.op in {'add', 'adds', 'and', 'ands', 'orr', 'eor'}:
        other = right
    else:
        return None
    if first.op == 'ror' and second.op in {'add', 'adds', 'sub', 'subs'}:
        return None
    return (make(second.op, destination, other, source, f'{first.op} #{amount}'),), 'shifted-operand'


@_RULES.rule('mul umull smull', {3}, 'add sub', {3})
def _combine_multiply(first, second, live):
    if not is_gpr(*first.args) or not is_gpr(second.args[0]) or not is_core(*second.args[1:]):
        return None
    temporary, left, right = first.args
    destination, first_addend, second_addend = second.args
    if not is_dead_scratch(temporary, live) or not same_width(temporary, destination, first_addend, second_addend):
        return None
    if second_addend == temporary and first_addend != temporary:
        accumulator = first_addend
    elif second.op == 'add' and first_addend == temporary and second_addend != temporary:
        accumulator = second_addend
    else:
        # product-accumulator and two uses of the new product are different
        # expressions from the supported accumulator +/- product family.
        return None
    adds = second.op == 'add'
    if first.op == 'mul':
        if not same_width(temporary, left, right):
            return None
        op, family = ('madd', 'multiply-add') if adds else ('msub', 'multiply-subtract')
    else:
        if temporary.kind != 'x' or left.kind != 'w' or right.kind != 'w':
            return None
        op = first.op[0]+('maddl' if adds else 'msubl')
        family = 'long-multiply-add' if adds else 'long-multiply-subtract'
    return (make(op, destination, left, right, accumulator),), family


@_RULES.rule('and bic', {3, 4}, 'tst', {2})
def _combine_logical_test(first, second, live):
    """Set the same N/Z and cleared C/V while retaining the logical result.

    Both operations must be adjacent in one source-PC body. Keeping the
    destination also preserves a live result (including a W write's zero
    extension); no dead-register or dead-flag assumption is needed. A CMP
    against zero is deliberately excluded because its carry is different.
    """
    if second.args != (first.args[0], first.args[0]):
        return None
    destination, left, right = first.args[:3]
    if not is_gpr(destination):
        return None
    if has_immediate(first, 2):
        if (first.op != 'and' or not is_word(destination, left) or not 0 <= right.value <= 0xffffffff
                or not _logical_immediate(right.value)):
            return None
    else:
        if not is_core(left, right) or not same_width(destination, left, right):
            return None
        shift = first.args[3] if len(first.args) == 4 else None
        if shift is not None and (type(shift) is not Shift or shift.op not in SHIFTS
                                  or shift.amount is None or not 0 <= shift.amount < register_bits(destination)):
            return None
    return (make(first.op+'s', *first.args),), 'logical-result-test'


def _guest_lane(lane):
    return type(lane) is Lane and lane.kind in 'sd' and lane.number < 16 and lane.valid


def _scalar_of(register, lane):
    """A scalar vector register, or lane 0 of one, holding ``lane``'s bits."""
    if type(register) is Reg:
        return register.kind == lane.kind
    return type(register) is Lane and register.kind == lane.kind and register.index == 0


@_RULES.rule('mov fmov', {2}, 'mov fmov', {2})
def _combine_lane_moves(first, second, live):
    """Route bit copies directly while retaining every sibling lane."""
    (temporary, source), (target, moved) = first.args, second.args
    core = {'s': 'w', 'd': 'x'}
    if (first.op == 'mov' and _guest_lane(source) and type(temporary) is Reg
            and _scalar_of(temporary, source) and is_dead_vector(temporary.number, live)):
        if (second.op == 'mov' and _guest_lane(target) and target.kind == source.kind
                and moved == Lane(temporary.number, source.kind, 0)):
            return (make('mov', target, source),), 'direct-lane-move'
        if second.op == 'fmov' and is_gpr(target) and moved == temporary and target.kind == core[source.kind]:
            return (make('mov', target, source),), 'direct-lane-move'
    if (second.op == 'mov' and first.op == 'fmov' and _guest_lane(target) and type(moved) is Lane
            and _scalar_of(moved, target) and is_dead_vector(moved.number, live)
            and temporary == Reg(target.kind, moved.number)
            and is_gpr(source) and source.kind == core[target.kind]):
        return (make('mov', target, source),), 'direct-lane-move'
    return None


def _high_shift(shift):
    return type(shift) is Shift and shift.op == 'lsl' and shift.amount == 16


def _moved_constant(inst):
    """Return the value of ``movz wN, #imm{, lsl #16}``."""
    if (inst.op != 'movz' or not is_word(inst.args[0]) or type(inst.args[1]) is not Imm
            or inst.args[1].value < 0 or len(inst.args) == 3 and not _high_shift(inst.args[2])):
        return None
    return inst.args[1].value << (16 if len(inst.args) == 3 else 0)


@_RULES.rule('movz', {2, 3}, 'movk', {3})
def _combine_constant(first, second, live):
    low = _moved_constant(first)
    if (low is None or second.args[0] != first.args[0]
            or type(second.args[1]) is not Imm or not 0 <= second.args[1].value <= 0xffff
            or not _high_shift(second.args[2])):
        return None
    register = first.args[0]
    value = low & 0xffff | second.args[1].value << 16
    replacement = ((f'orr {register.text}, wzr, #0x{value:08x}',)
                   if _logical_immediate(value) else _shortest_move(register.text, value))
    return (replacement, 'constant-construction') if len(replacement) == 1 else None


@_RULES.rule('movz orr', {2, 3}, 'add adds sub subs and ands orr eor bic bics', {3})
def _combine_constant_operand(first, second, live):
    # Shortest-move normalization can choose ORR before exposing this consumer.
    if first.op == 'orr':
        if not has_immediate(first, 2) or not is_word(first.args[0]) or first.args[1] != Reg('w', 31):
            return None
        value = first.args[2].value
    else:
        value = _moved_constant(first)
    if value is None or not 0 <= value <= 0xffffffff:
        return None
    literal, (destination, left, right) = first.args[0], second.args
    if (right != literal or left == literal or not is_core(destination, left)
            or not same_width(literal, destination, left) or not is_dead_scratch(literal, live)):
        return None
    op = second.op
    if op in {'add', 'adds', 'sub', 'subs'} and _addsub_immediate(value):
        return (make(op, destination, left, f'#{value}'),), 'constant-operand'
    if op in {'bic', 'bics'}:
        op, value = ('and' if op == 'bic' else 'ands'), (~value) & 0xffffffff
    if op in {'and', 'ands', 'orr', 'eor'} and _logical_immediate(value):
        return (make(op, destination, left, f'#0x{value:08x}'),), 'constant-operand'
    return None


@_RULES.rule('ldrb ldrh', {2}, 'uxtb uxth sxtb sxth', {2})
def _combine_extended_load(first, second, live):
    data, memory = first.args
    if (type(memory) is not Mem or not is_word(data, *second.args) or second.args[1] != data
            or not is_wide(memory.base) or memory.writeback or memory.extend is not None
            or not (memory.offset is None or type(memory.offset) is Imm)
            or first.op[-1] != second.op[-1] or not is_dead_scratch(data, live)):
        return None
    op = {'ldrb': 'ldrsb', 'ldrh': 'ldrsh'}[first.op] if second.op[0] == 's' else first.op
    return (make(op, second.args[0], memory),), 'extended-load'


def _vector_load(inst):
    """Return (register, base) for ``ldr sN, [base]`` of a vector scalar."""
    data, memory = inst.args
    if (type(data) is Reg and data.kind in 'bhsd' and type(memory) is Mem and memory.plain
            and memory.base.gpr):
        return data, memory.base
    return None


@_RULES.rule('ldr', {2}, 'mov', {2})
def _combine_lane_load(first, second, live):
    load = _vector_load(first)
    if load is None:
        return None
    (data, base), (target, source) = load, second.args
    if (type(target) is Lane and target.kind == data.kind and target.number < 16 and target.valid
            and source == Lane(data.number, data.kind, 0) and is_dead_vector(data.number, live)):
        return (make('ld1', f'{{v{target.number}.{target.kind}}}[{target.index}]', f'[{base.text}]'),), 'lane-load'
    return None


@_RULES.rule('mov', {2}, 'str', {2})
def _combine_lane_store(first, second, live):
    (temporary, source), (data, memory) = first.args, second.args
    if (type(source) is not Lane or type(temporary) is not Reg or temporary.kind != source.kind
            or data != temporary or type(memory) is not Mem or not memory.base.gpr
            or memory.writeback or memory.extend is not None
            or not (memory.offset is None or type(memory.offset) is Imm and memory.offset.value >= 0)
            or source.number >= 16 or not source.valid or not is_dead_vector(temporary.number, live)):
        return None
    if source.index == 0:
        return (make('str', Reg(source.kind, source.number), memory),), 'lane-store'
    if memory.plain:
        return (make('st1', f'{{v{source.number}.{source.kind}}}[{source.index}]',
                     f'[{memory.base.text}]'),), 'lane-store'
    return None


@_RULES.rule('add sub', {3}, 'add', {4})
def _combine_zero_address(first, second, live):
    if not has_immediate(first, 2, 0) or not is_word(*first.args[:2]):
        return None
    temporary, source = first.args[:2]
    address, base, index, extend = second.args
    if (is_wide(address, base) and index == temporary and extend == Shift('uxtw', None, 'uxtw')
            and is_dead_scratch(temporary, live) and base.number != temporary.number):
        return (make('add', address, base, source, extend),), 'zero-address'
    return None


@_RULES.rule('uxtb uxth sxtb sxth', {2}, 'add', {3})
def _combine_extended_add(first, second, live):
    if not is_word(*first.args, *second.args):
        return None
    (extended, source), (destination, left, right) = first.args, second.args
    if right != extended or left == extended or not is_dead_scratch(extended, live):
        return None
    return (make('add', destination, left, source, first.op),), 'extended-add'


# UBFIZ + ORR cannot become BFI without proving the destination bit
# initially clear: ORR preserves a set bit when the inserted value is zero.


@_RULES.rule('dup', {2}, 'fmul', {3})
def _combine_multiply_by_lane(first, second, live):
    broadcast, source = first.args
    if (type(broadcast) is not Vec or type(source) is not Lane
            or any(type(arg) is not Vec or arg.arrangement != broadcast.arrangement for arg in second.args)):
        return None
    destination, left, right = second.args
    if (broadcast.arrangement not in {'2s', '4s', '2d'} or broadcast.arrangement[-1] != source.kind
            or right != broadcast or left == broadcast or not source.valid
            or not is_dead_vector(broadcast.number, live)):
        return None
    return (make('fmul', destination, left, source),), 'multiply-by-lane'


@_RULES.rule('ldr', {2}, 'dup', {2})
def _combine_replicated_load(first, second, live):
    load = _vector_load(first)
    if load is None:
        return None
    (data, base), (target, source) = load, second.args
    if (type(target) is Vec and target.arrangement[-1] == data.kind and target.arrangement != '1d'
            and source == Lane(data.number, data.kind, 0) and 16 <= data.number < 32
            and 16 <= target.number < 32
            and (data.number == target.number or data.number+32 not in live)):
        return (make('ld1r', f'{{{target.text}}}', f'[{base.text}]'),), 'replicate-load'
    return None


@_RULES.rule('and', {3}, 'cbz cbnz', {2})
def _combine_bit_branch(first, second, live):
    if not has_immediate(first, 2) or not is_gpr(*first.args[:2]):
        return None
    masked, source = first.args[:2]
    tested, label = second.args
    if tested != masked or type(label) is not Name or not label.text.startswith('.L') or not is_dead_scratch(masked, live):
        return None
    value = first.args[2].value
    if value > 0 and value & (value-1) == 0 and value.bit_length() <= register_bits(source):
        return (make('tbz' if second.op == 'cbz' else 'tbnz', source,
                     f'#{value.bit_length()-1}', label),), 'single-bit-test'
    return None


# Adjacent final commits can consume a producer directly. Read/modify/write
# operations implicitly read the original destination and therefore cannot be
# redirected by this rule.
@_RULES.rule(' '.join(PURE_GPR_OPS - MERGING_OPS), {2, 3, 4, 5}, 'mov', {2})
def _combine_commit(first, second, live):
    if not is_word(first.args[0], *second.args):
        return None
    destination, moved = second.args
    if moved != first.args[0] or destination == moved or not is_dead_scratch(moved, live):
        return None
    return (make(first.op, destination, *first.args[1:]),), 'direct-destination'


def _combine(first, second, live):
    """Return (replacement, rule) only for complete, shrinking local shapes."""
    rules = _RULES.select(first, second)
    if not rules:
        return None
    # A consumer may overwrite its temporary with the final result. Liveness
    # of that new value does not keep the producer's old scratch value alive.
    live = live - instruction_facts(second.text)[1]
    for rule in rules:
        combined = rule(first, second, live)
        if combined is not None:
            lines, name = combined
            return tuple(line if type(line) is str else line.text for line in lines), name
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
                first, second = map(parse, output[at:at + 2])
                # The consumer can replace the temporary with its result.
                after = live[at + 1] - facts[at + 1][1]
                for rule in _RULES.select(first, second):
                    if rule in (_combine_address, _combine_lane_moves) and replacement is None:
                        replacement = rule(first, second, after)
            if replacement is None:
                rewritten.append(output[at])
                at += 1
            else:
                rewritten.extend(inst.text for inst in replacement[0])
                at += 2
        if len(rewritten) == len(output):
            return output
        output = tuple(rewritten)


# Every triple rule receives the parsed body, a position with two instructions
# after it, and the registers live after the last of the three.
def _signed_accumulate(insts, at, live):
    """Fuse the wide arithmetic only; retain overflow, sticky Q and NZCV.

    Seed the old product destination with the signed addend, avoiding a write
    to either multiplicand. The removed temporary must die after the add.
    Both forms perform the same wrapping signed 64-bit multiply plus add.
    """
    product, extend, add = insts[at:at+3]
    if ((product.op, extend.op, add.op) != ('smull', 'sxtw', 'add')
            or (len(product.args), len(extend.args)) != (3, 2)):
        return None
    destination, left, right = product.args
    temporary, accumulator = extend.args
    if (add.args != (destination, destination, temporary) or not is_wide(destination, temporary)
            or not is_word(left, right, accumulator)
            or destination == temporary or not is_dead_scratch(temporary, live)
            or destination.number in {left.number, right.number, accumulator.number}):
        return None
    return (make('sxtw', destination, accumulator),
            make('smaddl', destination, left, right, destination))


def _tested_commit(insts, at, live):
    """Produce directly into a commit destination across its own TST.

    ``op wT, ...; tst wT, wT; mov wD, wT`` becomes ``op wD, ...; tst wD, wD``
    when wT is a dead scratch after the commit. The test sees the same value
    and sets the same flags. Read/modify/write producers are excluded.
    """
    producer, test, commit = insts[at:at+3]
    if test.op != 'tst' or commit.op != 'mov' or producer.op not in PURE_GPR_OPS - MERGING_OPS:
        return None
    if len(producer.args) < 2 or len(commit.args) != 2:
        return None
    destination, value = commit.args
    if (not is_word(destination, value) or producer.args[0] != value or test.args != (value, value)
            or destination == value or not is_dead_scratch(value, live)):
        return None
    return make(producer.op, destination, *producer.args[1:]), make('tst', destination, destination)


def _merge_nzcv_word(insts, at, live):
    """Publish NZCV into a word's top nibble with one bit-field insert.

    ``(word & 0x0fffffff) | flags`` equals BFXIL of the word's low 28 bits
    into ``flags`` when ``flags`` comes from MRS NZCV (bits 27:0 are zero).
    The masked word and the flags register must both die at the store.
    """
    mask, merge, store = insts[at:at+3]
    if (mask.op, merge.op) != ('and', 'orr') or store.op not in {'str', 'stur'}:
        return None
    if (len(merge.args), len(store.args)) != (3, 2) or not has_immediate(mask, 2, 0x0fffffff) or not is_word(*mask.args[:2], *merge.args):
        return None
    word = mask.args[0]
    data, memory = store.args
    flags = merge.args[2] if merge.args[1] == word else merge.args[1] if merge.args[2] == word else None
    if (flags is None or mask.args[1] != word or merge.args[0] != word or flags == word or data != word
            or type(memory) is not Mem or memory.writeback or memory.base.kind == 'w'
            or not (memory.offset is None or type(memory.offset) is Imm)
            or memory.base.number in {word.number, flags.number}
            or {word.number, flags.number} & live):
        return None
    # The flag register's reaching definition must be MRS NZCV in this
    # linear fragment; any label, unknown operation or other write rejects.
    for inst in reversed(insts[:at]):
        if inst.kind == 'empty':
            continue
        if inst.op == 'mrs' and inst.args == (Reg('x', flags.number), Name('nzcv')):
            return make('bfxil', flags, word, '#0', '#28'), make(store.op, flags, memory)
        uses, definitions, _ = instruction_facts(inst.text)
        if inst.kind != 'instruction' or uses == ALL_HOST_REGISTERS or flags.number in definitions:
            return None
    return None


_TRIPLES = ((_signed_accumulate, 'signed-wide-accumulate'), (_tested_commit, 'tested-destination'))

_ROUNDTRIP_PRESERVING = _NZCV_PRESERVING_OPS | PURE_GPR_OPS | frozenset(
    'umaddl smaddl ld1 st1 ld1r dup zip1 zip2 uzp1 uzp2 trn1 trn2 ext'.split())
_FORWARD_PRESERVING = (_NZCV_PRESERVING_OPS | PURE_GPR_OPS
                       | (_DEST - {'adds', 'subs', 'ands', 'bics', 'adcs', 'sbcs'})
                       | {'str', 'strb', 'strh', 'st1', 'st2', 'st3', 'st4'}) - {'mrs'}


def _strip_flag_roundtrip(lines):
    insts = [parse(line) for line in lines]
    saves = [i for i, inst in enumerate(insts) if flags_saved(inst) == 14]
    restores = [i for i, inst in enumerate(insts) if flags_restored(inst) == 14]
    if len(saves) != 1 or len(restores) != 1 or restores[0] <= saves[0]:
        return lines, False
    start, end = saves[0], restores[0]
    if any(14 in inst.registers or (inst.kind not in {'empty', 'label'}
                                    and inst.op not in _ROUNDTRIP_PRESERVING) for inst in insts[start+1:end]):
        return lines, False
    # The saved value must not have a second use after the restore either.
    if any(14 in inst.registers for inst in insts[end+1:]):
        return lines, False
    return (*lines[:start], *lines[start+1:end], *lines[end+1:]), True


def _forward_nzcv(lines):
    """Remove MSR only when its saved value equals the current host flags.

    Facts stay inside a linear segment. Joins, control transfers, unknown
    instructions and traps discard them; W/X definitions invalidate aliases.
    Nothing depends on guest flag liveness or relaxes an observation contract.
    """
    flags, saved, output, removed = 0, {}, [], 0
    for text in lines:
        inst = parse(text)
        if (read := flags_saved(inst)) is not None:
            saved[read] = flags
        elif (write := flags_restored(inst)) is not None:
            value = saved.get(write)
            if value is not None and value == flags:
                removed += 1
                continue
            if value is None:
                flags += 1
                saved.clear()
            else:
                flags = value
        elif inst.kind != 'empty':
            uses, definitions, _ = instruction_facts(text)
            if inst.op not in _FORWARD_PRESERVING or uses == ALL_HOST_REGISTERS:
                flags += 1
                saved.clear()
            else:
                for register in definitions:
                    saved.pop(register, None)
        output.append(text)
    return tuple(output), removed


def optimize_instruction(lines, *, fold_memory=True, live_out=frozenset()):
    """Shrink a PC body, retaining any caller-declared cross-PC live registers.

    Liveness numbers use GPR 0..31 and vector 32..63, with W/X and S/D/Q aliases
    sharing a number. The declaration augments the normal architectural exit.
    """
    output, counts = _optimize_instruction(tuple(lines), fold_memory, frozenset(live_out))
    return output, dict(counts)


# Region candidates measure the same bodies repeatedly, and bodies recur
# across functions.
@lru_cache(maxsize=8192)
def _optimize_instruction(lines, fold_memory, live_out):
    output, counts = lines, Counter()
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
        insts = [parse(line) for line in output]
        rewritten, changed, i = [], False, 0
        while i < len(output):
            if i+2 < len(output):
                for rule, name in _TRIPLES:
                    replacement = rule(insts, i, live[i+2])
                    if replacement is not None:
                        break
            else:
                replacement = None
            if replacement is not None:
                rewritten.extend(inst.text for inst in replacement)
                counts[name] += 1
                changed, i = True, i+3
                continue
            shuffle = combine_lane_copies(insts, i)
            if shuffle is not None:
                consumed, replacement, rule = shuffle
                rewritten.extend(inst.text for inst in replacement)
                if rule is not None:
                    counts[rule] += 1
                    changed = True
                i += consumed
                continue
            merged = _merge_nzcv_word(insts, i, live[i+2]) if i+2 < len(output) else None
            if merged is not None:
                rewritten.extend(inst.text for inst in merged)
                counts['nzcv-word-insert'] += 1
                changed, i = True, i+3
                continue
            if i+1 < len(output):
                combined = _combine(insts[i], insts[i+1], live[i+1])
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
