"""Patch re-entry recipes for regions whose hot code keeps guest parity.

A parity region writes every guest home at every source PC, like independent
code. Its only cross-PC host state is scratch derived from guest state: window
addresses, constants and FP scalars copied from guest lanes. A runtime patch
can therefore enter any member PC directly; re-entry first rebuilds the
scratch live at that PC from the recipes computed here. Any other live scratch
makes the region ineligible and it keeps its independent cold copies.
"""
import re
from collections import deque
from collections.abc import Mapping

from .sr_contract import HOST_W_TO_GUEST
from .sr_a64 import (ALL_HOST_REGISTERS, Imm, Lane, Name, Reg, Shift, Vec, has_immediate, instruction_code,
                     instruction_facts, host_registers, is_gpr, lane_extract, lane_insert, parse,
                     register_bits)

_GUEST_GPR = frozenset(int(name[1:]) for name in HOST_W_TO_GUEST)
# Window base, thread context, zero register and frame registers are never
# region scratch; guest V0-V15 are homes, V16-V31 are FP scratch.
_FIXED = frozenset({15, 18, 28, 29, 30, 31})
_GUEST_VECTOR = frozenset(range(32, 48))
_SCRATCH = ALL_HOST_REGISTERS - _GUEST_GPR - _FIXED - _GUEST_VECTOR
_LOCAL_BRANCHES = frozenset({'b', 'cbz', 'cbnz', 'tbz', 'tbnz'})
_GUEST_LABEL = re.compile(r'\.Lg_[0-9a-f]{8}')


def _local_target(inst):
    """The ``.L`` label a local branch names last, or None."""
    if (inst.op in _LOCAL_BRANCHES or inst.op.startswith('b.')) and inst.args:
        target = inst.args[-1]
        if type(target) is Name and target.text.startswith('.L'):
            return target.text
    return None


def _facts(code):
    """Host register uses/defs for the forms outside the optimizer's parser."""
    inst = parse(code)
    if inst.op == 'uxtw' and len(inst.args) == 2 and is_gpr(*inst.args):
        target, source = inst.args
        if (target.kind, source.kind) == ('x', 'w'):
            return frozenset({source.number}), frozenset({target.number}), True
    if (inst.op == 'movi' and has_immediate(inst, 1, 0) and type(inst.args[0]) is Vec
            and inst.args[0].arrangement == '2d'):
        return frozenset(), frozenset({inst.args[0].number + 32}), True
    if code in {'brk #32800', 'brk #32802'}:
        # A fatal alignment trap (32802: guest PC from the host map): the runtime reads only the address in x12
        # (guest homes are exact in a parity region).
        return frozenset({12}), frozenset(), False
    return instruction_facts(code, available=True)


def _views(code):
    """FP scratch reads as (register, bits); a bare vN form is a full read."""
    views = {}
    inst = parse(code)
    for arg in inst.args:
        for register in _registers_of(arg):
            if type(arg) is Reg and arg.kind in 'sd' or type(arg) is Lane and arg.kind in 'sd' and arg.index == 0:
                bits = {'s': 32, 'd': 64}[arg.kind]
            else:
                bits = 128
            views[register] = max(bits, views.get(register, 0))
    return views


def _registers_of(arg):
    """Vector registers an operand names, as 32..63."""
    return (register for register in host_registers(arg.text) if register >= 32)


def _slot(size, lane):
    bits = 32 if size == 's' else 64
    return lane * bits, (lane + 1) * bits


def _depends_on(recipe, register, slot=None):
    """Whether a write of a guest home (or one lane slot of it) stales a recipe."""
    kind = recipe[0]
    if kind in {'address', 'address32', 'word', 'gpr'}:
        return recipe[1] == register
    if kind == 'lane' and recipe[1] + 32 == register:
        if slot is None:
            return True
        low, high = _slot(recipe[2], recipe[3])
        return low < slot[1] and slot[0] < high
    return False


def _recipe(inst, state):
    """(target register, recipe or None) of an instruction recipes can describe."""
    if inst.op == 'add' and len(inst.args) == 4:
        target, window, base, extend = inst.args
        if (is_gpr(target, base) and target.kind == 'x' and window == Reg('x', 28) and base.kind == 'w'
                and extend == Shift('uxtw', None, 'uxtw')):
            if base.number in _GUEST_GPR:
                return target.number, ('address', base.number, 0)
            word = state.get(base.number, (None,))
            return target.number, ('address32', *word[1:]) if word[0] == 'word' else None
    if inst.op in {'add', 'sub'} and has_immediate(inst, 2) and is_gpr(*inst.args[:2]):
        target, source, immediate = inst.args
        amount = immediate.value * (1 if inst.op == 'add' else -1)
        old = state.get(source.number, (None,))
        recipe = None
        if target.kind == source.kind == 'w' and source.number in _GUEST_GPR:
            recipe = ('word', source.number, amount & 0xffffffff)
        elif target.kind == source.kind == 'x' and old[0] == 'address':
            recipe = ('address', old[1], old[2] + amount)
        return target.number, recipe
    if inst.op in {'movz', 'movn', 'movk'} and is_gpr(inst.args[0]) and type(inst.args[1]) is Imm:
        target, bits = inst.args[0], register_bits(inst.args[0])
        value, shift = inst.args[1].value, inst.args[2].amount if len(inst.args) == 3 else 0
        mask = (1 << bits) - 1
        if inst.op == 'movz':
            recipe = ('const', (value << shift) & mask, bits)
        elif inst.op == 'movn':
            recipe = ('const', ~(value << shift) & mask, bits)
        else:
            old = state.get(target.number)
            recipe = (('const', (old[1] & ~(0xffff << shift) | value << shift) & mask, bits)
                      if old is not None and old[0] == 'const' and old[2] == bits else None)
        return target.number, recipe
    if inst.op == 'fmov' and len(inst.args) == 2 and is_gpr(inst.args[1]) and type(inst.args[0]) is Reg:
        target, source = inst.args
        if target.kind in 'sd':
            matched = source.number in _GUEST_GPR and (target.kind, source.kind) in {('s', 'w'), ('d', 'x')}
            return target.number + 32, ('gpr', source.number, target.kind) if matched else None
    if extract := lane_extract(inst):
        target, lane = extract
        return (target.number + 32,
                ('lane', lane.number, lane.kind, lane.index) if lane.number < 16 and lane.valid else None)
    return None


def _step(code, state):
    """Apply one host instruction to the scratch recipe state."""
    uses, defs, _ = _facts(code)
    if not defs and uses == ALL_HOST_REGISTERS:
        return False
    inst = parse(code)
    found = _recipe(inst, state)
    if found is not None:
        target, recipe = found
        _kill(defs, state)
        if target in _SCRATCH and recipe is not None:
            state[target] = recipe
        return True
    if insert := lane_insert(inst):
        lane, source = insert
        if lane.number < 16 and source.number + 32 in _SCRATCH:
            _invalidate_home(lane.number + 32, state, _slot(lane.kind, lane.index))
            state[source.number + 32] = ('lane', lane.number, lane.kind, lane.index)
            return True
    _kill(defs, state)
    return True


def _kill(defs, state):
    for register in defs:
        state.pop(register, None)
        if register in _GUEST_GPR or register in _GUEST_VECTOR:
            _invalidate_home(register, state)


def _invalidate_home(register, state, slot=None):
    for scratch, recipe in tuple(state.items()):
        if _depends_on(recipe, register, slot):
            del state[scratch]


LAST_UNSAFE = None


def _unsafe(reason, code):
    """Record why the latest region failed (diagnostics only)."""
    global LAST_UNSAFE
    LAST_UNSAFE = reason, code


def _lines(body):
    return [code for line in body if (code := instruction_code(line))]


def _loop_liveness(successors, uses, kills):
    """Resolve live-ins across guest backedges after local def/use analysis."""
    count = len(successors)
    predecessors = [[] for _ in range(count+1)]
    for member, edges in enumerate(successors):
        for target in edges:
            predecessors[target].append(member)
    live = [set() for _ in range(count+1)]
    pending = deque(reversed(range(count)))
    queued = set(pending)
    while pending:
        member = pending.popleft()
        queued.remove(member)
        outgoing = set().union(*(live[target] for target in successors[member]))
        needed = uses[member] | (outgoing-kills[member])
        if needed != live[member]:
            live[member] = needed
            for source in predecessors[member]:
                if source not in queued:
                    queued.add(source)
                    pending.append(source)
    return live


def region_recipes(bodies, exit_label):
    """Per member: scratch recipes live at its hot entry, or None if unsafe.

    ``bodies`` are the members' hot bodies in source order; the first carries
    the region setup. Members allow forward intra-member skips and direct local guest edges.
    Scratch is dead at the region exit.
    """
    flat, conditional, ranges, successors = [], [], [], []
    last = int(exit_label[5:], 16) if re.fullmatch(r'\.Lge_[0-9a-f]{8}', exit_label) else None
    targets = {} if last is None else {
        f'.Lg_{last-4*(len(bodies)-1-i):08x}': i for i in range(len(bodies))}
    has_backedge = False
    for member, body in enumerate(bodies):
        begin = len(flat)
        edges = {member + 1}
        codes = _lines(body)
        insts = [parse(code) for code in codes]
        labels = {inst.label: at for at, inst in enumerate(insts) if inst.kind == 'label'}
        pending = set()
        for at, (code, inst) in enumerate(zip(codes, insts)):
            if inst.kind == 'label':
                pending.discard(inst.label)
                continue
            target, op = _local_target(inst), inst.op
            if op in {'bl', 'blr', 'br', 'ret', 'svc', 'hvc', 'smc'} or (
                    (op in _LOCAL_BRANCHES or op.startswith('b.'))
                    and not target):
                return _unsafe('branch', code)
            if code.startswith('.') and not (
                    code.startswith('.word ') and at and codes[at - 1] == 'brk #32800' and pending):
                return _unsafe('directive', code)
            if target and op != 'b' and labels.get(target, -1) > at:
                flat.append(code); conditional.append(bool(pending))
                pending.add(target)
                continue
            if target and len(inst.args) == 1 and _GUEST_LABEL.fullmatch(target):
                destination = targets.get(target, -1)
                final = at == len(codes) - 1 and not pending
                guarded = (at == len(codes) - 2 and len(pending) == 1
                           and codes[-1][:-1] in pending and codes[-1].endswith(':'))
                if destination < 0 or not (final or guarded):
                    return _unsafe('guest-branch', code)
                has_backedge |= destination <= member
                if final and op == 'b':
                    edges.clear()
                edges.add(destination)
                flat.append(code); conditional.append(bool(pending))
                continue
            if target and not (at == len(codes) - 1 and op == 'b'
                               and ((member == len(bodies) - 1 and target == exit_label)
                                    or (member + 1 < len(bodies)
                                        and _lines(bodies[member + 1])[:1] == [target + ':']))):
                return _unsafe('branch', code)
            flat.append(code); conditional.append(bool(pending))
        ranges.append((begin, len(flat)))
        successors.append(edges)
    # A predicated definition cannot kill a live-in.
    entry_live = [set() for _ in range(len(bodies) + 1)]
    uses_at_entry, kills_at_entry = [], []
    for member in reversed(range(len(bodies))):
        live = (set() if has_backedge
                else set().union(*(entry_live[target] for target in successors[member])))
        kills = set()
        begin, end = ranges[member]
        for at in reversed(range(begin, end)):
            code = flat[at]
            uses, defs, _ = _facts(code)
            if uses == ALL_HOST_REGISTERS and not defs:
                if _local_target(parse(code)) is None:
                    return _unsafe('opaque', code)
                uses = set()
            if not conditional[at]:
                live -= defs
                kills |= defs
            live |= uses & _SCRATCH
        entry_live[member] = live
        uses_at_entry.append(live)
        kills_at_entry.append(kills)
    if has_backedge:
        entry_live = _loop_liveness(successors, uses_at_entry[::-1], kills_at_entry[::-1])

    def propagate(member, state, *, check_widths):
        begin, end = ranges[member]
        for at in range(begin, end):
            code = flat[at]
            uses, defs, _ = _facts(code)
            if check_widths:
                for register, bits in _views(code).items():
                    recipe = state.get(register)
                    if (register in _SCRATCH and recipe is not None and recipe[0] in {'lane', 'gpr'}
                            and bits > {'s': 32, 'd': 64}[recipe[2]] and register in uses):
                        return _unsafe('wide-lane', code)
            if conditional[at]:
                _kill(defs, state)
            elif not _step(code, state):
                return _unsafe('step', code)
        return state

    incoming = [{}] + [None] * len(bodies)

    def merge_successors(member, state):
        for target in successors[member]:
            if target == len(bodies):
                continue
            previous = incoming[target]
            merged = state if previous is None else {
                register: recipe for register, recipe in previous.items() if state.get(register) == recipe}
            if merged != previous:
                incoming[target] = merged
                yield target

    if has_backedge:
        # The entry has a permanent empty predecessor. Reprocessing a
        # member after a join can only remove facts from established inputs.
        pending = deque([0])
        queued = {0}
        while pending:
            member = pending.popleft()
            queued.remove(member)
            state = propagate(member, dict(incoming[member]), check_widths=False)
            if state is None:
                return None
            for target in merge_successors(member, state):
                if target not in queued:
                    queued.add(target)
                    pending.append(target)
        if any(row is None for row in incoming[:-1]):
            return _unsafe('unreachable', 'loop member')

    recipes = []
    for member, needed in enumerate(entry_live[:-1]):
        state = dict(incoming[member] or {})
        if missing := sorted(needed - state.keys()):
            return _unsafe('missing', f'member {member} r{missing[0]}')
        recipes.append(tuple(sorted((register, state[register]) for register in needed)))
        state = propagate(member, state, check_widths=True)
        if state is None:
            return None
        if not has_backedge:
            for _ in merge_successors(member, state):
                pass
    return tuple(recipes)


# Keep the trap and island ABI registers reserved.
_RUNTIME_SCRATCH = frozenset({12, 16, 17})
REENTRY_RULES = frozenset({'reentrant-guest-values', 'reentrant-low-lanes'})


def _encodable(register, recipe):
    if register in _RUNTIME_SCRATCH:
        return False
    kind = recipe[0]
    if kind == 'address':
        return -4095 <= recipe[2] <= 4095
    if kind in {'address32', 'word'}:
        return recipe[2] <= 4095 or recipe[2] >= (1 << 32) - 4095
    return kind in {'const', 'lane', 'gpr'}


def reentry_recipes(bodies, exit_label):
    """Return live scratch recipes if every row can be emitted by the planner."""
    recipes = region_recipes(bodies, exit_label)
    if recipes is not None:
        for row in recipes:
            if not all(_encodable(register, recipe) for register, recipe in row):
                return _unsafe('encoding', str(row))
        from .sr_vfp_layout import reentrant_under_layout
        if not reentrant_under_layout(bodies, recipes):
            return _unsafe('vfp-layout', exit_label)
    return recipes


def _signed(value):
    return value - (1 << 32) if value >= 1 << 31 else value


def _add(destination, source, amount):
    if not amount:
        return ()
    return (f'{"add" if amount > 0 else "sub"} {destination}, {source}, #{abs(amount)}',)


def reentry_assembly(row):
    """Reference A64 for one re-entry row; sr_mod_patch emits these words.

    Each recipe writes its scratch register. Guest homes and NZCV are preserved.
    """
    lines = []
    for register, recipe in row:
        kind = recipe[0]
        if kind == 'address':
            lines += [f'add x{register}, x28, w{recipe[1]}, uxtw',
                      *_add(f'x{register}', f'x{register}', recipe[2])]
        elif kind == 'address32':
            amount = _signed(recipe[2])
            lines += ([*_add(f'w{register}', f'w{recipe[1]}', amount),
                       f'add x{register}, x28, w{register}, uxtw'] if amount
                      else [f'add x{register}, x28, w{recipe[1]}, uxtw'])
        elif kind == 'word':
            lines += (_add(f'w{register}', f'w{recipe[1]}', _signed(recipe[2]))
                      or (f'mov w{register}, w{recipe[1]}',))
        elif kind == 'const':
            value, bits = recipe[1], recipe[2]
            name = f'{"w" if bits == 32 else "x"}{register}'
            parts = [shift for shift in range(0, bits, 16) if (value >> shift) & 0xffff] or [0]
            lines += [f'{"movz" if at == 0 else "movk"} {name}, #{(value >> shift) & 0xffff}'
                      + (f', lsl #{shift}' if shift else '') for at, shift in enumerate(parts)]
        elif kind == 'lane':
            home, size, lane = recipe[1:]
            lines.append(f'mov {size}{register - 32}, v{home}.{size}[{lane}]')
        elif kind == 'gpr':
            lines.append(f'fmov {recipe[2]}{register - 32}, {"w" if recipe[2] == "s" else "x"}{recipe[1]}')
        else:
            raise ValueError(f'SR_REENTRY: unknown recipe {kind}')
    return tuple(lines)


def reentry_groups(records):
    """Yield complete A32 regions and validate their map membership."""
    groups = {}
    for record in records:
        rules = set(record.get('engine_lowering', {}).get('rules', ()))
        reentry = record.get('engine_reentry')
        if 'engine_reentry' not in record and not rules & REENTRY_RULES:
            continue
        if (len(rules & REENTRY_RULES) != 1 or not isinstance(reentry, Mapping)
                or record.get('engine_lowering', {}).get('version') != 'region-v2'
                or 'engine_region' in record or record.get('isa') != 'A32'
                or record.get('size') != 4 or type(record.get('rva')) is not int
                or type(reentry.get('entry_rva')) is not int
                or type(reentry.get('last_rva')) is not int
                or not isinstance(reentry.get('recipes'), (list, tuple))):
            raise ValueError('SR_REENTRY_INVALID_MEMBER')
        groups.setdefault((record['function'], reentry['entry_rva']), []).append(record)
    for (_, entry), members in groups.items():
        members.sort(key=lambda record: record['rva'])
        first = members[0]
        last = members[-1]['rva']
        basis = first['guest_pc'] - first['rva']
        for index, member in enumerate(members):
            reentry = member['engine_reentry']
            if (reentry['last_rva'] != last or member['rva'] != entry + 4 * index
                    or member['guest_pc'] - member['rva'] != basis
                    or (index and member['host_start'] != members[index - 1]['host_end'])):
                raise ValueError('SR_REENTRY_NONCONTIGUOUS_MEMBERS')
        yield members


# SRCM v6. Head bytes hold kind, destination, source, and scalar width.
_RECIPE_KINDS = {'address': 1, 'address32': 2, 'word': 3,
                 'const': 4, 'lane': 5, 'gpr': 6}
_ENCODING_GPR = frozenset({4, 5, 6, 7, 8, 11, 13, 14})
_U32 = (1 << 32) - 1


def recipe_destination(head, value, extra):
    """Validate a packed recipe and return its destination in recipe order."""
    kind, dest, source, width = ((head >> shift) & 255 for shift in range(0, 32, 8))
    integer = dest in _ENCODING_GPR
    fp = 16 <= dest <= 31 and width in {32, 64}
    if kind in {1, 2, 3}:
        valid = (integer and source in _GUEST_GPR and width == extra == 0
                 and abs(_signed(value)) <= 4095)
    elif kind == 4:
        valid = integer and source == 0 and (width == 64 or (width == 32 and extra == 0))
    elif kind == 5:
        valid = fp and source < 16 and value < 128 // width and extra == 0
    elif kind == 6:
        valid = fp and source in _GUEST_GPR and value == extra == 0
    else:
        valid = False
    if not valid:
        raise ValueError('SR_REENTRY_INVALID_RECIPE')
    return dest + (32 if kind in {5, 6} else 0)


def encode_recipes(row):
    """Encode a row and require strictly ordered, distinct destinations."""
    previous = -1
    for register, (kind, *args) in row:
        source = width = value = extra = 0
        if kind in {'address', 'address32', 'word'}:
            source, offset = args
            lower, upper = (-4095, 4095) if kind == 'address' else (0, _U32)
            if type(offset) is not int or not lower <= offset <= upper:
                raise ValueError('SR_REENTRY_INVALID_OFFSET')
            value = offset & _U32
        elif kind == 'const':
            constant, width = args
            if width not in {32, 64} or not 0 <= constant < (1 << width):
                raise ValueError('SR_REENTRY_INVALID_CONSTANT')
            value, extra = constant & _U32, constant >> 32
        elif kind in {'lane', 'gpr'}:
            if kind == 'lane':
                source, size, value = args
            else:
                source, size = args
            width = {'s': 32, 'd': 64}[size]
        destination = register - (32 if kind in {'lane', 'gpr'} else 0)
        if not all(type(v) is int and 0 <= v < 256 for v in (destination, source, width)):
            raise ValueError('SR_REENTRY_INVALID_FIELD')
        head = _RECIPE_KINDS[kind] | destination << 8 | source << 16 | width << 24
        if type(value) is not int or not 0 <= value <= _U32 or recipe_destination(head, value, extra) <= previous:
            raise ValueError('SR_REENTRY_INVALID_RECIPE_ORDER')
        previous = register
        yield head, value, extra
