"""Optimize one guest instruction without sharing state across PCs."""

from collections import Counter
import re

from .sr_engine_ir import Lowering, _EXTRACT, _INSERT
from .sr_instruction_optimizer import optimize_instruction
from .sr_instruction_shuffles import coalesce_vector_copies
from .sr_range_optimizer import count_instructions


def lower_instructions(pcs, bodies, results):
    """Optimize each existing PC body without private state between PCs.

    This path uses the current runtime context and SRCM layout. Whole-owner
    copies, delayed callbacks and helper substitution are unnecessary here.
    Qualification remains separate from source construction.
    """
    output, rules, counts = [], [], Counter()
    for pc, original in zip(pcs, bodies, strict=True):
        body, row = _local_instruction(pc, original, results.get(pc.rva), counts)
        output.append(body)
        rules.append(row)
    return Lowering(tuple(output), tuple(rules), dict(sorted(counts.items())))


def _local_instruction(pc, original, result, counts):
    from .sr_engine_lanes import rewrite_scalar_instruction
    body, row = tuple(original), []
    if (result is not None and result.control_kind == 'fallthrough'
            and result.trap_code is None):
        if result.memory_effects in (frozenset({'read'}), frozenset({'write'})):
            copies, groups = coalesce_vector_copies(body)
            if groups:
                counts['wide_vector_copy_groups'] += groups
                counts['wide_instructions_saved'] += count_instructions(body)-count_instructions(copies)
                body = copies
                row.append('whole-register-copy')
            widened = _widen_memory(result, f'.Lsr_wide_{pc.rva:08x}', body=body)
            if widened is not None:
                body, saved = widened
                counts['wide_memory_pcs'] += 1
                counts['wide_instructions_saved'] += saved
                row.append('whole-register-memory')
        scalar = rewrite_scalar_instruction(body)
        if scalar is not None and scalar[1] > 0:
            body, removed = scalar
            counts['lane_moves_removed'] += removed
            counts['lane_allocated_pcs'] += 1
            row.append('instruction-local-fp-registers')
    return body, tuple(row)


def local_instruction_cost(pc, body, result):
    """Static cost of the body a non-region PC actually receives.

    Region selection compares against this, not a less optimized local
    estimate; otherwise a region can win on paper and grow the owner.
    """
    local, _ = _local_instruction(pc, body, result, Counter())
    if result is not None:
        local = optimize_instruction(local)[0]
    return count_instructions(local)


def _pair_transfers(lines, *, aligned32=False):
    output, index = [], 0
    pattern = re.compile(r'(ldr|str) q(\d+), \[x12, #(\d+)\]')
    while index < len(lines):
        first = pattern.fullmatch(lines[index])
        second = pattern.fullmatch(lines[index+1]) if index+1 < len(lines) else None
        if (first is not None and second is not None and first[1] == second[1]
                and first[2] != second[2] and int(second[3]) == int(first[3])+16
                and int(first[3]) % 16 == 0 and int(first[3]) <= 1008
                and (not aligned32 or int(first[3]) % 32 == 0)):
            output.append(f'{"ldp" if first[1] == "ldr" else "stp"} q{first[2]}, q{second[2]}, [x12, #{first[3]}]')
            index += 2
        else:
            output.append(lines[index])
            index += 1
    return tuple(output)


def _widen_memory(result, label, *, body=None):
    if result is None or result.memory_effects not in (frozenset({'read'}), frozenset({'write'})):
        return None
    lines = result.lines if body is None else tuple(body)
    load = result.memory_effects == frozenset({'read'})
    chunks = []
    index = 0
    # Scalar S/D pairs are widened only when together they cover an entire
    # guest Q register. No sibling lane or output padding is overwritten.
    while index+1 < len(lines):
        first, second = lines[index:index+2]
        transfer, move = (first, second) if load else (second, first)
        lane = _INSERT.fullmatch(move) if load else _EXTRACT.fullmatch(move)
        if lane is None:
            index += 1
            continue
        if load:
            vector, kind, element, scratch = int(lane[1]), lane[2], int(lane[3]), int(lane[4])
        else:
            kind, scratch, vector, element = lane[1], int(lane[2]), int(lane[3]), int(lane[4])
        match = re.fullmatch(r'(ldr|str) '+kind+str(scratch)+r', \[x12, #(\d+)\]', transfer)
        if match is None or match[1] != ('ldr' if load else 'str'):
            index += 1
            continue
        chunks.append((index, vector, kind, element, int(match[2])))
        index += 2
    replacements = {}
    for at, item in enumerate(chunks):
        start, vector, kind, element, offset = item
        count, width = (4, 4) if kind == 's' else (2, 8)
        candidates = chunks[at:at+count]
        if element != 0 or len(candidates) != count:
            continue
        if candidates != [(start+2*i, vector, kind, i, offset+width*i) for i in range(count)]:
            continue
        replacements[start] = (2*count, f'{"ldr" if load else "str"} q{vector}, [x12, #{offset}]')
    if not replacements:
        return None
    low = min(chunks, key=lambda item: item[4])[4]
    high = max(offset+(4 if kind == 's' else 8) for _, _, kind, _, offset in chunks)
    if low != 0 or high > 256:
        return None
    start = min(replacements)
    # A conditional or branch label inside the widened suffix would be copied
    # into both fast and scalar paths, creating duplicate symbols. Keep such
    # bodies on their original path until a label-aware clone is available.
    if any(line.strip().endswith(':') for line in lines[start:]):
        return None
    # A page proof is tied to one host address. An unfamiliar template that
    # rebases x12 later cannot share it, even if its lane transfers match.
    if any(re.match(r'[a-z][a-z0-9.]* [wx]12(?:,|$)', line)
           for line in lines[start:]):
        return None
    # x12 is already the host address here. Window and host page boundaries
    # coincide; all supported hosts use pages at least 4096 bytes wide.
    aligned32 = 'and x17, x12, #31' in lines[:start]
    aligned = aligned32 or 'and x17, x12, #15' in lines[:start]
    aligned = aligned and all(item[4] % 16 == 0 for item in chunks if item[0] in replacements)
    guard = () if aligned else ('and x11, x12, #0xfff',
        f'add x11, x11, #{high-1}', f'tbnz x11, #12, {label}_scalar')
    fast, index = [], start
    while index < len(lines):
        if index in replacements:
            count, instruction = replacements[index]
            fast.append(instruction)
            index += count
        else:
            fast.append(lines[index])
            index += 1
    if not aligned or aligned32:
        # A pair is safe only when the full span is guarded, or its 32-byte
        # alignment proves that both Q transfers occupy the same host page.
        # 16-byte alignment alone does not establish this for a Q pair.
        fast = _pair_transfers(fast, aligned32=aligned32 and aligned)
    original_cost = count_instructions(lines[start:])
    fast_cost = count_instructions(fast)
    if aligned:
        return (*lines[:start], *fast), original_cost-fast_cost
    if len(guard)+fast_cost+1 >= original_cost:
        return None
    return ((*lines[:start], *guard, *fast, f'b {label}_done',
             f'{label}_scalar:', *lines[start:], f'{label}_done:'),
            original_cost-len(guard)-fast_cost-1)
