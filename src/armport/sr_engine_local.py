"""Optimize one guest instruction without sharing state across PCs."""

from collections import Counter
import re

from .sr_contract import GUEST_INDEX_TO_HOST_W
from .sr_decode import Mem, UnsupportedEncoding, decode
from .sr_decode_types import ElementList
from .sr_engine_ir import Lowering
from .sr_a64 import Imm, Mem as HostMem, Reg, instruction_code, is_gpr, lane_extract, lane_insert, make, parse
from .sr_instruction_optimizer import instruction_liveness, optimize_instruction
from .sr_instruction_shuffles import coalesce_vector_copies
from .sr_memory_alignment import SR_MEMORY_ALIGNMENT_BRK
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
            widened = _widen_memory(pc, result, f'.Lsr_wide_{pc.rva:08x}', body=body)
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


def _x12_transfer(inst):
    """(op, data register, offset) of an LDR/STR at ``[x12, #offset]``, or None."""
    if inst.op not in {'ldr', 'str'} or len(inst.args) != 2:
        return None
    data, memory = inst.args
    if (type(data) is not Reg or type(memory) is not HostMem or memory.base != Reg('x', 12) or memory.writeback
            or memory.extend is not None or type(memory.offset) is not Imm or memory.offset.value < 0):
        return None
    return inst.op, data, memory.offset.value


def _pair_transfers(lines, *, aligned32=False):
    output, index = [], 0
    transfers = [_x12_transfer(parse(line)) for line in lines]
    while index < len(lines):
        first = transfers[index]
        second = transfers[index+1] if index+1 < len(lines) else None
        if (first is not None and second is not None and first[0] == second[0]
                and first[1].kind == second[1].kind == 'q' and first[1] != second[1]
                and second[2] == first[2]+16 and first[2] % 16 == 0 and first[2] <= 1008
                and (not aligned32 or first[2] % 32 == 0)):
            output.append(make('ldp' if first[0] == 'ldr' else 'stp', first[1], second[1],
                               f'[x12, #{first[2]}]').text)
            index += 2
        else:
            output.append(lines[index])
            index += 1
    return tuple(output)


def _pair_aligned_d(pc, lines, chunks, load):
    """Pair odd-start VLD1/VST1 D lists without changing the source access PC."""
    if (getattr(pc, 'isa', None) != 'A32' or len(chunks) not in {2, 4}
            or chunks[0][2:4] != ('d', 1)):
        return None
    try:
        instruction = decode(pc.isa, pc.encoding)
    except UnsupportedEncoding:
        return None
    if (instruction.mnemonic != ('vld1' if load else 'vst1')
            or instruction.conditional or instruction.unpredictable is not None
            or len(instruction.operands) != 2):
        return None
    elements, memory = instruction.operands
    if (not isinstance(elements, ElementList) or elements.lane is not None
            or not isinstance(memory, Mem) or memory.base == 15 or memory.align not in {16, 32}
            or len(elements.regs) != len(chunks)):
        return None
    start = chunks[0][0]
    prefix = tuple(code for line in lines[:start] if (code := instruction_code(line)))
    if len(prefix) != 6:
        return None
    rebase, mask, check, trap, fault_pc, landing = prefix
    base = GUEST_INDEX_TO_HOST_W[memory.base]
    guard = re.fullmatch(r'cbz x17, (\.Lsr_alignment_ok_[0-9a-f]{8}_([0-9a-f]{8}))', check)
    if (guard is None or rebase != f'add x12, x28, {base}, uxtw'
            or mask != f'and x17, x12, #{memory.align - 1}'
            or (trap, fault_pc, landing) != (f'brk #{SR_MEMORY_ALIGNMENT_BRK}',
                                             f'.word 0x{guard[2]}', guard[1]+':')):
        return None
    first = elements.regs[0]
    if first % 2 != 1 or elements.regs != tuple(range(first, first+len(chunks))):
        return None
    scalar = []
    for i, d in enumerate(elements.regs):
        vector, lane = divmod(d, 2)
        address = f'[x12, #{8*i}]'
        if load:
            scalar.extend((f'ldr d16, {address}', f'mov v{vector}.d[{lane}], v16.d[0]'))
        else:
            scalar.extend((f'mov d16, v{vector}.d[{lane}]', f'str d16, {address}'))
    end = start + len(scalar)
    if lines[start:end] != tuple(scalar):
        return None
    live, _ = instruction_liveness(lines)
    if live[end-1] & {48, 49}:  # v16/v17 are private to the rewritten transfer.
        return None

    transfers = []
    for i in range(0, len(chunks), 2):
        vector = elements.regs[i] // 2
        address = f'[x12, #{8*i}]'
        # A 16-byte aligned D pair stays on one page. Process the pairs in
        # source order, committing the first pair before a possible fault on
        # the second page. The architectural alignment trap stays in place.
        if load:
            transfers.extend((f'ldp d16, d17, {address}', f'mov v{vector}.d[1], v16.d[0]',
                              f'mov v{vector+1}.d[0], v17.d[0]'))
        else:
            transfers.extend((f'mov d16, v{vector}.d[1]', f'stp d16, d{vector+1}, {address}'))
    paired = (*lines[:start], *transfers, *lines[end:])
    before = count_instructions(optimize_instruction(lines)[0])
    after = count_instructions(optimize_instruction(paired)[0])
    return (paired, before-after) if after < before else None


def _widen_memory(pc, result, label, *, body=None):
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
        found = (lane_insert if load else lane_extract)(parse(move))
        if found is None:
            index += 1
            continue
        lane, scalar = found if load else reversed(found)
        access = _x12_transfer(parse(transfer))
        if access is None or access[:2] != ('ldr' if load else 'str', scalar):
            index += 1
            continue
        chunks.append((index, lane.number, lane.kind, lane.index, access[2]))
        index += 2
    paired = _pair_aligned_d(pc, lines, chunks, load)
    if paired is not None:
        return paired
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
    if any(inst.args and is_gpr(inst.args[0]) and inst.args[0].number == 12
           for inst in map(parse, lines[start:])):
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
