"""Fixed low-lane register layout for closed arithmetic regions.

The layout is published in x14/x17 while context bit 1 is set. Signal and
qualification snapshots can reconstruct guest lanes from v16-v31. Regions
with mixed-width aliases or excessive register pressure use ordinary lowering.
"""
import re

from .sr_engine_ir import _overlap
from .sr_engine_values import materialize_constant

_PUBLISH_LAYOUT = ('mov w11, #3', 'str w11, [x15, #12]')
_PUBLISH_LAYOUT_KEEP_STATUS = ('ldr w11, [x15, #12]', 'orr w11, w11, #2',
                               'str w11, [x15, #12]')
_DESCRIPTOR = re.compile(r'(movz|movk) (x14|x17), #(\d+)(?:, lsl #(16|32|48))?')


def _constant(register, value):
    lines = [f'movz {register}, #{value & 0xffff}']
    for shift in (16, 32, 48):
        part = (value >> shift) & 0xffff
        if part:
            lines.append(f'movk {register}, #{part}, lsl #{shift}')
    return tuple(lines)


def _read_descriptor(body, start, register):
    if start == len(body):
        return None
    head = _DESCRIPTOR.fullmatch(body[start])
    if head is None or head[1] != 'movz' or head[2] != register or head[4] is not None:
        return None
    at, value = start + 1, int(head[3])
    while at < len(body):
        keep = _DESCRIPTOR.fullmatch(body[at])
        if keep is None or keep[1] != 'movk' or keep[2] != register or keep[4] is None:
            break
        value |= int(keep[3]) << int(keep[4])
        at += 1
    # Compare against the complete allocator encoding. This excludes repeated
    # shifts, extra bits, and any instruction or label inside the construction.
    if value >> 56 or body[start:at] != _constant(register, value):
        return None
    return at, value


def compact_lane_layout(body):
    """Shorten the selected region's descriptors before layout is published."""
    body = tuple(body)
    for start, line in enumerate(body):
        if not line.startswith('movz x14, #'):
            continue
        low = _read_descriptor(body, start, 'x14')
        high = _read_descriptor(body, low[0], 'x17') if low else None
        if high is None:
            continue
        end = high[0]
        if (body[end:end+len(_PUBLISH_LAYOUT)] != _PUBLISH_LAYOUT and
                body[end:end+len(_PUBLISH_LAYOUT_KEEP_STATUS)] != _PUBLISH_LAYOUT_KEEP_STATUS):
            continue
        shorter = (*materialize_constant(64, low[1], 'x14'),
                   *materialize_constant(64, high[1], 'x17'))
        saved = end - start - len(shorter)
        if saved > 0:
            return (*body[:start], *shorter, *body[end:]), saved
    return body, 0


def lane_layout(homes, *, written_homes=None, preserve_status=False):
    """Allocate fixed low lanes and publish the ones stale in guest homes."""
    if len(homes) > 16 or any(_overlap(home, other)
            for i, home in enumerate(homes) for other in homes[i+1:]):
        return None
    written = set(homes) if written_homes is None else written_homes
    ordered = sorted(homes, key=lambda home: home not in written)
    assignment = {home: 16+index for index, home in enumerate(ordered)}
    descriptors = [127]*16
    prologue, epilogue = [], []
    for home, register in assignment.items():
        vector, kind, lane = home
        prologue.append(f'mov {kind}{register}, v{vector}.{kind}[{lane}]')
        if home in written:
            descriptors[register-16] = vector*(4 if kind == 's' else 2)+lane+(0 if kind == 's' else 64)
            epilogue.append(f'mov v{vector}.{kind}[{lane}], v{register}.{kind}[0]')
    if not epilogue:
        if not preserve_status:
            prologue.extend(('mov w11, #1', 'str w11, [x15, #12]'))
        return assignment, tuple(prologue), ()
    lo = sum(code << (7*i) for i, code in enumerate(descriptors[:8]))
    hi = sum(code << (7*i) for i, code in enumerate(descriptors[8:]))
    marker = _PUBLISH_LAYOUT_KEEP_STATUS if preserve_status else _PUBLISH_LAYOUT
    prologue.extend((*_constant('x14', lo), *_constant('x17', hi), *marker))
    return assignment, tuple(prologue), tuple(epilogue)


def fixed_register_body(shapes):
    homes = sorted({home for shape in shapes for home in (*shape.sources, shape.destination)})
    if any(_overlap(home, other) for i, home in enumerate(homes) for other in homes[i+1:]):
        return None
    # Intermediate values live separately from architectural guest values.
    # Even a signal between two operations of VMLA sees the old destination.
    intermediates = max(len(shape.operations)-1+
        (shape.operations[-1].destination != shape.output_register)
        for shape in shapes)
    if len(homes)+intermediates > 16:
        return None
    assignment, setup, stores = lane_layout(homes,
        written_homes={shape.destination for shape in shapes})
    temporary_pool = tuple(range(16+len(homes), 32))
    arithmetic = []
    for shape in shapes:
        mapping = dict(zip(shape.input_registers,
                           (assignment[home] for home in shape.sources), strict=True))
        for index, op in enumerate(shape.operations):
            original = op.destination
            arguments = [mapping[source] for source in op.sources]
            last = index == len(shape.operations)-1
            if last and original == shape.output_register:
                destination = assignment[shape.destination]
            else:
                destination = temporary_pool[index]
            arithmetic.append(f'{op.opcode} {shape.kind}{destination}, '+', '.join(
                f'{shape.kind}{source}' for source in arguments))
            mapping[original] = destination
        if shape.operations[-1].destination != shape.output_register:
            arithmetic.append(f'fmov {shape.kind}{assignment[shape.destination]}, '
                              f'{shape.kind}{mapping[shape.output_register]}')
    return setup, tuple(arithmetic), stores, len(homes)
