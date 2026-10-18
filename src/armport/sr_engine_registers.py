"""Fixed low-lane register layout for closed arithmetic regions.

The layout is published in x14/x17 while context bit 1 is set. Signal and
qualification snapshots can reconstruct guest lanes from v16-v31. Regions
with mixed-width aliases or excessive register pressure use ordinary lowering.
"""
from .sr_engine_ir import _SCALAR_OP, _overlap


def _constant(register, value):
    lines = [f'movz {register}, #{value & 0xffff}']
    for shift in (16, 32, 48):
        part = (value >> shift) & 0xffff
        if part:
            lines.append(f'movk {register}, #{part}, lsl #{shift}')
    return tuple(lines)


def lane_layout(homes, *, written_homes=None, preserve_status=False):
    """Publish a fixed, nonoverlapping subset of architectural low lanes."""
    if len(homes) > 16 or any(_overlap(home, other)
            for i, home in enumerate(homes) for other in homes[i+1:]):
        return None
    assignment = {home: 16+index for index, home in enumerate(homes)}
    descriptors = [127]*16
    prologue, epilogue = [], []
    for home, register in assignment.items():
        vector, kind, lane = home
        descriptors[register-16] = vector*(4 if kind == 's' else 2)+lane+(0 if kind == 's' else 64)
        prologue.append(f'mov {kind}{register}, v{vector}.{kind}[{lane}]')
        if written_homes is None or home in written_homes:
            epilogue.append(f'mov v{vector}.{kind}[{lane}], v{register}.{kind}[0]')
    lo = sum(code << (7*i) for i, code in enumerate(descriptors[:8]))
    hi = sum(code << (7*i) for i, code in enumerate(descriptors[8:]))
    marker = (('ldr w11, [x15, #12]', 'orr w11, w11, #2') if preserve_status
              else ('mov w11, #3',))
    prologue.extend((*_constant('x14', lo), *_constant('x17', hi),
                     *marker, 'str w11, [x15, #12]'))
    return assignment, tuple(prologue), tuple(epilogue)


def fixed_register_body(shapes):
    homes = sorted({home for shape in shapes for home in (*shape.sources, shape.destination)})
    if any(_overlap(home, other) for i, home in enumerate(homes) for other in homes[i+1:]):
        return None
    # Intermediate values live separately from architectural guest values.
    # Even a signal between two operations of VMLA sees the old destination.
    intermediates = max(len(shape.operations)-1+
        (int(_SCALAR_OP.fullmatch(shape.operations[-1])[3]) != shape.output_register)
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
        for index, line in enumerate(shape.operations):
            op = _SCALAR_OP.fullmatch(line)
            original = int(op[3])
            arguments = [mapping[int(argument[1:])] for argument in op[4].split(', ')]
            last = index == len(shape.operations)-1
            if last and original == shape.output_register:
                destination = assignment[shape.destination]
            else:
                destination = temporary_pool[index]
            arithmetic.append(f'{op[1]} {shape.kind}{destination}, '+', '.join(
                f'{shape.kind}{source}' for source in arguments))
            mapping[original] = destination
        if int(op[3]) != shape.output_register:
            arithmetic.append(f'fmov {shape.kind}{assignment[shape.destination]}, '
                              f'{shape.kind}{mapping[shape.output_register]}')
    return setup, tuple(arithmetic), stores, len(homes)
