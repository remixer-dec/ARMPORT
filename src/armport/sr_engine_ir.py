"""Shared scalar expression shapes and exact SIMD packing primitives."""
from dataclasses import dataclass, field
from functools import cache
import re
from .sr_fp_status_asm import fp_status_lines

_EXTRACT = re.compile(r'mov ([sd])(\d+), v(\d+)\.\1\[(\d+)\]$')
_INSERT = re.compile(r'mov v(\d+)\.([sd])\[(\d+)\], v(\d+)\.\2\[0\]$')
VECTOR_ARITHMETIC = frozenset({"fadd", "fsub", "fmul", "fdiv", "fabs", "fneg", "fsqrt"})
_SCALAR_ARITY = {
    "fabs": 1, "fneg": 1, "fsqrt": 1,
    "fadd": 2, "fsub": 2, "fmul": 2, "fnmul": 2, "fdiv": 2,
    "fmadd": 3, "fmsub": 3, "fnmadd": 3, "fnmsub": 3,
}


PATCHABLE_REGION_GUARD_WORDS = 1


def patchable_region_guard(entry_rva: int) -> tuple[str, ...]:
    """A patch transaction can replace the entry NOP with B to its cold PC."""
    return (f'sr_region_guard_{entry_rva:08x}:', 'nop')


def region_cold_label(rva: int, family: str) -> str:
    return f'.Lsr_{family}_cold_{rva:08x}'


def patchable_region_metadata(pc, first, last, *, following=None):
    metadata = dict(entry_rva=first.rva, last_rva=last.rva,
                    cold_symbol=f'sr_region_cold_{pc.rva:08x}')
    if pc.rva == first.rva:
        metadata['guard_symbol'] = f'sr_region_guard_{first.rva:08x}'
        if following is not None:
            metadata.update(observation_symbol=f'sr_region_observed_{first.rva:08x}',
                            observation_rva=following.rva, observation_isa=following.isa,
                            observation_size=following.size)
    return metadata


def force_cold_region_guards(lines):
    """Render the patched branch for host replay of a cold region."""
    output = []
    for line in lines:
        previous = output[-1].strip() if output else ''
        if previous.startswith('sr_region_guard_') and previous.endswith(':'):
            if line.strip() != 'nop':
                raise ValueError('SR_REGION_GUARD: expected patchable NOP')
            line = 'b ' + previous[:-1].replace('sr_region_guard_', 'sr_region_cold_', 1)
        output.append(line)
    return tuple(output)


@dataclass(frozen=True)
class ScalarOp:
    opcode: str
    destination: int
    sources: tuple[int, ...]


@dataclass(frozen=True)
class ScalarGraph:
    kind: str
    sources: tuple
    destination: tuple
    input_registers: tuple[int, ...]
    operations: tuple[ScalarOp, ...]
    output_register: int

    @property
    def signature(self):
        return self.kind, self.input_registers, self.operations, self.output_register


def _scalar_graph(result):
    """A complete ordered scalar expression, including nonfused accumulates."""
    if (result is None or not result.fp_status_commit or result.control_kind != 'fallthrough'
            or result.trap_code is not None
            or result.memory_effects != frozenset({'none'})):
        return None
    status = fp_status_lines()
    if result.lines[-len(status):] != status:
        return None
    value = result.lines[:-len(status)]
    extracts = []
    while len(extracts) < len(value) and (match := _EXTRACT.fullmatch(value[len(extracts)])):
        extracts.append(match)
    if not extracts or len(value) <= len(extracts)+1:
        return None
    insert = _INSERT.fullmatch(value[-1])
    if insert is None:
        return None
    kind = insert[2]
    if (not 0 <= int(insert[1]) < 16 or not 0 <= int(insert[3]) < (4 if kind == 's' else 2)
            or any(not 16 <= int(m[2]) < 24 or not 0 <= int(m[3]) < 16
                   or not 0 <= int(m[4]) < (4 if m[1] == 's' else 2) for m in extracts)):
        return None
    defined = {int(m[2]) for m in extracts}
    operations = []
    for op in result.ops[len(extracts):-len(status)-1]:
        arity = _SCALAR_ARITY.get(op.op)
        if (op.kind != "instruction" or arity is None or len(op.operands) != arity + 1
                or op.leading or op.trailing or op.comment or op.separator != " "):
            return None
        registers = []
        for index, token in enumerate(op.operands):
            prefix = (" " if index else "") + kind
            if not token.startswith(prefix) or not token[len(prefix):].isdecimal():
                return None
            registers.append(int(token[len(prefix):]))
        destination, *sources = registers
        if not 16 <= destination < 24 or any(source not in defined for source in sources):
            return None
        defined.add(destination)
        operations.append(ScalarOp(op.op, destination, tuple(sources)))
    if int(insert[4]) not in defined or any(m[1] != kind for m in extracts):
        return None
    return ScalarGraph(kind, tuple((int(m[3]), m[1], int(m[4])) for m in extracts),
        (int(insert[1]), kind, int(insert[3])), tuple(int(m[2]) for m in extracts),
        tuple(operations), int(insert[4]))


@dataclass(frozen=True)
class Lowering:
    bodies: tuple[tuple[str, ...], ...]
    rules: tuple[tuple[str, ...], ...]
    counts: dict[str, int]
    regions: dict = field(default_factory=dict)
    cold_bodies: dict = field(default_factory=dict)
    # Members of re-entrant regions (sr_engine_remat): no cold copy.
    reentry: dict = field(default_factory=dict)


@dataclass(frozen=True)
class BulkRegion:
    first: int
    last: int
    fixed_registers: bool
    scalar_label: str


def common_path_savings(counts):
    """Static trap-disabled path delta, including guards and region exits."""
    return (counts.get('static_common_path_before', 0)-counts.get('static_common_path_after', 0)
        +counts.get('promoted_common_path_saved', 0)+counts.get('lane_moves_removed', 0)
        +counts.get('wide_instructions_saved', 0)+counts.get('compare_instructions_saved', 0)
        +counts.get('neon_common_path_saved', 0)
        +counts.get('native_simd_common_path_saved', 0)
        +counts.get('adjacent_memory_common_path_saved', 0)
        +counts.get('address_value_common_path_saved', 0)
        +counts.get('status_marker_common_path_saved', 0)
        +counts.get('lazy_common_path_saved', 0)+counts.get('legacy_common_path_saved', 0))


def simd_schedule_score(counts):
    """Conservative allocation heuristic, not a cycle prediction.

    The opt-in region backend targets Android, not the build host. POCO A76
    measurements favour arithmetic packing more than local Apple-host timing:
    full matrix DAGs beat scalar by 19--25% despite more static instructions.
    Value arithmetic at thirteen routing units. Atomic vector regions also
    add FPSR observations that scalar register intervals avoid; charge sixteen
    extra units per boundary for that system-register dependency. These are
    selection weights, not measured cycles or a performance guarantee. All
    terms depend on emitted operations, never source addresses.
    """
    return (common_path_savings(counts)
            +12*counts.get('native_simd_arithmetic_removed', 0)
            -16*counts.get('native_simd_entry_status_observers', 0))


def _overlap(a, b):
    av, ak, al = a
    bv, bk, bl = b
    aw, bw = (4 if ak == 's' else 8), (4 if bk == 's' else 8)
    return av == bv and al * aw < (bl + 1) * bw and bl * bw < (al + 1) * aw


class PackedValues:
    """Disposable vector values; architectural guest outputs stay written through."""
    def __init__(self):
        self.values = {}
        self.hits = 0

    def clear(self):
        self.values.clear()

    def lookup(self, homes, kind):
        key = kind, tuple(homes)
        if key not in self.values:
            return None
        register = self.values.pop(key)
        self.values[key] = register
        self.hits += 1
        return register

    def retain(self, homes, kind, source):
        for key in list(self.values):
            if any(_overlap(written, cached) for written in homes for cached in key[1]):
                del self.values[key]
        used = set(self.values.values())
        register = next((r for r in range(24, 32) if r not in used), None)
        if register is None:
            first = next(iter(self.values))
            register = self.values.pop(first)
        self.values[kind, tuple(homes)] = register
        return f'mov v{register}.16b, v{source}.16b'


def _gather(register, homes, kind, cache=None):
    arrangement = '4s' if kind == 's' else '2d'
    width = 4 if kind == 's' else 2
    if cache is not None and (cached := cache.lookup(homes, kind)) is not None:
        return (), f'v{cached}.{arrangement}'
    # Full naturally ordered homes need no gather at all.
    if len(homes) == width and all(home == (homes[0][0], kind, i) for i, home in enumerate(homes)):
        return (), f'v{homes[0][0]}.{arrangement}'
    vector, _, lane = homes[0]
    lines = [f'dup v{register}.{arrangement}, v{vector}.{kind}[{lane}]']
    for index, (vector, _, lane) in enumerate(homes[1:], 1):
        if homes[index] != homes[0]:
            lines.append(f'mov v{register}.{kind}[{index}], v{vector}.{kind}[{lane}]')
    if kind == 's' and len(homes) == 3 and all(home == (homes[0][0], kind, i) for i, home in enumerate(homes)):
        prefix = (f'mov v{register}.16b, v{homes[0][0]}.16b',
                  f'mov v{register}.s[3], v{homes[0][0]}.s[0]')
        if len(prefix) < len(lines):
            lines = list(prefix)
    return tuple(lines), f'v{register}.{arrangement}'


def scalar_graph_lookup(results):
    """Reuse the admitted scalar expression across vector passes for one owner."""
    @cache
    def lookup(rva):
        return _scalar_graph(results.get(rva))

    return lookup


def pack_scalar_graphs(shapes, *, cache=None):
    if not shapes or any(shape is None for shape in shapes):
        return None
    kind = shapes[0].kind
    if not 2 <= len(shapes) <= (4 if kind == 's' else 2):
        return None
    if any(shape.signature != shapes[0].signature for shape in shapes):
        return None
    if any(op.opcode not in VECTOR_ARITHMETIC for op in shapes[0].operations):
        # AArch64 has no vector FNMUL or four-operand FMADD. Keep the exact
        # scalar expression; never emulate it with an unproved reassociation.
        return None
    destinations = [shape.destination for shape in shapes]
    for index, destination in enumerate(destinations):
        if any(_overlap(destination, other) for other in destinations[index+1:]):
            return None
        if any(_overlap(destination, source) for at, other in enumerate(shapes)
               if at != index for source in other.sources):
            return None
    arity = len(shapes[0].sources)
    lines, operands = [], []
    for index in range(arity):
        gather, operand = _gather(shapes[0].input_registers[index],
                                  tuple(shape.sources[index] for shape in shapes), kind, cache)
        lines.extend(gather)
        operands.append(operand)
    arrangement = '4s' if kind == 's' else '2d'
    registers = dict(zip(shapes[0].input_registers, operands, strict=True))
    for op in shapes[0].operations:
        destination = f'v{op.destination}.{arrangement}'
        args = [registers[source] for source in op.sources]
        lines.append(f'{op.opcode} {destination}, '+', '.join(args))
        registers[op.destination] = destination
    width = 4 if kind == 's' else 2
    if len(destinations) == width and all(home == (destinations[0][0], kind, i) for i, home in enumerate(destinations)):
        lines.append(f'mov v{destinations[0][0]}.16b, v{shapes[0].output_register}.16b')
    elif kind == 's' and len(destinations) == 3 and all(home == (destinations[0][0], kind, i) for i, home in enumerate(destinations)):
        lines.extend((f'mov v{destinations[0][0]}.d[0], v{shapes[0].output_register}.d[0]',
                      f'mov v{destinations[0][0]}.s[2], v{shapes[0].output_register}.s[2]'))
    else:
        for index, (vector, _, lane) in enumerate(destinations):
            lines.append(f'mov v{vector}.{kind}[{lane}], v{shapes[0].output_register}.{kind}[{index}]')
    if cache is not None:
        lines.append(cache.retain(destinations, kind, shapes[0].output_register))
    lines.extend(fp_status_lines())
    # Padding lanes duplicate a real operation, hence add no new sticky flags.
    # Trap-enabled code always executes the complete scalar original instead.
    return tuple(lines)
