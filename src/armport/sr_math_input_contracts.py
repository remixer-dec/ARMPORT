"""Predeclare physically possible abstract math returns for guide inputs.

This constrains synthetic inputs, never translated code or the source oracle.
Use fixed event indices proved over decoded control flow. Unknown control flow
retains only the unconditional entry-prefix proof. Every selected input still
requires ordinary product/source comparison and independent replay.
"""
from __future__ import annotations

from dataclasses import dataclass
from collections import deque
from functools import lru_cache
import re
import struct

from .errors import InputError
from .sr_target_exec import SrExecutionState


MATH_INPUT_POLICY = 'static-event-abstract-math-return-domain-v2'
_NONNEGATIVE = frozenset(('sqrt', 'fabs', 'hypot', 'exp', 'exp2', 'acosh', 'cosh'))
# Conservative dyadic envelopes include normal libm rounding at the exact
# mathematical endpoints without depending on a particular pi approximation.
_ENVELOPES = {'sin': (-2., 2.), 'cos': (-2., 2.), 'tanh': (-2., 2.),
              'erf': (-2., 2.), 'erfc': (0., 4.), 'asin': (-2., 2.),
              'atan': (-2., 2.), 'atan2': (-4., 4.), 'acos': (0., 4.),
              'expm1': (-2., None)}
_BRANCH = re.compile(r'^b(?:(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al))?(?:\.[nw])?$')
_LOCAL = re.compile(r'^\.Lsrc_([0-9a-fA-F]+)$')
_ZERO_STATE = SrExecutionState((0,) * 15, 0, 0, 0, 0, bytes(256))


@dataclass(frozen=True, slots=True)
class MathReturnConstraint:
    symbol: str
    event_index: int
    event_kind: str
    target: int
    width: int
    lower: float | None = 0.
    upper: float | None = None


def return_width(symbol):
    if symbol in _NONNEGATIVE or symbol in _ENVELOPES:
        return 64
    if symbol.endswith('f') and (symbol[:-1] in _NONNEGATIVE or symbol[:-1] in _ENVELOPES):
        return 32
    return None


def constraint_for(symbol, event_index, kind, target):
    width = return_width(symbol)
    if width is None or kind != 'import':
        return None
    base = symbol[:-1] if width == 32 else symbol
    lower, upper = _ENVELOPES.get(base, (0., None))
    return MathReturnConstraint(symbol, event_index, kind, target, width, lower, upper)


def prefix_constraints(packet, bindings, intercepts, excluded):
    """Bindings map source symbol names to exact (guest address, ISA) keys."""
    constraints = []
    event_index = 0
    following = 0
    for instruction in packet.get('instructions', ()):
        offset, size = instruction.get('offset'), instruction.get('size')
        if offset != following or size not in (2, 4):
            break
        following += size
        mnemonic = str(instruction.get('mnemonic', '')).lower()
        operands = instruction.get('operands', ())
        writes = instruction.get('registers_written')
        if mnemonic in ('bl', 'blal', 'blx', 'blxal'):
            if len(operands) != 1 or operands[0].get('type') != 'target':
                break
            symbol = operands[0].get('label')
            key = bindings.get(symbol)
            boundary = intercepts.get(key)
            if boundary is None or key in excluded or boundary.intercept_kind not in (1, 2, 5, 6):
                break
            kind = 'import' if boundary.intercept_kind in (2, 6) else 'call'
            # Contracts describe actual imported libm functions. A same-named
            # internal function or a weak/missing boundary has no such contract.
            constraint = constraint_for(symbol, event_index, kind, boundary.target)
            if constraint is not None:
                constraints.append(constraint)
            event_index += 1
            if boundary.intercept_kind in (5, 6):
                break
        elif mnemonic in ('svc', 'svc.n'):
            event_index += 1
        elif (writes is None or 'pc' in writes or mnemonic.startswith('it')
              or mnemonic.startswith(('svc', 'bkpt', 'udf'))):
            break
    return tuple(constraints)


def static_constraints(packet, bindings, intercepts, excluded):
    """A linear worklist: each node is unseen, one event count, or ambiguous.

    Both branch arms count, including conditional math calls not taken by a
    particular input. Call-containing cycles lose their fixed ordinal. Unknown
    jumps/callees/IT blocks fall back to the original entry-prefix proof; no
    guessed successor or callee count can establish a math constraint.
    """
    fallback = prefix_constraints(packet, bindings, intercepts, excluded)
    instructions = packet.get('instructions', ())
    if any(type(item.get('offset')) is not int or item['offset'] < 0
           or item.get('size') not in (2, 4) for item in instructions):
        return fallback
    nodes = {item['offset']: item for item in instructions}
    if len(nodes) != len(instructions) or 0 not in nodes:
        return fallback
    edges, calls, deltas = {}, {}, {}
    for offset, item in nodes.items():
        mnemonic = str(item.get('mnemonic', '')).lower()
        operands, writes = item.get('operands', ()), item.get('registers_written')
        following = offset + item['size']
        successors, delta = (following,), 0
        branch = _BRANCH.fullmatch(mnemonic)
        if mnemonic in ('bl', 'blal', 'blx', 'blxal'):
            if len(operands) != 1 or operands[0].get('type') != 'target':
                return fallback
            symbol = operands[0].get('label')
            key = bindings.get(symbol)
            boundary = intercepts.get(key)
            if boundary is None or key in excluded or boundary.intercept_kind not in (1, 2, 5, 6):
                return fallback
            kind = 'import' if boundary.intercept_kind in (2, 6) else 'call'
            calls[offset] = (symbol, kind, boundary.target)
            delta = 1
            if boundary.intercept_kind in (5, 6):
                successors = ()
        elif branch or mnemonic in ('cbz', 'cbnz'):
            local = _LOCAL.fullmatch(str(operands[-1].get('label', ''))) if operands else None
            if local is None or operands[-1].get('type') != 'target':
                return fallback
            target = int(local[1], 16)
            successors = (target,) if branch and branch[1] in (None, 'al') else (target, following)
        elif (mnemonic in ('bx', 'bxal') and len(operands) == 1
              and operands[0].get('name') == 'lr') or (
              mnemonic in ('pop', 'pop.w', 'pop.n') and writes is not None and 'pc' in writes):
            successors = ()
        elif mnemonic in ('svc', 'svc.n'):
            delta = 1
        elif (writes is None or 'pc' in writes or mnemonic.startswith('it')
              or mnemonic.startswith(('svc', 'bkpt', 'udf'))):
            return fallback
        if any(successor not in nodes for successor in successors):
            return fallback
        edges[offset], deltas[offset] = successors, delta
    counts, pending = {0: 0}, deque((0,))
    while pending:
        offset = pending.popleft()
        count = counts[offset]
        after = None if count is None else count + deltas[offset]
        for successor in edges[offset]:
            if successor not in counts:
                counts[successor] = after
                pending.append(successor)
            elif counts[successor] is not None and counts[successor] != after:
                counts[successor] = None
                pending.append(successor)
    constraints = []
    for offset, (symbol, kind, target) in sorted(calls.items()):
        count = counts.get(offset)
        if count is not None:
            constraint = constraint_for(symbol, count, kind, target)
            if constraint is not None:
                constraints.append(constraint)
    return tuple(constraints)


def build_constraint_index(candidates, packets, source_index, target_boundaries, *,
                           native_helpers=None, roots=None):
    """Index symbol/role bindings once; no per-input image or owner scans."""
    intercepts = {(item.guest_address & ~1, item.isa): item for item in source_index.intercepts}
    bindings_by_library = {name: {} for name in target_boundaries}
    for (library, owner), candidate in candidates.items():
        packet = packets[owner]
        symbol = packet.get('symbol')
        isa = 1 if packet.get('source_isa') == 'arm' else 2
        if symbol:
            bindings = bindings_by_library[library]
            key = (candidate.entry & ~1, isa)
            previous = bindings.setdefault(symbol, key)
            if previous != key:
                # An ambiguous symbol cannot establish a fixed callee count.
                bindings[symbol] = None
    for library, boundaries in target_boundaries.items():
        bindings = bindings_by_library[library]
        for boundary in boundaries:
            target = boundary.target
            key = (target & ~1, 2 if target & 1 else 1)
            previous = bindings.setdefault(boundary.boundary_symbol, key)
            if previous != key:
                bindings[boundary.boundary_symbol] = None
    result = {}
    for key in candidates if roots is None else roots:
        library, owner = key
        excluded = source_index.owner_keys.get(owner, frozenset())
        if native_helpers is not None:
            owners = tuple((active, candidates[(library, active)].entry, packets[active])
                           for active in native_helpers.owners(library, owner))
            # Composed calls execute their bodies instead of producing one
            # opaque event. Their event counts are unknown to this local CFG
            # proof: stop at the call, retaining only a proven entry prefix.
            # Match the source execution's exact excluded boundary set.
            excluded = frozenset().union(*(source_index.owner_keys.get(active, frozenset())
                                           for active, _, _ in owners))
            excluded |= source_index.owned_continuations(owners)
        result[key] = static_constraints(packets[owner], bindings_by_library[library],
                                         intercepts, excluded)
    return result


@lru_cache(maxsize=65536)
def _math_return_violation(generator, constraint, seed, vector):
    """Memoize pure generator checks across owners, with a bounded footprint.

    Generator identity binds its loaded implementation. Exact scalar arguments
    and the full immutable constraint bind the result; no digest or PC key is
    involved. Cache entries retain a reason only, never a machine observation.
    """
    result = generator.apply_abstract_callee(_ZERO_STATE, seed=seed,
        vector_index=vector, event_index=constraint.event_index,
        event_kind=constraint.event_kind, target=constraint.target)
    bits = result.core[0]
    if constraint.width == 64:
        bits |= result.core[1] << 32
        exponent, fraction = (bits >> 52) & 2047, bits & ((1 << 52) - 1)
        nan = exponent == 2047 and fraction != 0
    elif constraint.width == 32:
        exponent, fraction = (bits >> 23) & 255, bits & ((1 << 23) - 1)
        nan = exponent == 255 and fraction != 0
    else:
        raise InputError('SR_MATH_INPUT: unsupported return width')
    if nan:
        return None
    value = struct.unpack('<f' if constraint.width == 32 else '<d',
                          bits.to_bytes(constraint.width // 8, 'little'))[0]
    if ((constraint.lower is not None and value < constraint.lower)
            or (constraint.upper is not None and value > constraint.upper)):
        return ('NEGATIVE_NONNAN_MATH_RETURN' if constraint.lower == 0. and value < 0.
                else 'OUTSIDE_MATH_RETURN_ENVELOPE')
    return None


def math_return_cache_info():
    return _math_return_violation.cache_info()


def inadmissible_return(generator, constraints, batch):
    """Use the unchanged shared native generator, not another implementation.

    Negative zero and either NaN sign are allowed. Known signed math functions
    use conservative finite envelopes; nonnegative families retain their bound.
    No assumed
    rounding, argument value, source PC or current mod set enters the predicate.
    """
    for vector in range(batch.first_vector_index, batch.first_vector_index + batch.vector_count):
        for constraint in constraints:
            reason = _math_return_violation(generator, constraint, batch.vector_seed, vector)
            if reason is not None:
                return dict(symbol=constraint.symbol, width=constraint.width,
                    event_index=constraint.event_index, vector_index=vector,
                    reason=reason)
    return None
