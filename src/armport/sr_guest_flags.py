"""Guest NZCV liveness under a declared public-interface flag contract.

Each project declares what flags do at public interfaces: imports, register
calls, and returns or entries reached from unknown callers.

- ``aapcs``: AAPCS (5.1.1) leaves N, Z, C and V undefined on entry to and
  return from a public interface, so none are carried across one. Compiled
  code conforms. ``boundary_review`` lists the code that looks as if it
  relied on flags there, for review before a new target enables this.
- ``conservative``: every public interface reads and returns every flag.
  Only flags overwritten before the next public interface are dead.

Both keep register jumps to unknown code fully live. Direct calls inside one
library use interprocedural summaries, so hand-written helpers that pass or
return flags through direct calls keep them under either contract.
Register calls also keep incoming flags exact: an invalid destination can
fault before reaching a public interface. Their return edge still follows
the declared public-interface contract.
Opaque noreturn boundaries capture the incoming state as the terminal
observation, so all tracked bits are live at those transfers and at a
terminal primary entry reached through overlapping code.

A flag is live at a PC when some path from there reads it before an
unconditional writer. Unknown instructions read every flag and write none.
Translated code must keep live flags exact; dead flags may hold any value.
Faults are fatal in the product, so a fault observes only the live flags at
its PC. The masks below use the CPSR order: N=8, Z=4, C=2, V=1.
"""
from __future__ import annotations

import gc
import heapq
import multiprocessing
from collections import deque
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field, replace

from .sr_decode import Imm, Reg, Shifted, SysReg, UnsupportedEncoding
from .extract_instructions import known_noreturn_call
from .sr_template_core import TemplateInstance
from .sr_templates_ctl import ControlUnsupported, decode_instance

N, Z, C, V = 8, 4, 2, 1
ALL = 15
BOUNDARIES = {'aapcs': 'aapcs-guest-flag-liveness-v1',
              'conservative': 'conservative-guest-flag-liveness-v1'}
CONTRACT = BOUNDARIES['aapcs']
# Run-time ABI 4.1.2 helpers whose results are NZCV, not registers.
RTABI_FLAG_HELPERS = frozenset({'__aeabi_cfcmpeq', '__aeabi_cfcmple', '__aeabi_cfrcmple',
                                '__aeabi_cdcmpeq', '__aeabi_cdcmple', '__aeabi_cdrcmple'})

_CONDITION_READS = {
    'eq': Z, 'ne': Z, 'cs': C, 'hs': C, 'cc': C, 'lo': C, 'mi': N, 'pl': N,
    'vs': V, 'vc': V, 'hi': C | Z, 'ls': C | Z, 'ge': N | V, 'lt': N | V,
    'gt': N | Z | V, 'le': N | Z | V,
}
_ARITHMETIC = frozenset({'add', 'adc', 'sub', 'sbc', 'rsb', 'rsc', 'cmp', 'cmn', 'neg'})
_LOGICAL = frozenset({'and', 'eor', 'orr', 'orn', 'bic', 'mov', 'mvn', 'tst', 'teq'})
_SHIFTS = frozenset({'lsl', 'lsr', 'asr', 'ror'})
_MULTIPLY = frozenset({'mul', 'mla', 'umull', 'smull', 'umlal', 'smlal'})
_CARRY_READERS = frozenset({'adc', 'sbc', 'rsc', 'rrx'})
# VFP/Advanced SIMD data processing and transfers never access APSR: VCMP
# writes FPSCR.NZCV, which reaches APSR only through VMRS APSR_nzcv (modelled
# in flag_effects). A condition is still a read. Unlisted forms stay unknown.
_VFP_SIMD = frozenset({
    'vabd', 'vabs', 'vadd', 'vaddhn', 'vaddw', 'vand', 'vbic', 'vbif', 'vbit', 'vbsl',
    'vceq', 'vcge', 'vcgt', 'vcle', 'vclt', 'vclz', 'vcmp', 'vcmpe', 'vcvt', 'vcvtb',
    'vcvtr', 'vcvtt', 'vdiv', 'vdup', 'veor', 'vext', 'vfma', 'vfms', 'vfnma', 'vfnms',
    'vhadd', 'vhsub', 'vld1', 'vld2', 'vld3', 'vld4', 'vldm', 'vldmdb', 'vldmia',
    'vldr', 'vmax', 'vmin', 'vmla', 'vmlal', 'vmls', 'vmlsl', 'vmov', 'vmovl', 'vmovn',
    'vmul', 'vmull', 'vmvn', 'vneg', 'vnmla', 'vnmls', 'vnmul', 'vorn', 'vorr', 'vpadd',
    'vpmax', 'vpmin', 'vpop', 'vpush', 'vqmovn', 'vqmovun', 'vqrdmulh', 'vqshrn',
    'vqshrun', 'vqsub', 'vrev16', 'vrev32', 'vrev64', 'vshl', 'vshll', 'vshr', 'vshrn',
    'vsli', 'vsqrt', 'vsri', 'vst1', 'vst2', 'vst3', 'vst4', 'vstm', 'vstmdb', 'vstmia',
    'vstr', 'vsub', 'vsubhn', 'vswp', 'vtbl', 'vtrn', 'vtst', 'vzip'})
# Instructions whose only flag access is their condition. Everything else is
# unknown: it reads every flag and writes none.
_FLAG_FREE = frozenset({
    *_ARITHMETIC, *_LOGICAL, *_SHIFTS, *_MULTIPLY, 'rrx',
    'mls', 'smlabb', 'smlabt', 'smlatb', 'smlatt', 'smulbb', 'smulbt', 'smultb',
    'smultt', 'smmla', 'smmls', 'smmul', 'smlal', 'umaal', 'sdiv', 'udiv',
    'clz', 'rev', 'rev16', 'revsh', 'rbit', 'sxtb', 'sxth', 'uxtb', 'uxth', 'uxtb16',
    'sxtb16', 'sxtab', 'sxtah', 'uxtab', 'uxtah', 'bfc', 'bfi', 'ubfx', 'sbfx',
    'movw', 'movt', 'nop', 'dmb', 'dsb', 'isb', 'pld', 'pli', 'svc', 'it',
    'ldr', 'ldrb', 'ldrh', 'ldrsb', 'ldrsh', 'ldrd', 'ldrt', 'ldrbt', 'ldrex',
    'ldrexb', 'ldrexh', 'ldrexd', 'str', 'strb', 'strh', 'strd', 'strt', 'strbt',
    'strex', 'strexb', 'strexh', 'strexd', 'clrex', 'ldm', 'ldmda', 'ldmdb', 'ldmib',
    'stm', 'stmda', 'stmdb', 'stmib', 'push', 'pop', 'b', 'bl', 'blx', 'bx', 'cbz', 'cbnz',
    'vmrs', 'vmsr', *_VFP_SIMD,
})


def condition_reads(condition):
    return _CONDITION_READS.get({'hs': 'cs', 'lo': 'cc'}.get(condition, condition), 0)


def _shifter_carry(operand):
    """True when the operand defines the shifter carry for every input."""
    if isinstance(operand, Imm):
        return operand.carry_from_rotation
    if isinstance(operand, Shifted):
        return operand.amount_reg is None and (operand.kind != 'lsl' or bool(operand.amount))
    return False


def flag_effects(instruction):
    """Return (reads, writes) for the non-transfer part of one instruction.

    ``writes`` holds flags that every execution overwrites, so a conditional
    instruction writes none. Partial writes (a register-shifted carry) are
    not writes: their old value can flow through.
    """
    if instruction is None or instruction.unpredictable is not None:
        return ALL, 0
    mnemonic = instruction.mnemonic
    reads = condition_reads(instruction.cond) if instruction.conditional else 0
    if mnemonic == 'mrs':
        return ALL, 0
    if mnemonic not in _FLAG_FREE:
        return ALL, 0
    if mnemonic in _CARRY_READERS or any(
            isinstance(op, Shifted) and op.kind == 'rrx' for op in instruction.operands):
        reads |= C
    if mnemonic == 'vmrs':
        if instruction.operands[:1] == (SysReg('apsr_nzcv'),):
            return reads, (0 if instruction.conditional else ALL)
        return reads, 0
    if instruction.conditional or not instruction.setflags and mnemonic not in {
            'cmp', 'cmn', 'tst', 'teq'}:
        return reads, 0
    if mnemonic in _ARITHMETIC:
        return reads, ALL
    if mnemonic in _LOGICAL:
        return reads, N | Z | (C if instruction.operands and _shifter_carry(
            instruction.operands[-1]) else 0)
    if mnemonic in _SHIFTS:
        amount = instruction.operands[-1] if len(instruction.operands) == 3 else None
        defined = isinstance(amount, Imm) and (mnemonic != 'lsl' or amount.value != 0)
        return reads, N | Z | (C if defined else 0)
    if mnemonic == 'rrx':
        return reads, N | Z | C
    if mnemonic in _MULTIPLY:
        return reads, N | Z
    return reads, 0


# FPSCR.NZCV (VFP condition flags). AAPCS (5.1.2.3) leaves them undefined
# across public interfaces, as it does APSR.NZCV, so the same solver and
# summaries apply with these effects. VMRS is the only reader: APSR_nzcv,
# a full FPSCR copy, or any other VMRS. An unconditional VCMP/VCMPE or VMSR
# FPSCR overwrites all four bits. Every other modelled instruction leaves
# them alone; unknown instructions and SVC read them.
FPSCR_CONTRACT = 'aapcs-fpscr-flag-liveness-v1'


def fpscr_flag_effects(instruction):
    """Return (reads, writes) of FPSCR.NZCV for one instruction."""
    if instruction is None or instruction.unpredictable is not None:
        return ALL, 0
    mnemonic = instruction.mnemonic
    if mnemonic == 'vmrs':
        return ALL, 0
    if mnemonic in {'vcmp', 'vcmpe'}:
        return 0, (0 if instruction.conditional else ALL)
    if mnemonic == 'vmsr':
        writes = instruction.operands[:1] == (SysReg('fpscr'),) and not instruction.conditional
        return 0, (ALL if writes else 0)
    if mnemonic == 'mrs' or mnemonic in _FLAG_FREE and mnemonic != 'svc':
        return 0, 0
    return ALL, 0


@dataclass(frozen=True)
class LivenessDomain:
    """One backward liveness problem over the shared control-flow graph.

    ``effects`` gives (reads, writes) per instruction, ``all`` every tracked
    bit. Under the AAPCS boundary a public callee reads ``public_reads`` on
    entry and an unknown caller reads ``return_reads`` after a return or a
    public tail call. Calls overwrite every tracked bit.
    """
    effects: object
    all: int = ALL
    public_reads: int = 0
    return_reads: int = 0


APSR_DOMAIN = LivenessDomain(flag_effects)
FPSCR_DOMAIN = LivenessDomain(fpscr_flag_effects)


@dataclass
class FlagSummaries:
    """Library facts used by direct calls: entry live-ins, return liveness."""
    entry_live: dict = field(default_factory=dict)    # entry rva -> mask
    return_live: dict = field(default_factory=dict)   # function ordinal -> mask


@dataclass
class FunctionFlags:
    live_in: tuple
    live_out: tuple
    call_returns: dict      # callee entry rva -> live mask after the call
    tail_returns: set       # callee entry rvas that return to our caller


class _SharedMaskView:
    """Read-only view of parent-published liveness summaries for one work wave."""

    __slots__ = ('_indexes', '_values')

    def __init__(self, indexes, values):
        self._indexes = indexes
        self._values = values

    def get(self, key, default=0):
        index = self._indexes.get(key)
        return default if index is None else int(self._values[index])


_FLAG_DECODE_CONTEXT = None
_FLAG_ANALYSIS_CONTEXT = None
_FLAG_BOUNDARY_CONTEXT = None


def _balanced_chunks(functions_by_ordinal, ordinals, workers, chunks_per_worker=8):
    """Deterministically balance work in O(functions log chunks)."""
    count = min(len(ordinals), max(1, workers * chunks_per_worker))
    chunks = [[] for _ in range(count)]
    heap = [(0, index) for index in range(count)]
    heapq.heapify(heap)
    ordered = sorted(ordinals, key=lambda ordinal: (
        -len(functions_by_ordinal[ordinal].pcs), ordinal))
    for ordinal in ordered:
        weight, index = heapq.heappop(heap)
        chunks[index].append(ordinal)
        heapq.heappush(heap, (weight + max(1, len(functions_by_ordinal[ordinal].pcs)), index))
    return [sorted(chunk) for chunk in chunks if chunk]


@contextmanager
def _inherited_state_pool(workers, initializer, initargs):
    """Fork workers that inherit the library state copy-on-write.

    The default forkserver context pickles ``initargs`` into every worker. For
    the game image the parent peaked at 8.8 GB while pickling and each worker
    unpickled a 6.8 GB resolver/graph copy, so two workers exceeded a 16 GiB
    cgroup. Freezing keeps the workers' collector off the inherited heap.
    """
    gc.freeze()
    try:
        executor = ProcessPoolExecutor(
            max_workers=workers, mp_context=multiprocessing.get_context('fork'),
            initializer=initializer, initargs=initargs)
        try:
            yield executor
        except BaseException:
            executor.shutdown(wait=True, cancel_futures=True)
            raise
        executor.shutdown(wait=True)
    finally:
        gc.unfreeze()


def _bounded_chunk_results(executor, worker, chunks, *, max_pending):
    """Keep a bounded number of immutable chunk jobs in flight."""
    pending = {}
    iterator = iter(enumerate(chunks))
    exhausted = False
    while pending or not exhausted:
        while not exhausted and len(pending) < max_pending:
            try:
                chunk_id, chunk = next(iterator)
            except StopIteration:
                exhausted = True
                break
            pending[executor.submit(worker, chunk)] = chunk_id
        if not pending:
            continue
        done, _ = wait(pending, return_when=FIRST_COMPLETED)
        for future in sorted(done, key=lambda item: pending[item]):
            chunk_id = pending.pop(future)
            yield chunk_id, future.result()


def _summary_accesses(function, resolver, decoded, entry_owner):
    """Conservative interprocedural summary read/write sets for safe batching."""
    reads = {('return', function.ordinal)}
    writes = {('entry', rva) for rva, _mode, _kind in function.entries}
    writes.update(('entry', rva) for rva in resolver.extra_entries.get(function.ordinal, ()))
    image_base = resolver.library.image_base
    for instruction in decoded[function.ordinal]:
        control = instruction.control if instruction is not None else None
        if control is None or control.target is None:
            continue
        target = (control.target.address - image_base) & 0xFFFF_FFFF
        owner = entry_owner.get(target)
        if owner is not None:
            reads.add(('entry', target))
            writes.add(('return', owner))
    return reads, writes


def _decode_flag_chunk(ordinals):
    functions, image_base = _FLAG_DECODE_CONTEXT
    return [(ordinal, [_decode(pc, image_base) for pc in functions[ordinal].pcs])
            for ordinal in ordinals]


def _init_flag_decode_worker(functions, image_base):
    global _FLAG_DECODE_CONTEXT
    _FLAG_DECODE_CONTEXT = (functions, image_base)


def _init_flag_analysis_worker(functions, resolver, summaries, boundary, prepared):
    global _FLAG_ANALYSIS_CONTEXT
    _FLAG_ANALYSIS_CONTEXT = (functions, resolver, summaries, boundary, prepared)


def _init_flag_boundary_worker(functions, resolver, summaries, decoded,
                               prepared, boundary):
    global _FLAG_BOUNDARY_CONTEXT
    _FLAG_BOUNDARY_CONTEXT = (functions, resolver, summaries, decoded,
                              prepared, boundary)


def _analyze_flag_chunk(ordinals):
    functions, resolver, summaries, boundary, prepared = _FLAG_ANALYSIS_CONTEXT
    result = []
    for ordinal in ordinals:
        function = functions[ordinal]
        result.append((ordinal, analyze_function(
            function, resolver, summaries, boundary=boundary,
            prepared=prepared[ordinal])))
    return result


def _review_flag_chunk(ordinals):
    functions, resolver, summaries, decoded, prepared, boundary = (
        _FLAG_BOUNDARY_CONTEXT)
    return [(ordinal, _review_flag_function(
        functions[ordinal], resolver, summaries, decoded[ordinal],
        boundary, prepared=prepared[ordinal])) for ordinal in ordinals]


def _review_flag_function(function, resolver, summaries, rows, boundary, *, prepared=None,
                          local_subroutines=()):
    if prepared is None:
        prepared = _prepare_graph(function, resolver, rows, local_subroutines)
    graph = _materialize_graph(function, summaries, prepared, boundary)
    _, live_out = _backward(graph.gen, graph.kill, graph.successors)
    public = graph.exits | graph.public_calls
    _, reach = _backward([ALL if i in public else 0 for i in range(len(rows))],
                         graph.kill, graph.successors)
    undefined = _undefined_flags(function, resolver, graph)
    rows_out = []

    def add(index, kind, mask):
        rows_out.append({'function': function.function_id, 'symbol': function.symbol,
                         'guest': f'0x{resolver.guest(function.pcs[index].rva):08x}',
                         'kind': kind, 'mask': mask,
                         'instruction': rows[index].mnemonic if rows[index] is not None else None})

    for index, instruction in enumerate(rows):
        written = _setter_writes(instruction)
        if written and not live_out[index] & written and reach[index] & written:
            add(index, 'flag-result-to-boundary', reach[index] & written)
        reads = _definite_reads(instruction)
        if reads & (undefined[index] >> 4):
            add(index, 'flags-read-after-public-call', reads & (undefined[index] >> 4))
        if reads & undefined[index] & ALL:
            add(index, 'flags-read-at-entry', reads & undefined[index] & ALL)
    return rows_out


def _decode(pc, image_base):
    prepared = getattr(pc, "decoded", None)
    if prepared is not None:
        return None if isinstance(prepared, str) else prepared
    try:
        return decode_instance(TemplateInstance(pc.isa, bytes(pc.encoding), pc.it_cond, {}),
                               (image_base + pc.rva) & 0xFFFF_FFFF)
    except (UnsupportedEncoding, ControlUnsupported, ValueError):
        return None


def is_call_site(function, pc, instruction):
    """Recognize architectural calls and calls established by source proofs.

    A non-linking branch or PC load can return when its source proof supplies
    the link. All data-flow analyses must use the same return-edge boundary.
    """
    control = instruction.control if instruction is not None else None
    return (pc.rva in function.call_branches or pc.rva in function.indirect_call_idioms
            or control is not None and (control.link
                or control.kind in {'call', 'indirect_call'}))


@dataclass
class _Graph:
    gen: list
    kill: list
    successors: list
    direct_calls: dict      # pc index -> callee entry rva
    public_calls: set       # pc indices of imports, register calls, call idioms
    exits: set              # pc indices of returns and tail calls
    tail_returns: set
    flag_result_calls: set  # imported RTABI helpers: they return NZCV


@dataclass(frozen=True)
class _PreparedGraph:
    """Summary-independent portion of one function's NZCV data-flow graph."""
    base_gen: tuple
    kill: tuple
    successors: tuple
    direct_calls: dict
    public_calls: frozenset
    exits: frozenset
    tail_returns: frozenset
    flag_result_calls: frozenset
    entry_reads: tuple       # (pc index, callee/tail entry rva)
    own_return_reads: frozenset
    domain: LivenessDomain = APSR_DOMAIN


@dataclass(frozen=True)
class PreparedFlagLibrary:
    """Reusable static NZCV analysis facts for liveness and boundary review."""
    local_subroutines: dict
    graphs: dict


def _observed_terminal_transfer(resolver, target):
    return (target in getattr(resolver, 'noreturn_entries', ())
            or known_noreturn_call(resolver.plt.get(target)))


def _prepare_graph(function, resolver, decoded, local_subroutines, domain=APSR_DOMAIN):
    """Build control-flow and static flag effects once per function."""
    image_base = resolver.library.image_base
    every = domain.all
    pcs = function.pcs
    index = {pc.rva: i for i, pc in enumerate(pcs)}
    base_gen = []
    kill = []
    successors = []
    direct_calls = {}
    public_calls = set()
    exits = set()
    tail_returns = set()
    flag_result_calls = set()
    entry_reads = []
    own_return_reads = set()
    terminal_entries = getattr(resolver, 'noreturn_entries', ())

    for i, (pc, instruction) in enumerate(zip(pcs, decoded)):
        reads, writes = domain.effects(instruction)
        if pc.rva in terminal_entries and pc.rva != function.entries[0][0]:
            # The runner can intercept a separate primary inside this body
            # even when the predecessor is a local branch or fallthrough.
            reads |= every
        following = index.get(pc.rva + pc.size)
        nexts = [following] if following is not None else []
        control = instruction.control if instruction is not None else None
        if instruction is None or control is None:
            base_gen.append(reads)
            kill.append(writes)
            successors.append(tuple(nexts))
            continue

        conditional = instruction.conditional
        target = None
        if control.target is not None:
            target = (control.target.address - image_base) & 0xFFFF_FFFF

        if is_call_site(function, pc, instruction):
            if target is None or target in resolver.plt or pc.rva in function.indirect_call_idioms:
                public_calls.add(i)
                if target is None or pc.rva in function.indirect_call_idioms:
                    # A computed destination may fault on instruction fetch
                    # before any public callee is entered. The unknown fault
                    # PC has no dead-flag proof, so preserve every input flag.
                    reads |= every
                if resolver.plt.get(target) in RTABI_FLAG_HELPERS:
                    flag_result_calls.add(i)
            elif target in local_subroutines:
                reads |= every
            else:
                entry_reads.append((i, target))
                direct_calls[i] = target
            if _observed_terminal_transfer(resolver, target):
                reads |= every
            base_gen.append(reads)
            kill.append(0 if conditional else every)
            successors.append(tuple(nexts))
            continue

        local = []
        static_exit_reads = every
        if target is not None:
            if target in index:
                local = [index[target]]
                static_exit_reads = 0
            elif target in resolver.plt:
                static_exit_reads = every if _observed_terminal_transfer(resolver, target) else 0
                own_return_reads.add(i)
                exits.add(i)
            elif (function.tail_edges.get(pc.rva) == 'function_entry'
                    and target in resolver.entries):
                static_exit_reads = every if _observed_terminal_transfer(resolver, target) else 0
                entry_reads.append((i, target))
                own_return_reads.add(i)
                tail_returns.add(target)
                exits.add(i)
        elif pc.rva in function.jump_tables:
            local = [index[t] for t in function.jump_tables[pc.rva] if t in index]
            static_exit_reads = (
                0 if len(local) == len(set(function.jump_tables[pc.rva])) else every)
        elif pc.rva in function.returns and not local_subroutines:
            static_exit_reads = 0
            own_return_reads.add(i)
            exits.add(i)

        base_gen.append(reads | static_exit_reads)
        # A transfer writes no flags: its local targets receive them intact.
        kill.append(0)
        successors.append(tuple([*local, *nexts]) if conditional else tuple(local))

    return _PreparedGraph(
        tuple(base_gen), tuple(kill), tuple(successors), direct_calls,
        frozenset(public_calls), frozenset(exits), frozenset(tail_returns),
        frozenset(flag_result_calls), tuple(entry_reads),
        frozenset(own_return_reads), domain)


def prepare_library_flag_analysis(functions, resolver, decoded, *,
                                  local_subroutines_of=lambda f: (), domain=APSR_DOMAIN):
    """Build summary-independent NZCV facts once for the whole pipeline."""
    by_ordinal = {function.ordinal: function for function in functions}
    if len(by_ordinal) != len(functions):
        raise ValueError('guest flag preparation received duplicate function ordinals')
    if set(decoded) != set(by_ordinal):
        raise ValueError('guest flag preparation received an incomplete decoded ordinal set')
    ordinals = sorted(by_ordinal)
    local_subroutines = {
        ordinal: frozenset(local_subroutines_of(by_ordinal[ordinal]))
        for ordinal in ordinals
    }
    graphs = {
        ordinal: _prepare_graph(
            by_ordinal[ordinal], resolver, decoded[ordinal], local_subroutines[ordinal],
            domain)
        for ordinal in ordinals
    }
    return PreparedFlagLibrary(local_subroutines, graphs)


def _materialize_graph(function, summaries, prepared, boundary):
    """Apply one immutable summary snapshot to a prepared function graph."""
    if boundary not in BOUNDARIES:
        raise ValueError(f'unknown guest flag boundary {boundary!r}')
    gen = list(prepared.base_gen)
    domain = prepared.domain
    if boundary == 'conservative':
        public = domain.all
        own_return = domain.all
    else:
        public = domain.public_reads
        own_return = summaries.return_live.get(function.ordinal, 0) | domain.return_reads
    if public:
        for i in prepared.public_calls:
            gen[i] |= public
    for i, target in prepared.entry_reads:
        gen[i] |= summaries.entry_live.get(target, 0)
    if own_return:
        for i in prepared.own_return_reads:
            gen[i] |= own_return
    return _Graph(
        gen, prepared.kill, prepared.successors, prepared.direct_calls,
        prepared.public_calls, prepared.exits, prepared.tail_returns,
        prepared.flag_result_calls)


def _graph(function, resolver, summaries, decoded, local_subroutines, boundary):
    """Per-PC (gen, kill, successors): live_in = gen | (live_out & ~kill)."""
    prepared = _prepare_graph(function, resolver, decoded, local_subroutines)
    return _materialize_graph(function, summaries, prepared, boundary)


def _graph_reference(function, resolver, summaries, decoded, local_subroutines, boundary):
    """Unoptimized graph builder retained as a differential-test oracle."""
    if boundary not in BOUNDARIES:
        raise ValueError(f'unknown guest flag boundary {boundary!r}')
    image_base = resolver.library.image_base
    pcs = function.pcs
    index = {pc.rva: i for i, pc in enumerate(pcs)}
    if boundary == 'conservative':
        public, own_return = ALL, ALL
    else:
        public, own_return = 0, summaries.return_live.get(function.ordinal, 0)
    graph = _Graph([], [], [], {}, set(), set(), set(), set())
    gen, kill, successors = graph.gen, graph.kill, graph.successors
    terminal_entries = getattr(resolver, 'noreturn_entries', ())
    for i, (pc, instruction) in enumerate(zip(pcs, decoded)):
        reads, writes = flag_effects(instruction)
        if pc.rva in terminal_entries and pc.rva != function.entries[0][0]:
            reads |= ALL
        following = index.get(pc.rva + pc.size)
        nexts = [following] if following is not None else []
        control = instruction.control if instruction is not None else None
        if instruction is None or control is None:
            gen.append(reads); kill.append(writes); successors.append(nexts)
            continue
        conditional = instruction.conditional
        target = None
        if control.target is not None:
            target = (control.target.address - image_base) & 0xFFFF_FFFF
        if is_call_site(function, pc, instruction):
            if target is None or target in resolver.plt or pc.rva in function.indirect_call_idioms:
                exit_reads = (ALL if target is None or pc.rva in function.indirect_call_idioms
                              else public)
                graph.public_calls.add(i)
                if resolver.plt.get(target) in RTABI_FLAG_HELPERS:
                    graph.flag_result_calls.add(i)
            elif target in local_subroutines:
                exit_reads = ALL
            else:
                exit_reads = summaries.entry_live.get(target, 0)
                graph.direct_calls[i] = target
            if _observed_terminal_transfer(resolver, target):
                exit_reads |= ALL
            gen.append(reads | exit_reads)
            kill.append(0 if conditional else ALL)
            successors.append(nexts)
            continue
        local = []
        exit_reads = ALL
        if target is not None:
            if target in index:
                local = [index[target]]
                exit_reads = 0
            elif target in resolver.plt:
                exit_reads = own_return
                if _observed_terminal_transfer(resolver, target):
                    exit_reads |= ALL
                graph.exits.add(i)
            elif (function.tail_edges.get(pc.rva) == 'function_entry'
                    and target in resolver.entries):
                exit_reads = summaries.entry_live.get(target, 0) | own_return
                if _observed_terminal_transfer(resolver, target):
                    exit_reads |= ALL
                graph.tail_returns.add(target)
                graph.exits.add(i)
        elif pc.rva in function.jump_tables:
            local = [index[t] for t in function.jump_tables[pc.rva] if t in index]
            exit_reads = 0 if len(local) == len(set(function.jump_tables[pc.rva])) else ALL
        elif pc.rva in function.returns and not local_subroutines:
            exit_reads = own_return
            graph.exits.add(i)
        gen.append(reads | exit_reads)
        kill.append(0)
        successors.append([*local, *nexts] if conditional else local)
    return graph


def _backward(gen, kill, successors):
    count = len(gen)
    live_in, live_out = [0] * count, [0] * count
    predecessors = [[] for _ in range(count)]
    for i, row in enumerate(successors):
        for j in row:
            predecessors[j].append(i)
    work = deque(range(count - 1, -1, -1))
    queued = [True] * count
    while work:
        i = work.popleft()
        queued[i] = False
        out = 0
        for j in successors[i]:
            out |= live_in[j]
        value = gen[i] | (out & ~kill[i])
        live_out[i] = out
        if value != live_in[i]:
            live_in[i] = value
            for p in predecessors[i]:
                if not queued[p]:
                    queued[p] = True
                    work.append(p)
    return live_in, live_out


def analyze_function(function, resolver, summaries, *, decoded=None, local_subroutines=(),
                     boundary='aapcs', prepared=None, domain=APSR_DOMAIN):
    """Backward NZCV liveness over one function's decoded edges."""
    if prepared is None:
        if decoded is None:
            decoded = [_decode(pc, resolver.library.image_base) for pc in function.pcs]
        prepared = _prepare_graph(function, resolver, decoded, local_subroutines, domain)
    graph = _materialize_graph(function, summaries, prepared, boundary)
    live_in, live_out = _backward(graph.gen, graph.kill, graph.successors)
    # A call's continuation needs are the callee's return obligation. The
    # untaken path of a conditional call keeps them anyway.
    call_returns = {}
    for i, callee in graph.direct_calls.items():
        call_returns[callee] = call_returns.get(callee, 0) | live_out[i]
    return FunctionFlags(tuple(live_in), tuple(live_out), call_returns, graph.tail_returns)


def _analyze_function_reference(function, resolver, summaries, *, decoded,
                                local_subroutines=(), boundary='aapcs'):
    """Analyze one function through the retained unoptimized graph builder."""
    graph = _graph_reference(
        function, resolver, summaries, decoded, local_subroutines, boundary)
    live_in, live_out = _backward(graph.gen, graph.kill, graph.successors)
    call_returns = {}
    for i, callee in graph.direct_calls.items():
        call_returns[callee] = call_returns.get(callee, 0) | live_out[i]
    return FunctionFlags(tuple(live_in), tuple(live_out), call_returns, graph.tail_returns)


def flag_helper_entries(library_source, image_base):
    """RTABI helpers whose results are NZCV (run-time ABI 4.1.2)."""
    from elftools.elf.elffile import ELFFile
    found = set()
    with open(library_source, 'rb') as handle:
        elf = ELFFile(handle)
        for section in ('.dynsym', '.symtab'):
            table = elf.get_section_by_name(section)
            if table is None:
                continue
            for symbol in table.iter_symbols():
                if symbol.name in RTABI_FLAG_HELPERS and symbol['st_shndx'] != 'SHN_UNDEF':
                    found.add(symbol['st_value'] & ~1)
    return found


def decode_library(functions, resolver, *, workers=1, progress=None):
    """Decode functions in bounded chunks with stable ordinal keys.

    Worker state is installed by the pool initializer instead of being
    published through parent-process globals.  This makes independent decode
    operations safe to run concurrently in the same parent process.
    """
    if type(workers) is not int or not 1 <= workers <= 64:
        raise ValueError('guest flag worker count must be 1..64')
    by_ordinal = {function.ordinal: function for function in functions}
    if len(by_ordinal) != len(functions):
        raise ValueError('guest flag decode received duplicate function ordinals')
    ordinals = sorted(by_ordinal)
    if workers == 1 or len(ordinals) < 2:
        image_base = resolver.library.image_base
        decoded = {}
        interval = max(1, len(ordinals) // 20)
        for completed, ordinal in enumerate(ordinals, 1):
            decoded[ordinal] = [_decode(pc, image_base) for pc in by_ordinal[ordinal].pcs]
            if progress is not None and (completed % interval == 0 or completed == len(ordinals)):
                progress(completed, len(ordinals), 1, 1)
        return decoded

    chunks = _balanced_chunks(by_ordinal, ordinals, workers)
    active_workers = min(workers, len(chunks))
    decoded = {}
    with _inherited_state_pool(active_workers, _init_flag_decode_worker,
                               (by_ordinal, resolver.library.image_base)) as executor:
        for _chunk_id, rows in _bounded_chunk_results(
                executor, _decode_flag_chunk, chunks,
                max_pending=max(2, active_workers * 2)):
            for ordinal, instructions in rows:
                if ordinal in decoded or ordinal not in by_ordinal:
                    raise ValueError('guest flag decode returned duplicate or unknown ordinal')
                decoded[ordinal] = instructions
            if progress is not None:
                progress(len(decoded), len(ordinals), active_workers, active_workers)
    if set(decoded) != set(ordinals):
        raise ValueError('guest flag decode returned an incomplete ordinal set')
    return {ordinal: decoded[ordinal] for ordinal in ordinals}


def _initial_flag_summaries(functions, resolver, flag_helpers, boundary):
    summaries = FlagSummaries()
    owner_of_entry = {}
    for function in functions:
        for rva, _mode, _kind in function.entries:
            owner_of_entry[rva] = function.ordinal
        for rva in resolver.extra_entries.get(function.ordinal, ()):
            owner_of_entry.setdefault(rva, function.ordinal)
        # Unknown callers may read every flag after a return.
        if function.entries[0][0] in flag_helpers or boundary == 'conservative':
            summaries.return_live[function.ordinal] = ALL
    return summaries, owner_of_entry


def _library_flag_liveness_serial(functions, resolver, *, local_subroutines_of,
                                  flag_helpers, progress, boundary, decoded):
    """Reference implementation of the original sequential worklist solver.

    Keep this deliberately independent of the parallel dependency scheduler so
    tests can compare the optimized implementation against a real oracle.
    """
    by_ordinal = {function.ordinal: function for function in functions}
    if len(by_ordinal) != len(functions):
        raise ValueError('guest flag analysis received duplicate function ordinals')
    ordinals = sorted(by_ordinal)
    summaries, owner_of_entry = _initial_flag_summaries(
        functions, resolver, flag_helpers, boundary)
    callers = {}
    results = {}
    pending = deque(function.ordinal for function in functions)
    queued = set(pending)
    local_cache = {}
    analyses = 0

    while pending:
        ordinal = pending.popleft()
        queued.discard(ordinal)
        function = by_ordinal[ordinal]
        local = local_cache.get(ordinal)
        if local is None:
            local = frozenset(local_subroutines_of(function))
            local_cache[ordinal] = local
        result = _analyze_function_reference(
            function, resolver, summaries, decoded=decoded[ordinal],
            local_subroutines=local, boundary=boundary)
        results[ordinal] = result
        analyses += 1

        positions = {pc.rva: index for index, pc in enumerate(function.pcs)}
        changed = set()
        for rva, _mode, _kind in function.entries:
            if rva in positions:
                mask = result.live_in[positions[rva]]
                if mask & ~summaries.entry_live.get(rva, 0):
                    summaries.entry_live[rva] = summaries.entry_live.get(rva, 0) | mask
                    changed.add(('entry', rva))
        for rva in resolver.extra_entries.get(ordinal, ()):
            if rva in positions:
                mask = result.live_in[positions[rva]]
                if mask & ~summaries.entry_live.get(rva, 0):
                    summaries.entry_live[rva] = summaries.entry_live.get(rva, 0) | mask
                    changed.add(('entry', rva))

        own = summaries.return_live.get(ordinal, 0)
        for callee, mask in result.call_returns.items():
            owner = owner_of_entry.get(callee)
            callers.setdefault(callee, set()).add(ordinal)
            if owner is not None and mask & ~summaries.return_live.get(owner, 0):
                summaries.return_live[owner] = summaries.return_live.get(owner, 0) | mask
                changed.add(('return', owner))
        for callee in result.tail_returns:
            owner = owner_of_entry.get(callee)
            callers.setdefault(callee, set()).add(ordinal)
            if owner is not None and own & ~summaries.return_live.get(owner, 0):
                summaries.return_live[owner] = summaries.return_live.get(owner, 0) | own
                changed.add(('return', owner))

        for kind, key in sorted(changed):
            targets = callers.get(key, ()) if kind == 'entry' else (key,)
            for item in sorted(targets):
                if item not in queued:
                    queued.add(item)
                    pending.append(item)
        if progress is not None:
            progress(len(results), len(functions))

    return summaries, {ordinal: results[ordinal] for ordinal in ordinals}, analyses


def _merge_parallel_summary_result(ordinal, result, *, function, resolver, summaries,
                                   owner_of_entry, positions, own_return,
                                   entry_indexes, entry_values,
                                   return_indexes, return_values):
    """Merge one wave result monotonically and return changed summary keys."""
    changed = set()
    for rva, _mode, _kind in function.entries:
        index = positions.get(rva)
        if index is not None:
            mask = result.live_in[index]
            old = summaries.entry_live.get(rva, 0)
            new = old | mask
            if new != old:
                summaries.entry_live[rva] = new
                entry_values[entry_indexes[rva]] = new
                changed.add(('entry', rva))
    for rva in resolver.extra_entries.get(ordinal, ()):
        index = positions.get(rva)
        if index is not None:
            mask = result.live_in[index]
            old = summaries.entry_live.get(rva, 0)
            new = old | mask
            if new != old:
                summaries.entry_live[rva] = new
                entry_values[entry_indexes[rva]] = new
                changed.add(('entry', rva))

    for callee, mask in result.call_returns.items():
        owner = owner_of_entry.get(callee)
        if owner is None:
            continue
        old = summaries.return_live.get(owner, 0)
        new = old | mask
        if new != old:
            summaries.return_live[owner] = new
            return_values[return_indexes[owner]] = new
            changed.add(('return', owner))
    for callee in result.tail_returns:
        owner = owner_of_entry.get(callee)
        if owner is None:
            continue
        old = summaries.return_live.get(owner, 0)
        new = old | own_return
        if new != old:
            summaries.return_live[owner] = new
            return_values[return_indexes[owner]] = new
            changed.add(('return', owner))
    return changed


def library_flag_liveness(functions, resolver, *, local_subroutines_of=lambda f: (),
                          flag_helpers=frozenset(), progress=None, boundary='aapcs',
                          decoded=None, workers=1, prepared_analysis=None):
    """Interprocedural liveness using deterministic snapshot-parallel waves.

    Every dirty function in a wave reads the same immutable summary snapshot.
    After all workers finish, the parent merges only monotone OR-growth in
    ordinal order and schedules functions that read a changed summary key.
    Completion order therefore cannot affect semantics, while direct-call
    chains no longer force the initial worklist into singleton FIFO batches.

    The snapshot schedule is identical for every worker count, so the returned
    analysis count and serialized diagnostics do not vary with parallelism.
    ``_library_flag_liveness_serial`` is retained separately as an independent
    correctness oracle for differential tests.
    """
    if type(workers) is not int or not 1 <= workers <= 64:
        raise ValueError('guest flag worker count must be 1..64')
    if boundary not in BOUNDARIES:
        raise ValueError(f'unknown guest flag boundary {boundary!r}')
    if decoded is None:
        decoded = decode_library(functions, resolver, workers=workers)
    by_ordinal = {function.ordinal: function for function in functions}
    if len(by_ordinal) != len(functions):
        raise ValueError('guest flag analysis received duplicate function ordinals')
    ordinals = sorted(by_ordinal)

    summaries, owner_of_entry = _initial_flag_summaries(
        functions, resolver, flag_helpers, boundary)
    entry_owner = {rva: owner for rva, (owner, _mode) in resolver.entries.items()}
    for ordinal, entries in resolver.extra_entries.items():
        for rva in entries:
            entry_owner.setdefault(rva, ordinal)

    # Dependency discovery is a cheap read-only scan of already-decoded
    # instructions.  Keeping it in the parent avoids an entire extra process
    # pool and gives us a deterministic reverse index for incremental waves.
    accesses = {
        ordinal: _summary_accesses(by_ordinal[ordinal], resolver, decoded, entry_owner)
        for ordinal in ordinals
    }
    readers = {}
    for ordinal in ordinals:
        read_keys, _write_keys = accesses[ordinal]
        for key in read_keys:
            readers.setdefault(key, set()).add(ordinal)

    if prepared_analysis is None:
        prepared_analysis = prepare_library_flag_analysis(
            functions, resolver, decoded, local_subroutines_of=local_subroutines_of)
    if (set(prepared_analysis.graphs) != set(ordinals)
            or set(prepared_analysis.local_subroutines) != set(ordinals)):
        raise ValueError('guest flag prepared analysis does not match function ordinals')
    prepared = prepared_analysis.graphs
    position_rvas = {
        ordinal: ({rva for rva, _mode, _kind in by_ordinal[ordinal].entries}
                  | set(resolver.extra_entries.get(ordinal, ())))
        for ordinal in ordinals
    }
    positions = {
        ordinal: {pc.rva: index for index, pc in enumerate(by_ordinal[ordinal].pcs)
                  if pc.rva in position_rvas[ordinal]}
        for ordinal in ordinals
    }

    entry_indexes = {rva: index for index, rva in enumerate(sorted({
        rva for function in functions for rva, _mode, _kind in function.entries
    } | {rva for rows in resolver.extra_entries.values() for rva in rows}))}
    return_indexes = {ordinal: index for index, ordinal in enumerate(ordinals)}
    # Shared mappings survive fork: workers read each wave's published masks.
    entry_values = multiprocessing.RawArray('B', max(1, len(entry_indexes)))
    return_values = multiprocessing.RawArray('B', max(1, len(return_indexes)))
    for rva, mask in summaries.entry_live.items():
        entry_values[entry_indexes[rva]] = mask
    for ordinal, mask in summaries.return_live.items():
        return_values[return_indexes[ordinal]] = mask
    worker_summaries = FlagSummaries(
        _SharedMaskView(entry_indexes, entry_values),
        _SharedMaskView(return_indexes, return_values))

    active_workers = min(workers, len(ordinals)) if ordinals else 1
    results = {}
    dirty = set(ordinals)
    analyses = 0
    pool = (_inherited_state_pool(active_workers, _init_flag_analysis_worker,
                                  (by_ordinal, resolver, worker_summaries, boundary, prepared))
            if workers > 1 and len(ordinals) > 1 else nullcontext())
    with pool as executor:
        while dirty:
            wave = sorted(dirty)
            # Tail-call return propagation belongs to this immutable snapshot,
            # not to return bits another function may publish during the merge.
            return_snapshot = {
                ordinal: summaries.return_live.get(ordinal, 0) for ordinal in wave
            }
            wave_results = {}
            if executor is None:
                for ordinal in wave:
                    wave_results[ordinal] = analyze_function(
                        by_ordinal[ordinal], resolver, worker_summaries,
                        boundary=boundary, prepared=prepared[ordinal])
            else:
                chunks = _balanced_chunks(by_ordinal, wave, active_workers)
                for _chunk_id, rows in _bounded_chunk_results(
                        executor, _analyze_flag_chunk, chunks,
                        max_pending=max(2, active_workers * 2)):
                    for ordinal, result in rows:
                        if ordinal not in dirty or ordinal in wave_results:
                            raise ValueError('guest flag worker returned duplicate or out-of-wave ordinal')
                        wave_results[ordinal] = result
            if set(wave_results) != set(wave):
                raise ValueError('guest flag analysis returned an incomplete wave')

            changed = set()
            for ordinal in wave:
                result = wave_results[ordinal]
                results[ordinal] = result
                analyses += 1
                changed.update(_merge_parallel_summary_result(
                    ordinal, result, function=by_ordinal[ordinal], resolver=resolver,
                    summaries=summaries, owner_of_entry=owner_of_entry,
                    positions=positions[ordinal], own_return=return_snapshot[ordinal],
                    entry_indexes=entry_indexes, entry_values=entry_values,
                    return_indexes=return_indexes, return_values=return_values))

            # Publish happened only after the entire wave completed.  The next
            # frontier is precisely the set of functions whose summary reads
            # may have changed; unrelated functions retain their previous result.
            next_dirty = set()
            for key in sorted(changed):
                next_dirty.update(readers.get(key, ()))
            dirty = next_dirty
            if progress is not None:
                progress(len(results), len(functions))

    if set(results) != set(ordinals):
        raise ValueError('guest flag analysis returned an incomplete ordinal set')
    return summaries, {ordinal: results[ordinal] for ordinal in ordinals}, analyses


_PURE_SETTERS = frozenset({'cmp', 'cmn', 'tst', 'teq'})


def _setter_writes(instruction):
    """Flags a compare or test writes when it executes; 0 for other forms."""
    if instruction is None or not (instruction.mnemonic in _PURE_SETTERS or (
            instruction.mnemonic == 'vmrs'
            and instruction.operands[:1] == (SysReg('apsr_nzcv'),))):
        return 0
    return flag_effects(replace(instruction, cond=None))[1]


def _definite_reads(instruction):
    """Flags an instruction certainly reads; unmodelled forms read none here."""
    if instruction is None or instruction.unpredictable is not None:
        return 0
    if instruction.mnemonic == 'mrs':
        return ALL
    reads = condition_reads(instruction.cond) if instruction.conditional else 0
    if instruction.mnemonic in _CARRY_READERS or any(
            isinstance(op, Shifted) and op.kind == 'rrx' for op in instruction.operands):
        reads |= C
    return reads


def _undefined_flags(function, resolver, graph):
    """Forward: flags a caller passed in (low nibble) or a public call left (high)."""
    index = {pc.rva: i for i, pc in enumerate(function.pcs)}
    # Reached with no undefined flags is distinct from unreachable. A compare
    # can clear every bit before a call that introduces new undefined flags.
    state = [None] * len(function.pcs)
    roots = [rva for rva, _mode, _kind in function.entries]
    roots += resolver.extra_entries.get(function.ordinal, ())
    work = deque(sorted({index[rva] for rva in roots if rva in index}))
    for i in work:
        state[i] = ALL
    queued = set(work)
    while work:
        i = work.popleft()
        queued.discard(i)
        out = state[i] & ~(graph.kill[i] | graph.kill[i] << 4)
        if i in graph.public_calls and i not in graph.flag_result_calls:
            out |= ALL << 4
        for j in graph.successors[i]:
            if state[j] is None or out & ~state[j]:
                state[j] = out if state[j] is None else state[j] | out
                if j not in queued:
                    queued.add(j)
                    work.append(j)
    return [value or 0 for value in state]


def boundary_review(functions, resolver, summaries, *, decoded, local_subroutines_of=lambda f: (),
                    boundary='aapcs', workers=1, progress=None, prepared_analysis=None):
    """Code whose flags the boundary contract alone makes dead or undefined.

    Compiled code passes no flags through public interfaces, so each finding
    is hand-written code, an unmodelled idiom or an analysis gap:

    - ``flag-result-to-boundary``: a compare or test whose flags nothing
      reads but that reach a return, tail call or public call unchanged (a
      helper returning or passing flags).
    - ``flags-read-after-public-call``: a condition or carry read of flags an
      import or register call left undefined (a callee returning flags).
      Imported RTABI compare helpers return NZCV by definition.
    - ``flags-read-at-entry``: such a read of the flags a caller passed in.
      Direct callers keep them exact; register callers do not.

    The conservative contract keeps every one of these exact.
    """
    if type(workers) is not int or not 1 <= workers <= 64:
        raise ValueError('guest flag worker count must be 1..64')
    if boundary == 'conservative':
        return []
    by_ordinal = {function.ordinal: function for function in functions}
    if len(by_ordinal) != len(functions):
        raise ValueError('guest flag review received duplicate function ordinals')
    ordinals = [function.ordinal for function in functions]
    if prepared_analysis is None:
        prepared_analysis = prepare_library_flag_analysis(
            functions, resolver, decoded, local_subroutines_of=local_subroutines_of)
    if set(prepared_analysis.graphs) != set(ordinals):
        raise ValueError('guest flag prepared analysis does not match function ordinals')
    prepared = prepared_analysis.graphs
    if workers == 1 or len(ordinals) < 2:
        rows = [
            (ordinal, _review_flag_function(
                by_ordinal[ordinal], resolver, summaries, decoded[ordinal],
                boundary, prepared=prepared[ordinal]))
            for ordinal in ordinals
        ]
        if progress is not None:
            progress(len(ordinals), len(ordinals), 1, 1)
        return [finding for _ordinal, group in rows for finding in group]

    chunks = _balanced_chunks(by_ordinal, ordinals, workers)
    active_workers = min(workers, len(chunks))
    findings_by_ordinal = {}
    completed = 0
    with _inherited_state_pool(active_workers, _init_flag_boundary_worker,
                               (by_ordinal, resolver, summaries, decoded,
                                prepared, boundary)) as executor:
        for _chunk_id, rows in _bounded_chunk_results(
                executor, _review_flag_chunk, chunks,
                max_pending=max(2, active_workers * 2)):
            for ordinal, findings in rows:
                if ordinal in findings_by_ordinal or ordinal not in by_ordinal:
                    raise ValueError('guest flag review returned duplicate or unknown ordinal')
                findings_by_ordinal[ordinal] = findings
                completed += 1
            if progress is not None:
                progress(completed, len(ordinals), active_workers, active_workers)
    if set(findings_by_ordinal) != set(ordinals):
        raise ValueError('guest flag review returned an incomplete ordinal set')
    return [finding for ordinal in ordinals for finding in findings_by_ordinal[ordinal]]
