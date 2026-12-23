"""Compact, process-local decode reuse and bounded parallel source decoding.

ARM operands use Capstone's public ctypes record layout only for transport between
processes running the same installed library. These records never enter persisted
packets, artifact identities or the result cache. Workers own independent ELF streams;
only the parent updates discovery facts, in deterministic source order.
"""
from collections import deque
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, replace
from functools import cache
import multiprocessing
from pathlib import Path

from .worker_process import exit_with_parent


@cache
def _register_names():
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, arm_const
    decoder = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    return tuple(decoder.reg_name(i) for i in range(arm_const.ARM_REG_ENDING))


@dataclass(slots=True, frozen=True)
class CompactInstruction:
    address: int
    size: int
    id: int
    mnemonic: str
    op_str: str
    bytes: bytes
    cc: int
    writeback: bool
    update_flags: bool
    usermode: bool
    vector_size: int
    vector_data: int
    cps_mode: int
    cps_flag: int
    post_index: bool
    mem_barrier: int
    groups: tuple
    regs_read: tuple
    regs_write: tuple
    _access: tuple | None
    _operands: bytes

    @property
    def operands(self):
        from ctypes import sizeof
        from capstone.arm import ArmOp
        width = sizeof(ArmOp)
        return tuple(ArmOp.from_buffer_copy(self._operands, offset)
                     for offset in range(0, len(self._operands), width))

    def reg_name(self, register, default=None):
        names = _register_names()
        return (names[register] or default) if 0 <= register < len(names) else default

    def group(self, group):
        return group in self.groups

    def regs_access(self):
        if self._access is None:
            raise ValueError('source register-access metadata unavailable')
        return self._access

    def reg_read(self, register):
        return register in self.regs_read

    def reg_write(self, register):
        return register in self.regs_write


def compact_decode(decoded):
    entries = []
    for entry in decoded.entries:
        instruction = entry.instruction
        if instruction is not None and not isinstance(instruction, CompactInstruction):
            try:
                reads, writes = instruction.regs_access()
                access = (tuple(reads), tuple(writes))
            except Exception:
                access = None
            instruction = CompactInstruction(
                address=int(instruction.address), size=int(instruction.size),
                id=int(instruction.id), mnemonic=instruction.mnemonic, op_str=instruction.op_str,
                bytes=bytes(instruction.bytes), cc=int(instruction.cc),
                writeback=bool(instruction.writeback), update_flags=bool(instruction.update_flags),
                usermode=bool(instruction.usermode), vector_size=int(instruction.vector_size),
                vector_data=int(instruction.vector_data), cps_mode=int(instruction.cps_mode),
                cps_flag=int(instruction.cps_flag), post_index=bool(getattr(instruction, 'post_index', False)),
                mem_barrier=int(instruction.mem_barrier), groups=tuple(instruction.groups),
                regs_read=tuple(instruction.regs_read), regs_write=tuple(instruction.regs_write),
                _access=access, _operands=b''.join(bytes(op) for op in instruction.operands))
        entries.append(replace(entry, instruction=instruction))
    return replace(decoded, entries=entries)


_worker_context = None
_worker_handle = None


def _initialize_worker(path, context):
    global _worker_context, _worker_handle
    from .extract_elf import _load_dependencies
    exit_with_parent()
    capstone, arm_const, types = _load_dependencies()
    _worker_handle = Path(path).open('rb')
    _worker_context = dict(context, elf=types[0](_worker_handle),
                           capstone=capstone, arm_const=arm_const)


def _decode_batch(job):
    from .extract_decode import _decode_reachable
    symbols, noreturn = job
    context = _worker_context
    results = []
    for symbol in symbols:
        decoded = _decode_reachable(
            elf=context['elf'], symbol=symbol,
            mappings=context['mappings'].get(symbol.section_index, []),
            relocations=context['relocations'].get(symbol.section_index, {}),
            address_relocations=context['address_relocations'],
            address_names=context['address_names'], capstone=context['capstone'],
            arm_const=context['arm_const'], executable_sections=context['executable_sections'],
            symbol_by_address=context['symbol_by_address'], architecture=context['architecture'],
            known_noreturn_addresses=noreturn)
        results.append(compact_decode(decoded))
    return results


class DecodeExecutor:
    """Lazy pool with bounded submissions/results and deterministic ordered merge."""
    def __init__(self, path, context, workers):
        if workers < 1:
            raise ValueError('decode workers must be positive')
        self.path, self.context, self.workers = path, context, workers
        self.pool = None

    def close(self):
        if self.pool is not None:
            self.pool.shutdown(wait=True, cancel_futures=True)

    def decode(self, symbols, noreturn):
        if not symbols:
            return
        if self.pool is None:
            # Spawn avoids inheriting logger threads or shared seekable ELF handles.
            self.pool = ProcessPoolExecutor(max_workers=self.workers,
                mp_context=multiprocessing.get_context('spawn'),
                initializer=_initialize_worker, initargs=(self.path, self.context))
        pending = deque()
        jobs = iter(self._batches(symbols, frozenset(noreturn)))
        # In-order merge: a deeper window keeps workers busy behind one large function.
        for _ in range(self.workers * 8):
            job = next(jobs, None)
            if job is None:
                break
            pending.append((job[0], self.pool.submit(_decode_batch, job)))
        while pending:
            batch, future = pending.popleft()
            results = future.result()
            if len(results) != len(batch):
                raise RuntimeError('source decode worker returned an incomplete batch')
            for symbol, decoded in zip(batch, results):
                yield symbol, decoded
            job = next(jobs, None)
            if job is not None:
                pending.append((job[0], self.pool.submit(_decode_batch, job)))

    @staticmethod
    def _batches(symbols, noreturn):
        batch, size = [], 0
        for symbol in symbols:
            if batch and (len(batch) >= 64 or size + symbol.size > 16_384):
                yield batch, noreturn
                batch, size = [], 0
            batch.append(symbol)
            size += symbol.size
        if batch:
            yield batch, noreturn
