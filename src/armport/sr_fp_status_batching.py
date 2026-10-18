"""Plan cumulative FP status commits over contiguous scalar arithmetic.

The last instruction retains the complete status commit. Everything outside
the explicitly tagged, unconditional, non-memory arithmetic shape ends a run.
No control edge or possible memory fault is crossed. One flag-preserving FPCR
guard per run retains every original commit when exception traps are enabled.
"""
from collections.abc import Iterable
from dataclasses import dataclass
import re

from .errors import InputError
from .sr_template_core import TemplateResult


VERSION = 'v1'
GUARD_LINES = ('mrs x17, fpcr', 'movz w12, #0x9f00', 'and w17, w17, w12')


@dataclass(frozen=True)
class StatusBatchPlan:
    deferred: dict[int, int]
    starts: frozenset[int]


def plan_status_batches(
    ranges: Iterable[tuple[int, int, TemplateResult | None]],
    *, entries: frozenset[int] = frozenset(),
) -> StatusBatchPlan:
    """Map each deferred source RVA to its mandatory terminal commit RVA."""
    deferred: dict[int, int] = {}
    starts: set[int] = set()
    run: list[int] = []
    expected_next: int | None = None

    def finish() -> None:
        if len(run) > 1:
            deferred.update((rva, run[-1]) for rva in run[:-1])
            starts.add(run[0])
        run.clear()

    for rva, size, result in ranges:
        if type(rva) is not int or type(size) is not int or size not in {2, 4}:
            raise InputError('SR_FP_STATUS_BATCH: invalid source range')
        eligible = (result is not None and bool(result.fp_status_commit)
                    and len(result.lines) > len(result.fp_status_commit)
                    and result.lines[-len(result.fp_status_commit):] == result.fp_status_commit
                    and result.control_kind == 'fallthrough'
                    and result.trap_code is None
                    and result.memory_effects == frozenset({'none'})
                    and not result.clobbers_nzcv
                    and 'fpscr' not in result.reads
                    and not any(re.search(r'\b[wx]17\b', line) for line in result.lines))
        if not eligible or rva != expected_next or rva in entries:
            finish()
        if eligible:
            run.append(rva)
        expected_next = rva + size
    finish()
    return StatusBatchPlan(deferred, frozenset(starts))


def guarded_status_body(result: TemplateResult, rva: int, *, first: bool) -> tuple[str, ...]:
    """Skip intermediate commits only when the run's FP traps are disabled."""
    if (not result.fp_status_commit
            or result.lines[-len(result.fp_status_commit):] != result.fp_status_commit):
        raise InputError('SR_FP_STATUS_BATCH: missing scalar status fragment')
    label = f'.Lsr_fp_status_skip_{rva:08x}'
    return (*(GUARD_LINES if first else ()),
            *result.lines[:-len(result.fp_status_commit)],
            f'cbz w17, {label}', *result.fp_status_commit, f'{label}:')
