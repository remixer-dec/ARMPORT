"""Exact source-level ownership rules for guest and floating-point flags."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any


MPROJ_FP_FLAG_OWNERSHIP_VERSION = "single-exact-compare-final-vmrs-v1"
MPROJ_PATHWISE_FP_FLAG_OWNERSHIP_VERSION = (
    "paired-compare-vmrs-last-executed-v1"
)


@dataclass(frozen=True, slots=True)
class MprojFpFlagTransferPlan:
    selection: str
    source_compare_count: int
    source_compare_ordinal: int | None


def source_fp_compare_transfer_plan(
    effects: Iterable[Mapping[str, Any]],
) -> MprojFpFlagTransferPlan | None:
    """Prove how an executed cache FP compare owns final guest CPSR.NZCV."""

    source = tuple(
        effect for effect in effects if effect.get("side") == "arm32_source"
    )
    compare_indexes: list[int] = []
    guest_writer_indexes: list[int] = []
    transfer_by_compare: dict[int, int] = {}
    compare_ordinal = -1
    final_transfer: int | None = None
    for index, effect in enumerate(source):
        mnemonic = str(effect.get("mnemonic", "")).lower()
        writes = {str(item).lower() for item in effect.get("register_writes", ())}
        is_compare = mnemonic.startswith(("vcmp.", "vcmpe.")) and bool(
            writes & {"fpscr", "fpscr_nzcv"}
        )
        if is_compare:
            compare_ordinal += 1
            compare_indexes.append(index)
        if not _writes_guest_nzcv(mnemonic, writes):
            continue
        guest_writer_indexes.append(index)
        reads_fpscr = any(
            isinstance(item, Mapping)
            and str(item.get("name", "")).lower() == "fpscr"
            for item in tuple(effect.get("operands") or ())
        )
        final_transfer = (
            compare_ordinal
            if mnemonic == "vmrs" and reads_fpscr and compare_ordinal >= 0
            else None
        )
        if final_transfer is not None:
            transfer_by_compare[final_transfer] = index
    if len(compare_indexes) == 1 and final_transfer == 0:
        return MprojFpFlagTransferPlan("source_ordinal", 1, 0)
    if len(compare_indexes) < 2:
        return None
    expected_writers: list[int] = []
    for ordinal, compare_index in enumerate(compare_indexes):
        transfer_index = transfer_by_compare.get(ordinal)
        if transfer_index != compare_index + 1:
            return None
        expected_writers.append(transfer_index)
    if guest_writer_indexes != expected_writers:
        return None
    return MprojFpFlagTransferPlan(
        "last_executed", len(compare_indexes), None
    )


def source_fp_compare_transfer_index(
    effects: Iterable[Mapping[str, Any]],
) -> int | None:
    """Identify the sole FP compare supplying the final guest CPSR.NZCV write.

    Linear order is sufficient only when there is one source FP compare.  A
    multi-compare unit needs path-sensitive source/cache correspondence and is
    deliberately rejected here.
    """

    plan = source_fp_compare_transfer_plan(effects)
    return (
        plan.source_compare_ordinal
        if plan is not None and plan.selection == "source_ordinal"
        else None
    )


def _writes_guest_nzcv(mnemonic: str, writes: set[str]) -> bool:
    return "cpsr" in writes or mnemonic in {
        "adcs", "adds", "ands", "asrs", "bics", "cmn", "cmp",
        "eors", "lsls", "lsrs", "movs", "muls", "mvns", "orrs",
        "rors", "rrxs", "rsbs", "rscs", "sbcs", "subs", "teq",
        "tst", "vmrs",
    }
