"""Exact source-level ownership rules for guest and floating-point flags."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .mproj_fp_semantics import is_exact_vmrs_nzcv_transfer


MPROJ_FP_FLAG_OWNERSHIP_VERSION = "single-exact-compare-vmrs-cutpoint-v4"
MPROJ_PATHWISE_FP_FLAG_OWNERSHIP_VERSION = (
    "paired-compare-vmrs-offset-events-v3"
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
    current_compare_ordinal: int | None = None
    final_transfer: int | None = None
    for index, effect in enumerate(source):
        mnemonic = str(effect.get("mnemonic", "")).lower()
        writes = {str(item).lower() for item in effect.get("register_writes", ())}
        is_compare = _is_fp_compare(mnemonic, writes)
        if is_compare:
            compare_ordinal += 1
            compare_indexes.append(index)
            current_compare_ordinal = compare_ordinal
        elif writes & {"fpscr", "fpscr_nzcv"}:
            # A VMSR or another unmodelled FPSCR.NZCV producer severs compare
            # ownership.  A later VMRS would transfer that value, not the
            # preceding compare result observed in cache PSTATE.
            current_compare_ordinal = None
        if not _writes_guest_nzcv(mnemonic, writes):
            continue
        guest_writer_indexes.append(index)
        final_transfer = (
            current_compare_ordinal
            if is_exact_vmrs_nzcv_transfer(effect)
            and current_compare_ordinal is not None
            else None
        )
        if final_transfer is not None:
            transfer_by_compare[final_transfer] = index
    if (len(compare_indexes) == 1 and final_transfer == 0
            and transfer_by_compare.get(0) == compare_indexes[0] + 1):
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


def source_fp_immediate_transfer_ordinals(
    effects: Iterable[Mapping[str, Any]],
) -> frozenset[int]:
    """Name compares immediately followed by an exact APSR.NZCV transfer."""

    source = tuple(
        effect for effect in effects if effect.get("side") == "arm32_source"
    )
    result: set[int] = set()
    compare_ordinal = -1
    for index, effect in enumerate(source):
        mnemonic = str(effect.get("mnemonic", "")).lower()
        writes = {str(item).lower() for item in effect.get("register_writes", ())}
        if not _is_fp_compare(mnemonic, writes):
            continue
        compare_ordinal += 1
        if index + 1 < len(source) and is_exact_vmrs_nzcv_transfer(
            source[index + 1]
        ):
            result.add(compare_ordinal)
    return frozenset(result)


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
        "tst",
    }


def _is_fp_compare(mnemonic: str, writes: set[str]) -> bool:
    return mnemonic.startswith(("vcmp.", "vcmpe.")) and bool(
        writes & {"fpscr", "fpscr_nzcv"}
    )
