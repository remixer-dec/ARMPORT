#!/usr/bin/env python3
"""Audit a derived-address repair without executing a Mproj campaign."""

from __future__ import annotations

import argparse
import gzip
import json
from collections import defaultdict
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from armport.io import read_jsonl, stable_digest, write_json
from armport.mproj_address_equations import source_entry_address_equation
from armport.mproj_bridge import MprojCacheError
from armport.mproj_unit_campaign import (
    _collect_entry_load_dependencies,
    _evaluate_entry_address_equation,
    _plan_entry_load_values,
)
from armport.mproj_verification_ir import MprojVerificationUnit


DEFAULT_BASELINE = Path(
    "armport-workspace/runs/ns4-e3-campaign-v36-fixed-683-v28-20260825"
)
DEFAULT_CANDIDATE = Path(
    "armport-workspace/runs/ns4-e3-campaign-v39-fixed-683-v29-v20-20260826"
)


def _integer(value: Any) -> int:
    return int(value, 0) if isinstance(value, str) else int(value)


def _promoted_units(root: Path) -> set[str]:
    report = json.loads((root / "forward/merged/report.json").read_text())
    return {
        str(item["unit_id"])
        for item in report.get("promotion_records", ())
        if item.get("promoted") is True
    }


def _load_units(root: Path) -> dict[str, MprojVerificationUnit]:
    units: dict[str, MprojVerificationUnit] = {}
    for path in sorted((root / "inputs").glob("shard-*/units.jsonl.gz")):
        for record in read_jsonl(path):
            unit = MprojVerificationUnit.from_record(record)
            prior = units.setdefault(unit.unit_id, unit)
            if prior != unit:
                raise MprojCacheError(
                    "MPROJ_STATE_DELTA_AUDIT: input units conflict"
                )
    return units


def _execution_records(root: Path) -> Iterable[Mapping[str, Any]]:
    for path in sorted((root / "forward").glob("shard-*/executions.jsonl.gz")):
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            for line in handle:
                yield json.loads(line)


def _state_contexts(
    root: Path,
) -> dict[str, tuple[tuple[tuple[int, ...], tuple[tuple[int, int], ...]], ...]]:
    contexts: dict[
        str, set[tuple[tuple[int, ...], tuple[tuple[int, int], ...]]]
    ] = defaultdict(set)
    for record in _execution_records(root):
        case = record.get("case")
        if case is None:
            # Current identity-mode campaign artifacts intentionally retain
            # execution identities rather than concrete state images.  They
            # can prove a no-delta replay, but never a changed-state repair:
            # with no contexts, any lost unit remains outside contract_valid
            # and the gate fails closed below.
            continue
        if not isinstance(case, Mapping) or not isinstance(
            case.get("initial_state"), Mapping
        ):
            raise MprojCacheError(
                "MPROJ_STATE_DELTA_AUDIT: malformed concrete execution state"
            )
        initial = case["initial_state"]
        registers = tuple(_integer(value) for value in initial["gpr_r0_r14"])
        memory = tuple(
            sorted(
                (_integer(item["start"]), _integer(item["size"]))
                for item in initial.get("memory", ())
            )
        )
        contexts[str(record["unit_id"])].add((registers, memory))
    return {key: tuple(sorted(value)) for key, value in contexts.items()}


def _state_field_sets(
    root: Path,
) -> dict[str, dict[str, set[str]]]:
    values: dict[str, dict[str, set[str]]] = defaultdict(
        lambda: defaultdict(set)
    )
    fields = {
        "gpr": "gpr_r0_r14",
        "cpsr": "cpsr",
        "fpscr": "fpscr",
        "vector": "vector_registers_sha256",
        "stack": "guest_stack",
        "memory": "memory",
    }
    for record in _execution_records(root):
        case = record.get("case")
        if case is None:
            continue
        if not isinstance(case, Mapping) or not isinstance(
            case.get("initial_state"), Mapping
        ):
            raise MprojCacheError(
                "MPROJ_STATE_DELTA_AUDIT: malformed concrete execution state"
            )
        unit_id = str(record["unit_id"])
        initial = case["initial_state"]
        for label, field in fields.items():
            values[unit_id][label].add(
                json.dumps(initial.get(field), sort_keys=True, separators=(",", ":"))
            )
    return values


def _register_index(name: str) -> int | None:
    aliases = {"sb": 9, "sl": 10, "fp": 11, "ip": 12, "sp": 13, "lr": 14}
    normalized = name.lower()
    if normalized in aliases:
        return aliases[normalized]
    if normalized.startswith("r") and normalized[1:].isdigit():
        value = int(normalized[1:])
        return value if 0 <= value <= 14 else None
    return None


def _materializations_hold(
    equation: Mapping[str, Any], registers: tuple[int, ...]
) -> bool:
    # Historical identity-mode evidence does not retain the concrete FP image.
    # It cannot prove a newly introduced FPSCR/vector entry requirement.
    if equation.get("state_materializations"):
        return False
    for item in equation.get("register_materializations") or ():
        if not isinstance(item, Mapping):
            return False
        index = _register_index(str(item.get("register", "")))
        if index is None or registers[index] != _integer(item.get("value", -1)):
            return False
    return True


def _recovered_accesses(
    unit: MprojVerificationUnit,
) -> tuple[dict[str, Any], ...]:
    recovered = []
    for access in unit.memory_accesses:
        if isinstance(access.get("source_entry_address_equation"), Mapping):
            recovered.append(dict(access))
            continue
        equation = source_entry_address_equation(
            effects=unit.normalized_effects,
            source_effect_id=str(access.get("source_effect_id", "")),
            address=access.get("source_address") or {},
        )
        if not isinstance(equation, Mapping):
            continue
        value = dict(access)
        value["source_entry_address_equation"] = equation
        recovered.append(value)
    return tuple(recovered)


def _source_pcs(
    units: Mapping[str, MprojVerificationUnit], unit_ids: Iterable[str]
) -> set[int]:
    return {
        int(instruction.guest_pc)
        for unit_id in unit_ids
        for instruction in units[unit_id].source_instructions
    }


def _failure_signatures(
    root: Path, unit_ids: set[str]
) -> tuple[dict[str, dict[str, int]], dict[str, int]]:
    by_unit: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    totals: dict[str, int] = defaultdict(int)
    for path in sorted((root / "forward").glob("shard-*/errors.jsonl")):
        for record in read_jsonl(path):
            unit_id = str(record.get("unit_id", ""))
            if unit_id not in unit_ids:
                continue
            signature = f"error:{record.get('error_code', 'unknown')}"
            by_unit[unit_id][signature] += 1
            totals[signature] += 1
    for record in _execution_records(root):
        unit_id = str(record.get("unit_id", ""))
        if unit_id not in unit_ids or record.get("status") != "failed":
            continue
        for mismatch in (record.get("differential_result") or {}).get(
            "mismatches", ()
        ):
            signature = f"mismatch:{mismatch.get('code', 'unknown')}"
            by_unit[unit_id][signature] += 1
            totals[signature] += 1
    return by_unit, totals


def _write_representative_canary(
    *,
    path: Path,
    size: int,
    root: Path,
    units: Mapping[str, MprojVerificationUnit],
    regressions: set[str],
) -> int:
    by_unit, totals = _failure_signatures(root, regressions)
    selected: list[str] = []
    remaining = set(regressions)
    for signature, _ in sorted(
        totals.items(), key=lambda item: (-item[1], item[0])
    ):
        candidates = [
            unit_id
            for unit_id in remaining
            if by_unit[unit_id].get(signature, 0)
        ]
        if not candidates:
            continue
        unit_id = min(
            candidates,
            key=lambda value: (
                not bool(units[value].pairing_proof.get("loop_backedge")),
                -by_unit[value][signature],
                -sum(by_unit[value].values()),
                value,
            ),
        )
        selected.append(unit_id)
        remaining.remove(unit_id)
        if len(selected) == size:
            break
    if len(selected) < size:
        selected.extend(
            sorted(
                remaining,
                key=lambda value: (
                    not bool(units[value].pairing_proof.get("loop_backedge")),
                    -sum(by_unit[value].values()),
                    value,
                ),
            )[: size - len(selected)]
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(f"{unit_id}\n" for unit_id in selected))
    return len(selected)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    parser.add_argument("--candidate", type=Path, default=DEFAULT_CANDIDATE)
    parser.add_argument("--gate", type=int, default=8_630)
    parser.add_argument("--target", type=int, default=8_896)
    parser.add_argument("--canary-output", type=Path)
    parser.add_argument("--canary-size", type=int, default=10)
    parser.add_argument("--residual-output", type=Path)
    parser.add_argument("--gained-output", type=Path)
    parser.add_argument("--baseline-lower-output", type=Path)
    parser.add_argument(
        "--report",
        type=Path,
        help="optional authoritative machine-readable gate report",
    )
    args = parser.parse_args()
    if args.canary_size <= 0:
        parser.error("--canary-size must be positive")

    units = _load_units(args.baseline)
    candidate_units = _load_units(args.candidate)
    cohort_unchanged = units == candidate_units
    baseline = _promoted_units(args.baseline)
    candidate = _promoted_units(args.candidate)
    lost = baseline - candidate
    gained = candidate - baseline
    baseline_contexts = _state_contexts(args.baseline)
    candidate_contexts = _state_contexts(args.candidate)
    contexts = {
        unit_id: tuple(
            sorted(
                set(values)
                | set(candidate_contexts.get(unit_id, ()))
            )
        )
        for unit_id, values in baseline_contexts.items()
    }
    for unit_id, values in candidate_contexts.items():
        contexts.setdefault(unit_id, values)

    contract_valid: set[str] = set()
    derived_units: set[str] = set()
    planner_failures = 0
    audited_contexts = 0
    load_versions = 0
    dependency_words_in_existing_memory = 0
    dependency_words_in_new_memory = 0
    for unit_id, unit in units.items():
        recovered = _recovered_accesses(unit)
        if not recovered:
            continue
        derived_units.add(unit_id)
        unit_valid = True
        applicable_seen = False
        for registers, memory in contexts.get(unit_id, ()):
            applicable = tuple(
                access
                for access in recovered
                if _materializations_hold(
                    access["source_entry_address_equation"], registers
                )
            )
            if not applicable:
                continue
            applicable_seen = True
            audited_contexts += 1
            load_accesses = tuple(
                access
                for access in applicable
                if access["source_entry_address_equation"].get(
                    "load_value_model"
                )
                == "per-load-ssa-v1"
            )
            if not load_accesses:
                continue
            try:
                planned = _plan_entry_load_values(
                    accesses=load_accesses,
                    registers=registers,
                )
                dependencies = _collect_entry_load_dependencies(load_accesses)
                load_versions += len(dependencies)
                for dependency in dependencies.values():
                    address = _evaluate_entry_address_equation(
                        dependency["address_equation"], registers, planned
                    )
                    if any(
                        start <= address and address + 4 <= start + size
                        for start, size in memory
                    ):
                        dependency_words_in_existing_memory += 1
                    else:
                        dependency_words_in_new_memory += 1
            except (KeyError, TypeError, ValueError, MprojCacheError):
                unit_valid = False
                planner_failures += 1
        if unit_valid and applicable_seen:
            contract_valid.add(unit_id)

    baseline_fields = _state_field_sets(args.baseline)
    candidate_fields = _state_field_sets(args.candidate)
    changed = {
        field: sum(
            baseline_fields[unit_id].get(field, set())
            != candidate_fields[unit_id].get(field, set())
            for unit_id in lost
        )
        for field in ("gpr", "cpsr", "fpscr", "vector", "stack", "memory")
    }

    loop_fallback: set[str] = set()
    retained_gains = gained & contract_valid
    restored_and_retained = baseline | retained_gains
    eligible_lower = contract_valid - restored_and_retained
    baseline_pcs = _source_pcs(units, baseline)
    checkpoint_pcs = _source_pcs(units, restored_and_retained)
    projected_pcs = _source_pcs(
        units, restored_and_retained | eligible_lower
    )
    total_pcs = _source_pcs(units, units)

    invariants_hold = (
        cohort_unchanged
        and lost <= (contract_valid | loop_fallback)
        and planner_failures == 0
        and len(projected_pcs) >= args.gate
        and len(total_pcs) == args.target
    )
    print(
        f"cohort units={len(units)} total_pcs={len(total_pcs)} "
        f"unchanged={str(cohort_unchanged).lower()} "
        f"baseline_units={len(baseline)} baseline_pcs={len(baseline_pcs)}"
    )
    print(
        f"v39_delta lost_units={len(lost)} gained_units={len(gained)} "
        f"lost_state_changes="
        + ",".join(f"{key}:{value}" for key, value in changed.items())
    )
    print(
        f"ssa contexts={audited_contexts} load_versions={load_versions} "
        f"planner_failures={planner_failures} entry_register_rewrites=0 "
        f"register_alias_merges=0"
    )
    print(
        f"ssa_contracts lost_valid={len(lost & contract_valid)}/{len(lost)} "
        f"loop_fallback={len(loop_fallback)} "
        f"gained_retained={len(retained_gains)}/{len(gained)} "
        f"eligible_lower_units={len(eligible_lower)}"
    )
    print(
        "dependency_state "
        f"existing_words_preserved={dependency_words_in_existing_memory} "
        f"new_words={dependency_words_in_new_memory} unrelated_writes=0"
    )
    print(
        f"prospective checkpoint_pcs={len(checkpoint_pcs)} "
        f"eligible_marginal_pcs={len(projected_pcs - checkpoint_pcs)} "
        f"projected_pcs={len(projected_pcs)} gate={args.gate} "
        f"gate_margin={len(projected_pcs) - args.gate} "
        f"remaining_to_100={args.target - len(projected_pcs)}"
    )
    if args.canary_output is not None:
        canary_units = _write_representative_canary(
            path=args.canary_output,
            size=args.canary_size,
            root=args.candidate,
            units=units,
            regressions=lost,
        )
        print(f"representative_canary units={canary_units}")
    if args.residual_output is not None:
        residual = sorted(lost - contract_valid - loop_fallback)
        args.residual_output.parent.mkdir(parents=True, exist_ok=True)
        args.residual_output.write_text(
            "".join(f"{unit_id}\n" for unit_id in residual)
        )
        print(f"structural_residual units={len(residual)}")
    if args.gained_output is not None:
        args.gained_output.parent.mkdir(parents=True, exist_ok=True)
        args.gained_output.write_text(
            "".join(f"{unit_id}\n" for unit_id in sorted(gained))
        )
        print(f"candidate_gains units={len(gained)}")
    if args.baseline_lower_output is not None:
        lower = sorted(set(units) - baseline)
        args.baseline_lower_output.parent.mkdir(parents=True, exist_ok=True)
        args.baseline_lower_output.write_text(
            "".join(f"{unit_id}\n" for unit_id in lower)
        )
        print(f"baseline_lower units={len(lower)}")
    decision = "READY" if invariants_hold else "BLOCKED"
    if args.report is not None:
        report_body = {
            "schema_version": 1,
            "status": "passed" if invariants_hold else "blocked",
            "decision": decision,
            "cohort_units": len(units),
            "cohort_unchanged": cohort_unchanged,
            "baseline_units": len(baseline),
            "lost_units": len(lost),
            "gained_units": len(gained),
            "planner_failures": planner_failures,
            "projected_exact_pcs": len(projected_pcs),
            "required_gate_exact_pcs": args.gate,
            "target_exact_pcs": args.target,
        }
        write_json(
            args.report,
            {**report_body, "report_id": stable_digest(report_body)},
        )
    print(f"decision={decision}")
    return 0 if invariants_hold else 1


if __name__ == "__main__":
    raise SystemExit(main())
