"""Serial and spawned-worker directed preflight for Mproj units."""

from __future__ import annotations

import multiprocessing
import re
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .mproj_block_anchors import MprojBlockAnchor
from .mproj_bridge import MprojCacheError, parse_mproj_cache
from .mproj_campaign import (
    MprojGeneratedStateRecipe,
    generate_mproj_state_recipes,
)
from .mproj_cfg import MprojDirectedPathRecipe, build_directed_path_recipes
from .mproj_emulator import MprojUnicornBoundaryRunner
from .mproj_exit_automaton import MprojPairedExitAutomaton
from .mproj_unit_state import (
    _materialize_directed_path_state,
    _materialize_unit_campaign_state,
)
from .mproj_verification_ir import MprojVerificationUnit


@dataclass(frozen=True, slots=True)
class _DirectedPreflightInputs:
    anchors_by_id: Mapping[str, MprojBlockAnchor]
    base_recipe: MprojGeneratedStateRecipe
    instruction_limit: int

def _prepare_directed_preflight_inputs(
    *,
    anchors: Iterable[MprojBlockAnchor],
    master_seed: int,
    instruction_limit: int,
) -> _DirectedPreflightInputs:
    """Validate and index call-scoped inputs once, not once per worker task."""

    if instruction_limit <= 0:
        raise MprojCacheError("MPROJ_DIRECTED_SOURCE_PREFLIGHT: invalid limit")
    anchor_values = tuple(anchors)
    anchors_by_id = {item.anchor_id: item for item in anchor_values}
    if len(anchors_by_id) != len(anchor_values):
        raise MprojCacheError("MPROJ_DIRECTED_SOURCE_PREFLIGHT: duplicate anchor")
    recipes_by_family = {
        item.family: item
        for item in generate_mproj_state_recipes(master_seed=master_seed)
    }
    base_recipe = recipes_by_family.get("scalar:lane")
    if base_recipe is None:
        raise MprojCacheError(
            "MPROJ_DIRECTED_SOURCE_PREFLIGHT: base state recipe is unavailable"
        )
    return _DirectedPreflightInputs(anchors_by_id, base_recipe, instruction_limit)

def preflight_mproj_directed_source_recipes(
    *,
    runner: MprojUnicornBoundaryRunner,
    units: Iterable[MprojVerificationUnit],
    anchors: Iterable[MprojBlockAnchor],
    master_seed: int,
    instruction_limit: int = 10_000,
    progress_callback: Callable[[int, int, int, int], None] | None = None,
) -> dict[str, Any]:
    """Execute every generated recipe on ARM32 and require its named edge."""

    inputs = _prepare_directed_preflight_inputs(
        anchors=anchors, master_seed=master_seed, instruction_limit=instruction_limit,
    )
    return _preflight_directed_source_recipes(
        runner=runner, units=units, inputs=inputs, progress_callback=progress_callback,
    )

def _preflight_directed_source_recipes(
    *,
    runner: MprojUnicornBoundaryRunner,
    units: Iterable[MprojVerificationUnit],
    inputs: _DirectedPreflightInputs,
    progress_callback: Callable[[int, int, int, int], None] | None = None,
) -> dict[str, Any]:
    anchors_by_id = inputs.anchors_by_id
    base_recipe = inputs.base_recipe
    instruction_limit = inputs.instruction_limit
    generated_count = 0
    executed_count = 0
    reached_count = 0
    reason_counts: Counter[str] = Counter()
    failure_samples: list[dict[str, Any]] = []
    pending: list[tuple[MprojVerificationUnit, tuple[MprojDirectedPathRecipe, ...]]] = []
    for unit in units:
        unit.validate_identity()
        generated, rejected = build_directed_path_recipes(
            source_instructions=unit.source_instructions,
            effects=runner.corrected_source_effects(unit),
            writable_elf_ranges=runner.directed_writable_elf_ranges,
            immutable_elf_regions=runner.directed_immutable_elf_regions,
        )
        generated_count += len(generated)
        for rejection in rejected:
            reason = str(
                rejection.get("reason_code")
                or rejection.get("reason")
                or "DIRECTED_RECIPE_REJECTED"
            )
            reason_counts[f"RECIPE_REJECTED_{reason.upper()}"] += 1
        if generated:
            pending.append((unit, generated))
    if progress_callback is not None:
        progress_callback(0, generated_count, reached_count, sum(reason_counts.values()))
    processed_count = 0
    reported = 0

    def report_progress(*, force: bool = False) -> None:
        nonlocal reported
        if progress_callback is not None and (
            force or processed_count - reported >= 8
        ):
            progress_callback(
                processed_count,
                generated_count,
                reached_count,
                sum(reason_counts.values()),
            )
            reported = processed_count

    for unit, generated in pending:
        runner.reset_unit_execution_state()
        entry_key = unit.entry_cutpoints[0].key
        entry_anchor_ids = {
            item.entry_anchor_id
            for item in unit.entry_cutpoints
            if item.entry_anchor_id is not None
        }
        if len(entry_anchor_ids) > 1:
            reason_counts["AMBIGUOUS_ENTRY_ANCHOR"] += 1
            processed_count += len(generated)
            report_progress()
            continue
        entry_anchor = (
            anchors_by_id.get(next(iter(entry_anchor_ids)))
            if entry_anchor_ids
            else None
        )
        if entry_anchor_ids and entry_anchor is None:
            reason_counts["ENTRY_ANCHOR_MISSING"] += 1
            processed_count += len(generated)
            report_progress()
            continue
        if entry_anchor is None:
            target = runner.dispatcher.require(entry_key)
        else:
            target = runner._fragment_owner_targets.get(unit.owner_fragment_index)
            if target is None:
                reason_counts["OWNER_TARGET_MISSING"] += 1
                processed_count += len(generated)
                report_progress()
                continue
        automaton = MprojPairedExitAutomaton(unit)
        for directed in generated:
            try:
                state = _materialize_unit_campaign_state(
                    runner=runner,
                    unit=unit,
                    entry_key=entry_key,
                    recipe=base_recipe,
                    fixed_gpr_overrides=dict(directed.gpr_overrides),
                )
                state = _materialize_directed_path_state(
                    state=state,
                    recipe=directed,
                )
                source_run = runner.run_arm(
                    target=target,
                    state=state,
                    paired_exit_automaton=automaton,
                    entry_anchor=entry_anchor,
                    instruction_limit=instruction_limit,
                )
            except Exception as error:
                error_text = str(error)
                error_code = error_text.split(":", 1)[0].strip()
                reason_counts[
                    error_code or "DIRECTED_SOURCE_EXECUTION_ERROR"
                ] += 1
                if len(failure_samples) < 20:
                    detail = (
                        error_text.split(":", 1)[1].strip()
                        if ":" in error_text
                        else error_text
                    )
                    failure_samples.append({
                        "owner_fragment_index": unit.owner_fragment_index,
                        "guest_pc": f"0x{directed.branch_guest_pc:x}",
                        "desired_outcome": directed.desired_outcome,
                        "derivation": directed.derivation,
                        "reason_code": (
                            error_code or "DIRECTED_SOURCE_EXECUTION_ERROR"
                        ),
                        "detail": re.sub(
                            r"(?i)\b[0-9a-f]{64}\b", "<identity>", detail
                        )[:160],
                    })
            else:
                executed_count += 1
                observed = {
                    str(item["outcome_id"])
                    for item in source_run.branch_trace
                    if item.get("outcome_id") is not None
                }
                if directed.target_outcome_id in observed:
                    reached_count += 1
                else:
                    reason_counts["DIRECTED_SOURCE_EDGE_NOT_REACHED"] += 1
                    if len(failure_samples) < 20:
                        observed_labels = sorted({
                            (
                                f"{item.get('kind', 'unknown')}@"
                                f"{item.get('instruction_guest_pc', item.get('guest_pc', '?'))}:"
                                f"{item.get('outcome', '?')}"
                            )
                            for item in source_run.branch_trace
                        })
                        failure_samples.append({
                            "owner_fragment_index": unit.owner_fragment_index,
                            "guest_pc": f"0x{directed.branch_guest_pc:x}",
                            "desired_outcome": directed.desired_outcome,
                            "derivation": directed.derivation,
                            "reason_code": "DIRECTED_SOURCE_EDGE_NOT_REACHED",
                            "observed": observed_labels[:12],
                        })
            processed_count += 1
            report_progress()
    report_progress(force=True)
    return {
        "generated": generated_count,
        "executed": executed_count,
        "reached": reached_count,
        "reason_counts": dict(sorted(reason_counts.items())),
        "failure_samples": failure_samples,
        "status": "passed" if not reason_counts else "blocked",
    }

_directed_preflight_worker_runner: MprojUnicornBoundaryRunner | None = None

_directed_preflight_worker_inputs: _DirectedPreflightInputs | None = None

def _initialize_directed_preflight_worker(
    cache_path: str,
    source_path: str,
    runtime_sha256: str,
    inputs: _DirectedPreflightInputs,
) -> None:
    """Build one isolated Unicorn runner for a source-preflight worker."""

    global _directed_preflight_worker_runner
    global _directed_preflight_worker_inputs
    _directed_preflight_worker_runner = MprojUnicornBoundaryRunner(
        cache=parse_mproj_cache(Path(cache_path)),
        source_path=Path(source_path),
        runtime_sha256=runtime_sha256,
    )
    _directed_preflight_worker_inputs = inputs

def _run_directed_preflight_worker(
    ordinal: int,
    unit: MprojVerificationUnit,
) -> tuple[int, dict[str, Any]]:
    """Execute one unit on the process-local source runner."""

    if (
        _directed_preflight_worker_runner is None
        or _directed_preflight_worker_inputs is None
    ):
        raise MprojCacheError(
            "MPROJ_DIRECTED_SOURCE_PREFLIGHT_WORKER: runner is unavailable"
        )
    result = _preflight_directed_source_recipes(
        runner=_directed_preflight_worker_runner,
        units=(unit,),
        inputs=_directed_preflight_worker_inputs,
    )
    return ordinal, result

def preflight_mproj_directed_source_recipes_parallel(
    *,
    runner: MprojUnicornBoundaryRunner,
    cache_path: Path,
    units: Iterable[MprojVerificationUnit],
    anchors: Iterable[MprojBlockAnchor],
    master_seed: int,
    workers: int,
    instruction_limit: int = 10_000,
    progress_callback: Callable[[int, int, int, int], None] | None = None,
) -> dict[str, Any]:
    """Run source recipes in isolated processes and merge in unit order."""

    if workers <= 0:
        raise MprojCacheError(
            "MPROJ_DIRECTED_SOURCE_PREFLIGHT_WORKER: invalid worker count"
        )
    unit_values = tuple(units)
    anchor_values = tuple(anchors)
    if workers == 1:
        return preflight_mproj_directed_source_recipes(
            runner=runner,
            units=unit_values,
            anchors=anchor_values,
            master_seed=master_seed,
            instruction_limit=instruction_limit,
            progress_callback=progress_callback,
        )

    inputs = _prepare_directed_preflight_inputs(
        anchors=anchor_values,
        master_seed=master_seed,
        instruction_limit=instruction_limit,
    )
    initial_reasons: Counter[str] = Counter()
    pending: list[tuple[int, MprojVerificationUnit, int]] = []
    generated_count = 0
    for ordinal, unit in enumerate(unit_values):
        unit.validate_identity()
        generated, rejected = build_directed_path_recipes(
            source_instructions=unit.source_instructions,
            effects=runner.corrected_source_effects(unit),
            writable_elf_ranges=runner.directed_writable_elf_ranges,
            immutable_elf_regions=runner.directed_immutable_elf_regions,
        )
        generated_count += len(generated)
        for rejection in rejected:
            reason = str(
                rejection.get("reason_code")
                or rejection.get("reason")
                or "DIRECTED_RECIPE_REJECTED"
            )
            initial_reasons[f"RECIPE_REJECTED_{reason.upper()}"] += 1
        if generated:
            pending.append((ordinal, unit, len(generated)))

    if progress_callback is not None:
        progress_callback(
            0, generated_count, 0, sum(initial_reasons.values())
        )
    if not pending:
        return {
            "generated": generated_count,
            "executed": 0,
            "reached": 0,
            "reason_counts": dict(sorted(initial_reasons.items())),
            "failure_samples": [],
            "status": "passed" if not initial_reasons else "blocked",
        }

    results: dict[int, dict[str, Any]] = {}
    expected_counts = {
        ordinal: expected for ordinal, _unit, expected in pending
    }
    completed = 0
    reached = 0
    live_reasons = initial_reasons.copy()
    context = multiprocessing.get_context("spawn")
    with ProcessPoolExecutor(
        max_workers=min(workers, len(pending)),
        mp_context=context,
        initializer=_initialize_directed_preflight_worker,
        initargs=(
            str(cache_path),
            str(runner.source_path),
            runner.runtime_sha256,
            inputs,
        ),
    ) as executor:
        futures = {
            executor.submit(
                _run_directed_preflight_worker,
                ordinal,
                unit,
            ): ordinal
            # Start the largest known recipe groups first to reduce the tail
            # where one busy worker leaves the rest idle. Results still merge
            # by the original unit ordinal, independently of dispatch order.
            for ordinal, unit, _expected in sorted(
                pending, key=lambda item: (-item[2], item[0])
            )
        }
        for future in as_completed(futures):
            ordinal, result = future.result()
            if ordinal != futures[future] or ordinal in results:
                raise MprojCacheError(
                    "MPROJ_DIRECTED_SOURCE_PREFLIGHT_WORKER: "
                    "result does not match submitted unit"
                )
            expected = expected_counts[ordinal]
            if int(result["generated"]) != expected:
                raise MprojCacheError(
                    "MPROJ_DIRECTED_SOURCE_PREFLIGHT_WORKER: "
                    "recipe construction is nondeterministic"
                )
            results[ordinal] = result
            completed += expected
            reached += int(result["reached"])
            live_reasons.update({
                name: int(count)
                for name, count in result["reason_counts"].items()
                if not str(name).startswith("RECIPE_REJECTED_")
            })
            if progress_callback is not None:
                progress_callback(
                    completed,
                    generated_count,
                    reached,
                    sum(live_reasons.values()),
                )

    executed_count = 0
    reached_count = 0
    reason_counts = initial_reasons.copy()
    failure_samples: list[dict[str, Any]] = []
    for ordinal in sorted(results):
        result = results[ordinal]
        executed_count += int(result["executed"])
        reached_count += int(result["reached"])
        reason_counts.update({
            name: int(count)
            for name, count in result["reason_counts"].items()
            if not str(name).startswith("RECIPE_REJECTED_")
        })
        if len(failure_samples) < 20:
            failure_samples.extend(
                result.get("failure_samples", ())[
                    : 20 - len(failure_samples)
                ]
            )
    if completed != generated_count:
        raise MprojCacheError(
            "MPROJ_DIRECTED_SOURCE_PREFLIGHT_WORKER: work is incomplete"
        )
    return {
        "generated": generated_count,
        "executed": executed_count,
        "reached": reached_count,
        "reason_counts": dict(sorted(reason_counts.items())),
        "failure_samples": failure_samples,
        "status": "passed" if not reason_counts else "blocked",
    }
