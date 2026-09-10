"""Canary stratification, selection, and freeze adapter for Mproj integration stages."""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from armport.io import read_jsonl, sha256_file, stable_digest, write_gzip_jsonl, write_json
from armport.mproj_fp_semantics import mproj_fp_unit_source_opcodes
from armport.mproj_integration_contracts import (
    ArtifactCatalog,
    CountMetric,
    GateResult,
    MprojIntegrationContractError,
    StageContext,
)
from armport.mproj_integration_stage_base import BaseAdapter, StageCandidate
from armport.mproj_semantic_repair import mproj_semantic_repair_manifest
from armport.mproj_verification_ir import (
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
    require_mproj_source_boundary,
    validate_mproj_accepted_verification_unit_evidence,
)


def _unit_strata(unit: MprojVerificationUnit) -> set[str]:
    strata: set[str] = set()
    manifest = mproj_semantic_repair_manifest(unit)
    strata.update(str(value) for value in manifest.get("semantic_features", ()))
    if manifest.get("integer_flag_steps"):
        strata.add("integer_flags")
    if unit.memory_accesses:
        strata.add("memory")
    if unit.required_fault_ids:
        strata.add("fault")
    if unit.required_path_outcome_ids:
        strata.add("control_flow")
    if any(cutpoint.entry_anchor_id is not None for cutpoint in unit.entry_cutpoints):
        strata.add("anchored_runtime")
    if any(
        str(operand.get("name", "")).lower() == "pc"
        for effect in unit.normalized_effects
        for operand in effect.get("operands", ())
        if isinstance(operand, Mapping)
    ):
        strata.add("pc_relative_data")
    source_mnemonics = [
        str(effect.get("mnemonic", "")).lower()
        for effect in unit.normalized_effects
        if effect.get("side") == "arm32_source"
    ]
    cache_mnemonics = [
        str(effect.get("mnemonic", "")).lower()
        for effect in unit.normalized_effects
        if effect.get("side") != "arm32_source"
    ]
    if any(name.startswith(("push", "pop", "ldm", "stm")) for name in source_mnemonics):
        strata.add("reordered_block_transfer")
    if unit.required_fault_ids and any(
        bool(access.get("writeback"))
        or str(access.get("writeback_mode", "")).lower() not in {"", "none"}
        for access in unit.memory_accesses
    ):
        strata.add("writeback_fault")
    if unit.required_path_outcome_ids and any(
        name.startswith(("push", "sub")) for name in source_mnemonics
    ):
        strata.add("stack_prefix_cfg")
    source_kinds = [
        str(effect.get("kind", "")).lower()
        for effect in unit.normalized_effects
        if effect.get("side") == "arm32_source"
    ]
    if any("store" in value for value in source_kinds) and any(
        "load" in value for value in source_kinds
    ):
        strata.add("prior_store_forwarded_load")
    if unit.memory_accesses:
        strata.add("ordinary_memory")
    if unit.paired_exits or any(
        cutpoint.entry_anchor_id is not None for cutpoint in unit.entry_cutpoints
    ):
        strata.add("runtime_exit")
    if any(name.startswith("vmrs") for name in source_mnemonics):
        strata.add("source_vmrs")
    if any(name.startswith(("vcmp", "vcmpe")) for name in source_mnemonics) and any(
        name.startswith("vmrs") for name in source_mnemonics
    ):
        strata.add("adjacent_vcmp_vmrs")
    if any(name.startswith(("ccmp", "ccmn")) for name in cache_mnemonics):
        strata.add("conditional_compare")
    if manifest.get("composite_vector_live_ins"):
        strata.add("composite_vector_live_ins")
    vector_names = {
        name
        for effect in unit.normalized_effects
        for operand in effect.get("operands", ())
        if isinstance(operand, Mapping)
        for name in (str(operand.get("name", "")).lower(),)
        if len(name) > 1 and name[0] in "sdqv" and name[1:].isdigit()
    }
    if len(vector_names) > 1:
        strata.add("overlapping_vector_projection")
    fp_opcodes = mproj_fp_unit_source_opcodes(unit.normalized_effects)
    if fp_opcodes:
        bases = tuple(opcode.base for opcode in fp_opcodes)
        compare_count = sum(
            base in {"vcmp", "vcmpe"} for base in bases
        )
        if not unit.memory_accesses and any(
            opcode.base
            in {"vabs", "vadd", "vdiv", "vmul", "vneg", "vnmul", "vsub"}
            and opcode.type_suffix == "f32"
            for opcode in fp_opcodes
        ):
            strata.add("fp_linear_f32")
        if any(
            opcode.type_suffix is not None
            and "f64" in opcode.type_suffix
            for opcode in fp_opcodes
        ):
            strata.add("fp_f64")
        if (
            compare_count
            and "vmrs" in bases
            and unit.required_path_outcome_ids
        ):
            strata.add("fp_compare_branch")
        if compare_count > 1 and "vmrs" in bases:
            strata.add("fp_multi_compare")
        if any(opcode.condition is not None for opcode in fp_opcodes):
            strata.add("fp_predicated")
        if any(base in {"vldr", "vstr"} for base in bases):
            strata.add("fp_scalar_memory")
            if unit.required_fault_ids:
                strata.add("fp_scalar_fault")
        structure_sizes = {
            int(access.get("access_size", 0))
            for access in unit.memory_accesses
            if isinstance(access.get("access_size"), int)
        }
        if any(base in {"vld1", "vst1"} for base in bases):
            if 8 in structure_sizes:
                strata.add("neon_structure_one_d")
            if 16 in structure_sizes:
                strata.add("neon_structure_two_d")
        if any(
            base in {"vmla", "vmls", "vnmla", "vnmls"}
            for base in bases
        ):
            strata.add("fp_expanded_accumulate")
    return strata


@dataclass(frozen=True, slots=True)
class CanarySelection:
    unit_ids: tuple[str, ...]
    affected_representative_ids: tuple[str, ...]
    control_ids: tuple[str, ...]
    missing_required_strata: tuple[str, ...]
    missing_control_strata: tuple[str, ...]


def _select_canary_units(
    *,
    units: tuple[MprojVerificationUnit, ...],
    affected_records: tuple[Mapping[str, Any], ...],
    canary: Mapping[str, Any],
    replacement_ids: set[str],
    accepted_promoted_ids: set[str],
    qualification: bool,
    progress_callback: Callable[[str, int, int], None] | None = None,
) -> CanarySelection:
    """Construct one deterministic canary before any artifact is written.

    A coverage repair includes its complete changed-plan set. A whole-cohort
    qualification instead selects one representative of every changed-plan
    feature; otherwise a backend-wide plan-version change would turn the
    canary into a duplicate full campaign. Its controls are current units
    whose verification-unit identities were already promoted by the accepted
    baseline. This keeps the control boundary at the immutable unit artifact
    even when every execution-plan identity changed.
    """

    by_id = {unit.unit_id: unit for unit in units}
    if len(by_id) != len(units):
        raise MprojIntegrationContractError("frozen canary cohort has duplicate units")
    all_unit_ids = set(by_id)

    strata_by_id: dict[str, set[str]] = {}
    if progress_callback is not None:
        progress_callback("classify-strata", 0, len(units))
    for completed, unit in enumerate(units, 1):
        strata_by_id[unit.unit_id] = _unit_strata(unit)
        if progress_callback is not None:
            progress_callback("classify-strata", completed, len(units))
    if progress_callback is not None:
        progress_callback("select-representatives-controls", 0, 1)
    affected_features_by_id: dict[str, set[str]] = {}
    for record in affected_records:
        unit_id = str(record.get("unit_id", ""))
        if unit_id not in by_id:
            raise MprojIntegrationContractError(
                "affected canary record names an unknown frozen unit"
            )
        raw_features = record.get("features", ())
        if not isinstance(raw_features, (list, tuple)) or not all(
            isinstance(value, str) and value for value in raw_features
        ):
            raise MprojIntegrationContractError(
                "affected canary record has invalid feature names"
            )
        features = set(raw_features)
        if not features.issubset(strata_by_id[unit_id]):
            raise MprojIntegrationContractError(
                "affected canary feature index differs from the frozen unit"
            )
        affected_features_by_id[unit_id] = features

    affected_ids = set(affected_features_by_id)
    affected_features = {
        feature
        for features in affected_features_by_id.values()
        for feature in features
    }
    selected = set(replacement_ids)
    selected.update(str(value) for value in canary.get("unit_ids", ()))
    unknown = selected - all_unit_ids
    if unknown:
        raise MprojIntegrationContractError(
            "canary selector names an unknown frozen unit"
        )

    representative_by_feature: dict[str, str] = {}
    first_by_stratum: dict[str, str] = {}
    # Index in frozen cohort order so ties retain the original first match.
    for unit in units:
        for feature in affected_features_by_id.get(unit.unit_id, ()):
            representative_by_feature.setdefault(feature, unit.unit_id)
        for stratum in strata_by_id[unit.unit_id]:
            first_by_stratum.setdefault(stratum, unit.unit_id)
    if qualification:
        selected.update(representative_by_feature.values())
    else:
        selected.update(affected_ids)

    explicit_strata = canary.get("strata", {})
    if not isinstance(explicit_strata, Mapping):
        raise MprojIntegrationContractError("canary.strata must be an object")
    missing_required: list[str] = []
    for raw_stratum in canary["required_strata"]:
        stratum = str(raw_stratum)
        explicit = explicit_strata.get(stratum)
        if explicit is not None:
            if not isinstance(explicit, str):
                raise MprojIntegrationContractError(
                    "canary stratum selector must be a unit ID"
                )
            if explicit not in by_id or stratum not in strata_by_id[explicit]:
                raise MprojIntegrationContractError(
                    "canary stratum selector does not have the named shape"
                )
            selected.add(explicit)
            continue
        match = first_by_stratum.get(stratum)
        if match is None:
            missing_required.append(stratum)
        else:
            selected.add(match)

    control_pool = (
        all_unit_ids & accepted_promoted_ids
        if qualification
        else all_unit_ids - affected_ids
    )
    control_by_feature: dict[str, str] = {}
    for unit in units:
        if unit.unit_id in control_pool:
            for feature in strata_by_id[unit.unit_id]:
                if (
                    feature in affected_features
                    and unit.unit_id != representative_by_feature.get(feature)
                ):
                    control_by_feature.setdefault(feature, unit.unit_id)
    control_ids: set[str] = set()
    missing_controls: list[str] = []
    for feature in sorted(affected_features):
        control = control_by_feature.get(feature)
        if control is None:
            missing_controls.append(feature)
        else:
            selected.add(control)
            control_ids.add(control)

    # Dependencies and declared successors are part of static membership.
    pending = list(selected)
    if progress_callback is not None:
        progress_callback("dependency-closure", 0, len(selected))
    completed = 0
    while pending:
        unit = by_id[pending.pop()]
        related = set(unit.entry_dependency_unit_ids)
        related.update(
            successor
            for paired in unit.paired_exits
            for successor in paired.successor_unit_ids
        )
        unknown_related = related - all_unit_ids
        if unknown_related:
            raise MprojIntegrationContractError(
                "canary dependency is outside frozen cohort"
            )
        for unit_id in sorted(related - selected):
            selected.add(unit_id)
            pending.append(unit_id)
        completed += 1
        if progress_callback is not None:
            progress_callback("dependency-closure", completed, completed + len(pending))

    return CanarySelection(
        unit_ids=tuple(unit.unit_id for unit in units if unit.unit_id in selected),
        affected_representative_ids=tuple(
            sorted(set(representative_by_feature.values()))
        ),
        control_ids=tuple(sorted(control_ids)),
        missing_required_strata=tuple(sorted(missing_required)),
        missing_control_strata=tuple(sorted(missing_controls)),
    )


class CanaryFreezeAdapter(BaseAdapter):
    name = "canary-freeze"
    adapter_id = "mproj-canary-freeze-v2"
    required_roles = (
        "audit.state_delta", "cohort.anchors", "cohort.units",
        "static.affected_units",
    )
    produced_roles = ("canary.anchors", "canary.manifest", "canary.units")

    def validate_result(
        self,
        candidate: Mapping[str, Any] | StageCandidate,
        output_catalog: ArtifactCatalog,
    ) -> GateResult:
        if (
            isinstance(candidate, StageCandidate)
            and candidate.gate.status == "blocked"
            and not candidate.artifacts
        ):
            return candidate.gate
        return super().validate_result(candidate, output_catalog)

    def execute(self, context: StageContext, event_sink: Any) -> StageCandidate:
        budget = self.launcher.resource_budget()
        interval = min(5.0, max(0.1, float(self.config.group("reporting")["progress_seconds"])))
        last_phase: str | None = None
        phase_started = time.monotonic()
        last_emitted = phase_started
        last_completed: int | None = None

        def progress(phase: str, completed: int, total: int) -> None:
            nonlocal last_phase, phase_started, last_emitted, last_completed
            now = time.monotonic()
            changed = phase != last_phase
            if changed:
                phase_started = now
            if (
                not changed
                and now - last_emitted < interval
                and (completed != total or completed == last_completed)
            ):
                return
            event_sink.emit({
                "kind": "progress",
                "stage": f"canary-freeze.{phase}",
                "status": "running",
                "items_completed": completed,
                "items_total": total,
                "work_completed": completed,
                "work_total": total,
                "active_workers": 1,
                "effective_cores": budget.worker_limit,
                "retries": 0,
                "eta_seconds": (
                    math.ceil((now - phase_started) * (total - completed) / completed)
                    if completed and total > completed and now > phase_started
                    else None
                ),
            })
            last_phase = phase
            last_emitted = now
            last_completed = completed

        def records(path: Path, phase: str):
            # Bytes provide a real denominator even for unindexed accepted
            # ledgers, without a preliminary scan. Conversion happens before
            # read_jsonl reports the consumed input; labels make the unit clear.
            return read_jsonl(
                path,
                progress_callback=lambda done, total: progress(f"{phase}-bytes", done, total),
            )

        units = tuple(
            MprojVerificationUnit.from_record(record)
            for record in records(context.input_path("cohort.units"), "load-cohort")
        )
        by_id = {unit.unit_id: unit for unit in units}
        canary = self.config.group("canary")
        replacement_ids = {
            str(selector["expected_new_unit_id"])
            for selector in self.config.values["replacement_selectors"]
        }
        affected_records = tuple(
            records(
                context.run_root
                / context.input_catalog.artifact("static.affected_units").relative_path,
                "load-affected",
            )
        )
        prior_units = tuple(
            MprojVerificationUnit.from_record(record)
            for record in records(self.config.accepted_path("units"), "load-prior-units")
        )
        prior_evidence = tuple(
            MprojVerificationUnitEvidence.from_record(record)
            for record in records(self.config.accepted_path("evidence"), "load-prior-evidence")
        )
        progress("source-boundary", 0, 1)
        require_mproj_source_boundary(
            (*prior_units, *units),
            source_sha256=sha256_file(self.config.artifact_path("source")),
        )
        prior_promoted = validate_mproj_accepted_verification_unit_evidence(
            units=prior_units, evidence=prior_evidence, progress_callback=progress
        )
        qualification = (
            self.config.group("campaign").get("purpose", "coverage")
            == "qualification"
        )
        selection = _select_canary_units(
            units=units,
            affected_records=affected_records,
            canary=canary,
            replacement_ids=replacement_ids,
            accepted_promoted_ids=set(prior_promoted),
            qualification=qualification,
            progress_callback=progress,
        )
        failure_reasons: list[tuple[str, int]] = []
        if selection.missing_required_strata:
            failure_reasons.append(
                ("CANARY_STRATUM_MISSING", len(selection.missing_required_strata))
            )
        if selection.missing_control_strata:
            failure_reasons.append(
                ("CANARY_CONTROL_MISSING", len(selection.missing_control_strata))
            )
        if not selection.unit_ids:
            failure_reasons.append(("CANARY_EMPTY", 1))
        if failure_reasons:
            gate = GateResult(
                status="blocked",
                decision="STOP",
                metrics=tuple(sorted((
                    CountMetric(
                        "strata",
                        len(canary["required_strata"])
                        - len(selection.missing_required_strata),
                        len(canary["required_strata"]),
                    ),
                    CountMetric(
                        "controls",
                        len(selection.control_ids),
                        len(selection.control_ids)
                        + len(selection.missing_control_strata),
                    ),
                ), key=lambda metric: metric.name)),
                reasons=tuple(sorted(failure_reasons)),
                result_artifact_roles=(),
            )
            return StageCandidate(gate, ())

        selected = set(selection.unit_ids)
        selected_units = tuple(by_id[unit_id] for unit_id in selection.unit_ids)
        required_anchor_ids = {
            cutpoint.entry_anchor_id
            for unit in selected_units for cutpoint in unit.entry_cutpoints
            if cutpoint.entry_anchor_id is not None
        }
        all_anchors = tuple(records(context.input_path("cohort.anchors"), "load-anchors"))
        selected_anchors = [record for record in all_anchors if str(record.get("anchor_id")) in required_anchor_ids]
        root = context.attempt_root / "canary"
        root.mkdir(parents=True, exist_ok=False)
        units_path = root / "units.jsonl.gz"
        anchors_path = root / "anchors.jsonl.gz"
        manifest = root / "manifest.json"
        def unit_records():
            progress("write-units", 0, len(selected_units))
            for completed, unit in enumerate(selected_units, 1):
                yield unit.as_record()
                progress("write-units", completed, len(selected_units))

        write_gzip_jsonl(units_path, unit_records())
        progress("write-anchors", 0, 1)
        write_gzip_jsonl(anchors_path, selected_anchors)
        progress("measure-exact-pcs", 0, 1)
        canary_pcs = {
            instruction.identity
            for unit in selected_units
            for instruction in unit.source_instructions
        }
        prior_pcs = {
            instruction.identity
            for unit in prior_promoted.values()
            for instruction in unit.source_instructions
        }
        pc_count = len(canary_pcs)
        marginal_pc_count = len(canary_pcs - prior_pcs)
        body = {
            "schema_version": 1, "status": "passed",
            "units": len(selected_units), "raw_exact_pcs": pc_count,
            "marginal_exact_pcs": marginal_pc_count,
            "required_strata": sorted(str(value) for value in canary["required_strata"]),
            "missing_strata": [],
            "affected_units": len(affected_records),
            "affected_representatives": len(selection.affected_representative_ids),
            "unchanged_controls": len(selection.control_ids),
            "control_basis": (
                "accepted_promoted_unit_identity"
                if qualification
                else "current_plan_unaffected"
            ),
            "repaired_units": len(selected & replacement_ids),
        }
        write_json(manifest, {**body, "manifest_id": stable_digest(body)})
        gate = GateResult(
            status="passed", decision="CONTINUE",
            metrics=(
                CountMetric("controls", len(selection.control_ids), len(selection.control_ids)),
                CountMetric("marginal_pcs", marginal_pc_count, marginal_pc_count),
                CountMetric("raw_pcs", pc_count, pc_count),
                CountMetric("strata", len(canary["required_strata"]), len(canary["required_strata"])),
                CountMetric("units", len(selected_units), len(selected_units)),
            ),
            reasons=(),
            result_artifact_roles=tuple(sorted(self.produced_roles)),
        )
        artifact_values = []
        progress("publish-artifacts", 0, 3)
        for role, path in (
            ("canary.anchors", anchors_path),
            ("canary.manifest", manifest),
            ("canary.units", units_path),
        ):
            artifact_values.append(self._artifact(context, role, path))
            progress("publish-artifacts", len(artifact_values), 3)
        return StageCandidate(gate, tuple(sorted(artifact_values, key=lambda item: item.role)))


