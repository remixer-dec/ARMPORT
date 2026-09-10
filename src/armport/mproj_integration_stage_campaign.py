"""Campaign, protected acceptance, and exact-coverage adapters."""

from __future__ import annotations

import sys
from typing import Any, Mapping

from armport.io import (
    read_json,
    read_jsonl,
    sha256_file,
    stable_digest,
    write_gzip_jsonl,
    write_json,
)
from armport.mproj_campaign_evidence import authoritative_campaign_evidence
from armport.mproj_integration_contracts import (
    CountMetric,
    GateResult,
    MprojIntegrationContractError,
    StageContext,
)
from armport.mproj_integration_scheduler import InsufficientIntegrationMemory
from armport.mproj_integration_stage_base import BaseAdapter, StageCandidate, TOOLS_ROOT
from armport.mproj_integration_stage_plan import _instruction_limit_argv
from armport.mproj_verification_ir import (
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
    measure_mproj_verification_unit_exact_pc_gate,
    require_mproj_source_boundary,
    validate_mproj_accepted_verification_unit_evidence,
    validate_mproj_verification_unit_evidence,
)


class CampaignAdapter(BaseAdapter):
    resource_class = "intense"
    retry_class = "resource"
    produced_roles = ("campaign.evidence", "campaign.state")

    def __init__(self, *args: Any, canary: bool, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.canary = canary
        if canary:
            self.name = "canary-campaign"
            self.adapter_id = "mproj-campaign-v1"
            self.required_roles = ("canary.anchors", "canary.units")
            self.produced_roles = ("canary.evidence", "canary.state")
        else:
            self.name = "full-campaign"
            self.adapter_id = "mproj-campaign-v1"
            self.required_roles = ("canary.state", "cohort.anchors", "cohort.units")

    def execute(self, context: StageContext, event_sink: Any) -> StageCandidate:
        group = self.config.group("canary" if self.canary else "campaign_run")
        prefix = "canary" if self.canary else "cohort"
        root = context.attempt_root / ("canary-campaign" if self.canary else "campaign")
        budget = self.launcher.resource_budget()
        requested = self.config.group("resources")["workers"]
        configured_workers = budget.worker_limit if requested == "auto" else min(int(requested), budget.worker_limit)
        minimum = int(self.config.group("resources")["minimum_workers"])
        if configured_workers < minimum:
            raise InsufficientIntegrationMemory("effective resources are below minimum workers")
        argv = [
            sys.executable, str(TOOLS_ROOT / "mproj_unit_campaign_run.py"),
            str(self.config.artifact_path("source")), str(self.config.artifact_path("cache")),
            str(context.run_root / context.input_catalog.artifact(f"{prefix}.units").relative_path),
            str(context.run_root / context.input_catalog.artifact(f"{prefix}.anchors").relative_path),
            "--runtime", str(self.config.artifact_path("runtime")),
            "--output", str(root), "--shard-count", str(group["shard_count"]),
            "--workers", str(configured_workers),
            "--progress-seconds", str(self.config.group("reporting")["progress_seconds"]),
            "--max-resource-attempts", str(self.config.group("orchestration")["max_resource_attempts"]),
            "--minimum-forward-percent", str(group["minimum_forward_percent"]),
            "--execution-artifact-mode", str(group["execution_artifact_mode"]),
        ]
        if self.canary:
            argv.append("--disable-unit-result-cache")
        else:
            argv.extend((
                "--unit-result-cache", str(self.config.artifact_path("unit_result_cache")),
                "--unit-result-cache-baseline-plans", str(self.config.artifact_path("unit_result_cache_baseline_plans")),
            ))
        if self.config.group("campaign_run").get("max_units_per_shard") is not None:
            argv.extend(("--max-units-per-shard", str(self.config.group("campaign_run")["max_units_per_shard"])))
        argv.extend(_instruction_limit_argv(self.config))
        result = self.launcher.run(
            argv,
            attempt_root=context.attempt_root,
            workers_argument=configured_workers,
            progress_callback=event_sink.emit,
            isolate_output_namespace=True,
        )
        state_path = root / "campaign-state.json"
        state = read_json(state_path)
        evidence_path = authoritative_campaign_evidence(root, state)
        units = tuple(MprojVerificationUnit.from_record(record) for record in read_jsonl(context.run_root / context.input_catalog.artifact(f"{prefix}.units").relative_path))
        evidence = tuple(MprojVerificationUnitEvidence.from_record(record) for record in read_jsonl(evidence_path))
        exact = measure_mproj_verification_unit_exact_pc_gate(units=units, evidence=evidence)
        promoted_units = validate_mproj_verification_unit_evidence(
            units=units, evidence=evidence
        )
        prior_units = tuple(
            MprojVerificationUnit.from_record(record)
            for record in read_jsonl(self.config.accepted_path("units"))
        )
        prior_evidence = tuple(
            MprojVerificationUnitEvidence.from_record(record)
            for record in read_jsonl(self.config.accepted_path("evidence"))
        )
        prior_promoted = validate_mproj_accepted_verification_unit_evidence(
            units=prior_units, evidence=prior_evidence
        )
        prior_pcs = {
            instruction.identity
            for unit in prior_promoted.values()
            for instruction in unit.source_instructions
        }
        cohort_pcs = {
            instruction.identity
            for unit in units
            for instruction in unit.source_instructions
        }
        promoted_pcs = {
            instruction.identity
            for unit in promoted_units.values()
            for instruction in unit.source_instructions
        }
        marginal_total = len(cohort_pcs - prior_pcs)
        marginal_promoted = len((promoted_pcs - prior_pcs) & (cohort_pcs - prior_pcs))
        expected_version = str(self.config.group("campaign")["expected_campaign_version"])
        expected_backend = str(self.config.group("campaign")["expected_backend_id"])
        passed = (
            state.get("status") == "passed"
            and state.get("campaign_version") == expected_version
            and state.get("backend_id") == expected_backend
            and bool(state.get("reverse_artifacts_byte_identical"))
            and bool(state.get("merged_artifacts_byte_identical"))
            and exact == {key: state[key] for key in ("units", "promoted_units", "exact_pcs", "promoted_exact_pcs", "forward_percent")}
            and int(exact["promoted_exact_pcs"]) == int(exact["exact_pcs"])
            and marginal_promoted == marginal_total
        )
        roles = tuple(sorted(self.produced_roles))
        gate = GateResult(
            status="passed" if passed else "blocked", decision="CONTINUE" if passed else "STOP",
            metrics=(
                CountMetric("marginal_pcs", marginal_promoted, marginal_total),
                CountMetric("raw_pcs", int(exact["promoted_exact_pcs"]), int(exact["exact_pcs"])),
                CountMetric("units", int(exact["promoted_units"]), int(exact["units"])),
            ),
            reasons=() if passed else (("CAMPAIGN_GATE_FAILED", 1),),
            result_artifact_roles=roles,
        )
        role_prefix = "canary" if self.canary else "campaign"
        artifacts = tuple(sorted((self._artifact(context, f"{role_prefix}.evidence", evidence_path), self._artifact(context, f"{role_prefix}.state", state_path)), key=lambda item: item.role))
        resource_summary_path = root / "campaign-resource-summary.json"
        resource_summaries = (
            read_json(resource_summary_path)
            if resource_summary_path.is_file()
            else {}
        )
        authoritative_summary = (
            resource_summaries.get(
                state.get("authoritative_forward_phase", "forward").replace("-", "_"),
                {},
            )
            if isinstance(resource_summaries, Mapping)
            else {}
        )
        cache_summary = state.get("unit_result_cache", {})
        event_sink.emit(
            {
                "kind": "progress",
                "stage": self.name,
                "status": "running",
                "items_completed": int(authoritative_summary.get("items_completed", state.get("shard_count", 1))),
                "items_total": int(authoritative_summary.get("items_total", state.get("shard_count", 1))),
                "work_completed": int(authoritative_summary.get("work_completed", 1)),
                "work_total": int(authoritative_summary.get("work_total", 1)),
                "active_workers": 0,
                "effective_cores": budget.effective_cores,
                "cpu_cores": authoritative_summary.get("average_cpu_cores"),
                "rss_bytes": authoritative_summary.get("peak_process_group_rss_bytes"),
                "retries": sum(
                    int(item.get("resource_retries", 0))
                    for item in resource_summaries.values()
                    if isinstance(item, Mapping)
                ) if isinstance(resource_summaries, Mapping) else 0,
                "cache_hits": int(cache_summary.get("hits", 0)) if isinstance(cache_summary, Mapping) else 0,
                "cache_misses": int(cache_summary.get("misses", 0)) if isinstance(cache_summary, Mapping) else 0,
                "cache_rejected": int(cache_summary.get("rejected_entries", 0)) if isinstance(cache_summary, Mapping) else 0,
                "eta_seconds": None,
            }
        )
        return StageCandidate(gate, artifacts, result.attempts - 1)


class AcceptAdapter(BaseAdapter):
    """Protected acceptance artifact/gate contract."""

    name = "accept"
    adapter_id = "mproj-accept-v1"
    required_roles = ("campaign.evidence", "campaign.state", "cohort.units")
    produced_roles = (
        "accept.evidence",
        "accept.input_binding",
        "accept.ledger_report",
        "accept.units",
    )

    def execute(self, context: StageContext, event_sink: Any) -> StageCandidate:
        campaign_state_path = context.input_path("campaign.state")
        campaign_evidence_path = context.input_path("campaign.evidence")
        cohort_units_path = context.input_path("cohort.units")
        campaign_state = read_json(campaign_state_path)
        authoritative_evidence = authoritative_campaign_evidence(
            campaign_state_path.parent, campaign_state
        )
        if authoritative_evidence.resolve() != campaign_evidence_path.resolve():
            raise MprojIntegrationContractError(
                "protected acceptance received non-authoritative campaign evidence"
            )
        if (
            campaign_state.get("status") != "passed"
            or not campaign_state.get("reverse_artifacts_byte_identical")
            or not campaign_state.get("merged_artifacts_byte_identical")
        ):
            raise MprojIntegrationContractError("campaign gate is incomplete")
        cohort = tuple(
            MprojVerificationUnit.from_record(record)
            for record in read_jsonl(cohort_units_path)
        )
        evidence = tuple(
            MprojVerificationUnitEvidence.from_record(record)
            for record in read_jsonl(campaign_evidence_path)
        )
        promoted = validate_mproj_verification_unit_evidence(
            units=cohort, evidence=evidence
        )
        if len(promoted) != len(cohort):
            raise MprojIntegrationContractError(
                "protected campaign cohort is not fully promoted"
            )

        prior_units_path = self.config.accepted_path("units")
        prior_evidence_path = self.config.accepted_path("evidence")
        prior_units = tuple(
            MprojVerificationUnit.from_record(record)
            for record in read_jsonl(prior_units_path)
        )
        prior_evidence = tuple(
            MprojVerificationUnitEvidence.from_record(record)
            for record in read_jsonl(prior_evidence_path)
        )
        require_mproj_source_boundary(
            (*prior_units, *cohort),
            source_sha256=sha256_file(self.config.artifact_path("source")),
        )
        prior_promoted = validate_mproj_accepted_verification_unit_evidence(
            units=prior_units, evidence=prior_evidence
        )
        prior_pcs = {
            instruction.identity
            for unit in prior_promoted.values()
            for instruction in unit.source_instructions
        }
        campaign_pcs = {
            instruction.identity
            for unit in promoted.values()
            for instruction in unit.source_instructions
        }
        expected_prior = int(
            self.config.group("accepted_baseline")["expected_prior_exact_pcs"]
        )
        expected_marginal = int(
            self.config.group("static_gate")["expected_marginal_exact_pcs"]
        )
        measured_marginal = len(campaign_pcs - prior_pcs)
        if len(prior_pcs) != expected_prior or measured_marginal != expected_marginal:
            raise MprojIntegrationContractError(
                "protected exact-PC baseline or marginal gate differs"
            )
        expected_exact = expected_prior + expected_marginal
        accepted = self.config.group("accepted_baseline")
        denominator = int(accepted["denominator"])
        if expected_exact > denominator:
            raise MprojIntegrationContractError("accepted exact-PC count exceeds denominator")

        prior_boundaries = (
            sha256_file(prior_units_path), sha256_file(prior_evidence_path)
        )
        argv = [
            sys.executable,
            str(TOOLS_ROOT / "mproj_unit_campaign_accept.py"),
            str(prior_units_path),
            str(prior_evidence_path),
            str(cohort_units_path),
            str(campaign_evidence_path),
            "--campaign-state", str(campaign_state_path),
            "--coverage-scope", str(self.config.accepted_path("coverage_scope")),
            "--library", str(accepted["library"]),
            "--library-key", str(accepted["library_key"]),
            "--denominator", str(denominator),
            "--output", str(context.run_root),
        ]
        for library in accepted["other_libraries"]:
            argv.extend((
                "--other-library", str(library["key"]),
                str(library["exact"]), str(library["denominator"]),
            ))
        result = self.launcher.run(argv, attempt_root=context.attempt_root)
        if prior_boundaries != (
            sha256_file(prior_units_path), sha256_file(prior_evidence_path)
        ):
            raise MprojIntegrationContractError(
                "prior accepted ledger changed during protected acceptance"
            )

        accepted_units_path = context.run_root / "accepted-units.jsonl.gz"
        accepted_evidence_path = context.run_root / "accepted-evidence.jsonl.gz"
        ledger_report_path = context.run_root / "coverage-ledger-report.json"
        if expected_marginal == 0:
            if not set(promoted) <= set(prior_promoted):
                raise MprojIntegrationContractError(
                    "zero-marginal qualification contains noncanonical units"
                )
            write_gzip_jsonl(
                accepted_units_path, read_jsonl(prior_units_path)
            )
            write_gzip_jsonl(
                accepted_evidence_path, read_jsonl(prior_evidence_path)
            )
        accepted_units = tuple(
            MprojVerificationUnit.from_record(record)
            for record in read_jsonl(accepted_units_path)
        )
        accepted_evidence = tuple(
            MprojVerificationUnitEvidence.from_record(record)
            for record in read_jsonl(accepted_evidence_path)
        )
        accepted_promoted = validate_mproj_accepted_verification_unit_evidence(
            units=accepted_units, evidence=accepted_evidence
        )
        accepted_pcs = {
            instruction.identity
            for unit in accepted_promoted.values()
            for instruction in unit.source_instructions
        }
        ledger = read_json(ledger_report_path)
        ledger_body = dict(ledger)
        ledger_identity = ledger_body.pop("report_id", None)
        passed = (
            ledger_identity == stable_digest(ledger_body)
            and int(ledger.get("previous_accepted_exact_pcs", -1)) == expected_prior
            and int(ledger.get("marginal_added_exact_pcs", -1)) == expected_marginal
            and int(ledger.get("accepted_exact_pcs", -1)) == expected_exact
            and len(accepted_pcs) == expected_exact
        )
        if not passed:
            raise MprojIntegrationContractError("accepted ledger revalidation failed")
        binding_body = {
            "schema_version": 1,
            "campaign_state_id": str(context.invocation["campaign_state_id"]),
            "campaign_receipt_id": str(context.invocation["campaign_receipt_id"]),
            "prior_accepted_exact_pcs": expected_prior,
        }
        binding_path = context.run_root / "acceptance-input-binding.json"
        write_json(
            binding_path,
            {**binding_body, "binding_id": stable_digest(binding_body)},
        )
        artifacts = tuple(sorted((
            self._artifact(context, "accept.evidence", accepted_evidence_path),
            self._artifact(context, "accept.input_binding", binding_path),
            self._artifact(context, "accept.ledger_report", ledger_report_path),
            self._artifact(context, "accept.units", accepted_units_path),
        ), key=lambda item: item.role))
        gate = GateResult(
            status="passed", decision="CONTINUE",
            metrics=(CountMetric("accepted_pcs", expected_exact, denominator),),
            result_artifact_roles=tuple(item.role for item in artifacts),
        )
        return StageCandidate(gate, artifacts, result.attempts - 1)


class CoverageAdapter(BaseAdapter):
    """Protected exact-coverage artifact/gate contract."""

    name = "coverage"
    adapter_id = "mproj-coverage-v1"
    required_roles = ("accept.evidence", "accept.ledger_report", "accept.units")
    produced_roles = ("coverage.exact_e3",)

    def execute(self, context: StageContext, event_sink: Any) -> StageCandidate:
        ledger = read_json(context.input_path("accept.ledger_report"))
        expected_exact = int(ledger.get("accepted_exact_pcs", -1))
        coverage_path = context.run_root / "exact-e3-coverage-summary.json"
        coverage = read_json(coverage_path)
        accepted = self.config.group("accepted_baseline")
        library_key = str(accepted["library_key"])
        primary = coverage.get(library_key)
        combined = coverage.get("combined")
        expected_combined_exact = expected_exact + sum(
            int(item["exact"]) for item in accepted["other_libraries"]
        )
        expected_combined_denominator = int(accepted["denominator"]) + sum(
            int(item["denominator"]) for item in accepted["other_libraries"]
        )
        passed = (
            isinstance(primary, Mapping)
            and int(primary.get("exact", -1)) == expected_exact
            and int(primary.get("denominator", -1)) == int(accepted["denominator"])
            and isinstance(combined, Mapping)
            and int(combined.get("exact", -1)) == expected_combined_exact
            and int(combined.get("denominator", -1)) == expected_combined_denominator
        )
        if not passed:
            raise MprojIntegrationContractError("exact coverage revalidation failed")
        artifact = self._artifact(context, "coverage.exact_e3", coverage_path)
        gate = GateResult(
            status="passed", decision="CONTINUE",
            metrics=(CountMetric(
                "combined_pcs", expected_combined_exact,
                expected_combined_denominator,
            ),),
            result_artifact_roles=("coverage.exact_e3",),
        )
        return StageCandidate(gate, (artifact,))
