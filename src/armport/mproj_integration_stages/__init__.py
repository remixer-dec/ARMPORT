"""Versioned adapters around official Mproj integration tools."""

from __future__ import annotations

import math
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from armport.io import (
    read_json,
    read_jsonl,
    sha256_file,
    stable_digest,
    write_gzip_jsonl,
    write_json,
    write_jsonl,
)
from armport.mproj_block_anchors import MprojBlockAnchor
from armport.mproj_bridge import MprojCacheError, parse_mproj_cache
from armport.mproj_campaign_evidence import authoritative_campaign_evidence
from armport.mproj_cfg import build_directed_path_recipes
from armport.mproj_differential import MprojDifferentialHarness
from armport.mproj_emulator import MprojUnicornBoundaryRunner
from armport.mproj_entry_contracts import source_access_entry_equation
from armport.mproj_fp_semantics import mproj_fp_unit_source_opcodes
from armport.mproj_integration_artifacts import artifact_reference
from armport.mproj_integration_contracts import (
    ArtifactCatalog,
    ArtifactReference,
    CountMetric,
    GateResult,
    MprojIntegrationContractError,
    StageContext,
    StageDescription,
)
from armport.mproj_integration_scheduler import (
    InsufficientIntegrationMemory,
    ResourceBudget,
    confirmed_worker_oom,
    integration_resource_budget,
    reduced_worker_limit,
)
from armport.mproj_integration_stage_audit import StateDeltaAdapter, _config_path
from armport.mproj_integration_stage_base import (
    BaseAdapter,
    CommandResult,
    IntegrationToolFailure,
    ProcessLauncher,
    REPO_ROOT,
    StageCandidate,
    TOOLS_ROOT,
    _campaign_progress_event,
    _oom_kills,
)
from armport.mproj_integration_stage_campaign import (
    AcceptAdapter,
    CampaignAdapter,
    CoverageAdapter,
)
from armport.mproj_integration_stage_canary import (
    CanaryFreezeAdapter,
    CanarySelection,
    _select_canary_units,
    _unit_strata,
)
from armport.mproj_integration_stage_plan import (
    FreezeAdapter,
    PrioritizeAdapter,
    StaticPlanAdapter,
    _instruction_limit,
    _instruction_limit_argv,
)
from armport.mproj_integration_stage_preflight import (
    SemanticPreflightAdapter,
    _semantic_preflight_equivalence,
)
from armport.mproj_runtime_state import MprojRuntimeStateContract
from armport.mproj_semantic_repair import mproj_semantic_repair_manifest
from armport.mproj_unit_campaign import (
    _accept_cached_unit_result,
    preflight_mproj_directed_source_recipes_parallel,
)
from armport.mproj_unit_integration import (
    FreezePlan,
    IntegrationConfig,
    build_freeze_plan,
    input_boundary_record,
)
from armport.mproj_unit_prioritization import validate_mproj_unit_priority_plan
from armport.mproj_unit_result_cache import (
    MprojUnitResultCache,
    MprojUnitResultCacheKey,
    compare_mproj_unit_result_plans,
)
from armport.mproj_verification_ir import (
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
    measure_mproj_verification_unit_exact_pc_gate,
    require_mproj_source_boundary,
    validate_mproj_accepted_verification_unit_evidence,
    validate_mproj_verification_unit_evidence,
)


ADAPTER_FACTORIES: Mapping[str, Callable[..., BaseAdapter]] = {
    "mproj-freeze-v1": FreezeAdapter,
    "mproj-prioritize-v1": PrioritizeAdapter,
    "mproj-static-plan-v1": StaticPlanAdapter,
    "mproj-semantic-preflight-v3-audited": SemanticPreflightAdapter,
    "mproj-state-delta-v2-before-execution": StateDeltaAdapter,
    "mproj-canary-freeze-v2": CanaryFreezeAdapter,
    "mproj-accept-v1": AcceptAdapter,
    "mproj-coverage-v1": CoverageAdapter,
}


def adapter_for(
    config: IntegrationConfig,
    stage: str,
    *,
    launcher: ProcessLauncher | None = None,
    freeze_plan: FreezePlan | None = None,
) -> BaseAdapter:
    adapter_id = str(config.group("orchestration")["adapters"][stage])
    if stage in {"canary-campaign", "full-campaign"}:
        if adapter_id != "mproj-campaign-v1":
            raise MprojIntegrationContractError(f"unknown adapter {adapter_id!r}")
        return CampaignAdapter(
            config, launcher=launcher, freeze_plan=freeze_plan,
            canary=stage == "canary-campaign",
        )
    factory = ADAPTER_FACTORIES.get(adapter_id)
    if factory is None:
        raise MprojIntegrationContractError(f"unknown adapter {adapter_id!r}")
    adapter = factory(config, launcher=launcher, freeze_plan=freeze_plan)
    if adapter.name != stage:
        raise MprojIntegrationContractError("configured adapter stage mismatch")
    return adapter


def adapter_for_dynarmic_campaign(*, plan: Any, boundaries: Mapping[str, Any]) -> Any:
    """Construct the opt-in Dynarmic campaign adapter.

    The normal configuration-driven Mproj factory deliberately does not
    register this backend.  Callers must provide the predeclared plan and
    materialized boundaries explicitly.
    """

    from armport.dynarmic_campaign import create_dynarmic_campaign_adapter

    return create_dynarmic_campaign_adapter(plan=plan, boundaries=boundaries)
