"""Authoritative evidence selection at campaign replay boundaries."""

from pathlib import Path
from typing import Any, Mapping

from armport.mproj_integration_contracts import MprojIntegrationContractError
from armport.io import sha256_file, stable_digest
from armport.mproj_bridge import MprojCacheError


def bind_campaign_replay(
    state: Mapping[str, Any], *, source: Path, units: Path, evidence: Path
) -> dict[str, Any]:
    """Seal the acceptance boundary after the canonical replay comparison."""
    body = {
        **state,
        "replay_binding": {
            "source_sha256": sha256_file(source),
            "cohort_units_sha256": sha256_file(units),
            "evidence_sha256": sha256_file(evidence),
        },
    }
    return {**body, "state_id": stable_digest(body)}


def validate_campaign_replay_binding(
    state: Mapping[str, Any], *, campaign_root: Path, units: Path, evidence: Path
) -> str:
    """Require the supplied artifacts to be the ones replayed in both orders."""
    body = {key: value for key, value in state.items() if key != "state_id"}
    binding = state.get("replay_binding")
    if state.get("state_id") != stable_digest(body) or not isinstance(binding, dict):
        raise MprojCacheError("MPROJ_UNIT_CAMPAIGN_ACCEPT: replay binding is missing or stale")
    authoritative = authoritative_campaign_evidence(campaign_root, state)
    reverse = campaign_root / "reverse" / "merged" / "evidence.jsonl"
    if (
        binding.get("cohort_units_sha256") != sha256_file(units)
        or any(
            not path.is_file() or sha256_file(path) != binding.get("evidence_sha256")
            for path in (evidence, authoritative, reverse)
        )
    ):
        raise MprojCacheError("MPROJ_UNIT_CAMPAIGN_ACCEPT: replay artifacts differ")
    source = binding.get("source_sha256")
    if not isinstance(source, str) or len(source) != 64:
        raise MprojCacheError("MPROJ_UNIT_CAMPAIGN_ACCEPT: replay source is missing")
    return source


def authoritative_campaign_evidence(
    campaign_root: Path, state: Mapping[str, Any]
) -> Path:
    """Resolve only the merged evidence authorized by final campaign state."""

    authoritative_phase = state.get("authoritative_forward_phase", "forward")
    if authoritative_phase not in {"forward", "forward-replay"}:
        raise MprojIntegrationContractError(
            "campaign state names an invalid authoritative forward phase"
        )
    replay_required = bool(state.get("fresh_replay_required", False))
    replay_completed = bool(state.get("fresh_replay_completed", False))
    if replay_required != (authoritative_phase == "forward-replay"):
        raise MprojIntegrationContractError(
            "campaign replay requirement differs from authoritative phase"
        )
    if replay_required and not replay_completed:
        raise MprojIntegrationContractError(
            "required fresh campaign replay is incomplete"
        )
    evidence_path = (
        campaign_root / authoritative_phase / "merged" / "evidence.jsonl"
    )
    if not evidence_path.is_file():
        raise MprojIntegrationContractError(
            "authoritative campaign evidence is missing"
        )
    return evidence_path
