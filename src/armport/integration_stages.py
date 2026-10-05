"""Shared records for immutable integration-stage results."""

from __future__ import annotations

from dataclasses import dataclass

from .integration_contracts import ArtifactReference, GateResult


@dataclass(frozen=True, slots=True)
class StageCandidate:
    """One candidate outcome and its immutable produced artifacts."""

    gate: GateResult
    artifacts: tuple[ArtifactReference, ...]
    retries: int = 0
