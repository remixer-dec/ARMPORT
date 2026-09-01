"""Immutable artifact boundaries and durable integration checkpoints."""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from armport.io import read_json, sha256_file, write_json
from armport.mproj_integration_contracts import (
    ArtifactCatalog,
    ArtifactReference,
    CheckpointPointer,
    GateResult,
    MprojIntegrationContractError,
    StageReceipt,
)


def _contained_path(run_root: Path, relative_path: str) -> Path:
    root = run_root.resolve(strict=True)
    candidate = (root / relative_path).resolve(strict=True)
    if candidate == root or root not in candidate.parents:
        raise MprojIntegrationContractError("artifact escapes the run namespace")
    return candidate


def count_records(path: Path) -> int:
    """Count boundary records without retaining them in memory."""

    if path.suffix == ".json":
        return 1
    if path.suffix == ".gz" or path.suffix == ".jsonl":
        from armport.io import read_jsonl

        return sum(1 for _ in read_jsonl(path))
    return 1


def artifact_reference(
    *,
    run_root: Path,
    role: str,
    path: Path,
    schema_version: int = 1,
    record_count: int | None = None,
) -> ArtifactReference:
    root = run_root.resolve(strict=True)
    resolved = path.resolve(strict=True)
    if not resolved.is_file() or root not in resolved.parents:
        raise MprojIntegrationContractError(
            f"artifact role {role!r} is not a contained regular file"
        )
    return ArtifactReference(
        role=role,
        relative_path=resolved.relative_to(root).as_posix(),
        schema_version=schema_version,
        record_count=(count_records(resolved) if record_count is None else record_count),
        byte_count=resolved.stat().st_size,
        artifact_id=sha256_file(resolved),
    )


def validate_artifact(catalog_root: Path, artifact: ArtifactReference) -> Path:
    path = _contained_path(catalog_root, artifact.relative_path)
    stat = path.stat()
    if not path.is_file() or stat.st_size != artifact.byte_count:
        raise MprojIntegrationContractError("artifact boundary size mismatch")
    if sha256_file(path) != artifact.artifact_id:
        raise MprojIntegrationContractError("artifact boundary identity mismatch")
    return path


def validate_catalog(run_root: Path, catalog: ArtifactCatalog) -> None:
    for artifact in catalog.artifacts:
        validate_artifact(run_root, artifact)


def load_catalog(run_root: Path, path: Path) -> ArtifactCatalog:
    catalog = ArtifactCatalog.from_record(read_json(path))
    validate_catalog(run_root, catalog)
    return catalog


def merged_catalog(
    *,
    stage: str,
    previous: ArtifactCatalog | None,
    produced: Iterable[ArtifactReference],
) -> ArtifactCatalog:
    by_role = {
        artifact.role: artifact
        for artifact in (() if previous is None else previous.artifacts)
    }
    for artifact in produced:
        by_role[artifact.role] = artifact
    return ArtifactCatalog(
        stage=stage,
        artifacts=tuple(by_role[role] for role in sorted(by_role)),
    )


def publish_stage_boundary(
    *,
    run_root: Path,
    stage: str,
    adapter_id: str,
    previous_catalog: ArtifactCatalog | None,
    produced: Iterable[ArtifactReference],
    gate: GateResult,
) -> tuple[ArtifactCatalog, StageReceipt, CheckpointPointer]:
    """Validate then atomically publish a catalog and receipt for one stage."""

    catalog = merged_catalog(stage=stage, previous=previous_catalog, produced=produced)
    validate_catalog(run_root, catalog)
    stage_root = run_root / "stages" / stage
    stages_root = run_root / "stages"
    stages_root.mkdir(parents=True, exist_ok=True)
    input_catalog_id = (
        str(previous_catalog.to_record()["catalog_id"])
        if previous_catalog is not None
        else "initial-input-boundary"
    )

    # A supervisor may die after the complete boundary rename but before the
    # state pointer update.  Such a boundary is authoritative and resumable.
    if stage_root.is_dir():
        existing_catalog_path = stage_root / "artifact-catalog.json"
        existing_receipt_path = stage_root / "receipt.json"
        if existing_catalog_path.is_file() and existing_receipt_path.is_file():
            existing_catalog = load_catalog(run_root, existing_catalog_path)
            existing_receipt = StageReceipt.from_record(
                read_json(existing_receipt_path)
            )
            if (
                existing_receipt.stage != stage
                or existing_receipt.adapter_id != adapter_id
                or existing_receipt.input_catalog_id != input_catalog_id
                or existing_receipt.output_catalog_id
                != existing_catalog.to_record()["catalog_id"]
                or existing_receipt.gate.status != "passed"
                or existing_catalog.to_record() != catalog.to_record()
                or existing_receipt.gate != gate
            ):
                raise MprojIntegrationContractError(
                    "pre-existing stage boundary is incompatible"
                )
            pointer = CheckpointPointer(
                stage=stage,
                receipt_id=str(existing_receipt.to_record()["receipt_id"]),
                receipt_path=existing_receipt_path.relative_to(run_root).as_posix(),
                catalog_path=existing_catalog_path.relative_to(run_root).as_posix(),
            )
            return existing_catalog, existing_receipt, pointer
        else:
            # Legacy receipt-incomplete publication is retained for diagnosis,
            # but cannot masquerade as a completed stage or block a retry.
            ordinal = 1
            while True:
                abandoned = stages_root / f".{stage}.incomplete-{ordinal}"
                if not abandoned.exists():
                    os.replace(stage_root, abandoned)
                    break
                ordinal += 1

    temporary_root = Path(
        tempfile.mkdtemp(prefix=f".{stage}.publishing-", dir=stages_root)
    )
    catalog_path = temporary_root / "artifact-catalog.json"
    write_json(catalog_path, catalog.to_record())
    reread_catalog = load_catalog(run_root, catalog_path)
    output_catalog_id = str(reread_catalog.to_record()["catalog_id"])
    receipt = StageReceipt(
        stage=stage,
        adapter_id=adapter_id,
        input_catalog_id=input_catalog_id,
        output_catalog_id=output_catalog_id,
        gate=gate,
    )
    receipt_path = temporary_root / "receipt.json"
    write_json(receipt_path, receipt.to_record())
    reread_receipt = StageReceipt.from_record(read_json(receipt_path))
    if reread_receipt.output_catalog_id != output_catalog_id:
        raise MprojIntegrationContractError("receipt catalog boundary mismatch")
    temporary_fd = os.open(temporary_root, os.O_RDONLY)
    try:
        os.fsync(temporary_fd)
    finally:
        os.close(temporary_fd)
    os.replace(temporary_root, stage_root)
    stages_fd = os.open(stages_root, os.O_RDONLY)
    try:
        os.fsync(stages_fd)
    finally:
        os.close(stages_fd)
    receipt_path = stage_root / "receipt.json"
    catalog_path = stage_root / "artifact-catalog.json"
    relative_receipt = receipt_path.relative_to(run_root).as_posix()
    relative_catalog = catalog_path.relative_to(run_root).as_posix()
    pointer = CheckpointPointer(
        stage=stage,
        receipt_id=str(reread_receipt.to_record()["receipt_id"]),
        receipt_path=relative_receipt,
        catalog_path=relative_catalog,
    )
    return reread_catalog, reread_receipt, pointer


def recover_stage_boundary(
    *,
    run_root: Path,
    stage: str,
    adapter_id: str,
    previous_catalog: ArtifactCatalog | None,
) -> tuple[ArtifactCatalog, StageReceipt, CheckpointPointer] | None:
    """Recover a fully published stage before considering re-execution."""

    stage_root = run_root / "stages" / stage
    catalog_path = stage_root / "artifact-catalog.json"
    receipt_path = stage_root / "receipt.json"
    if not stage_root.exists():
        return None
    if not stage_root.is_dir() or not catalog_path.is_file() or not receipt_path.is_file():
        return None
    catalog = load_catalog(run_root, catalog_path)
    receipt = StageReceipt.from_record(read_json(receipt_path))
    input_catalog_id = (
        str(previous_catalog.to_record()["catalog_id"])
        if previous_catalog is not None
        else "initial-input-boundary"
    )
    if (
        receipt.stage != stage
        or receipt.adapter_id != adapter_id
        or receipt.input_catalog_id != input_catalog_id
        or receipt.output_catalog_id != catalog.to_record()["catalog_id"]
        or receipt.gate.status != "passed"
        or receipt.gate.decision != "CONTINUE"
    ):
        raise MprojIntegrationContractError(
            "pre-existing stage boundary is incompatible"
        )
    pointer = CheckpointPointer(
        stage=stage,
        receipt_id=str(receipt.to_record()["receipt_id"]),
        receipt_path=receipt_path.relative_to(run_root).as_posix(),
        catalog_path=catalog_path.relative_to(run_root).as_posix(),
    )
    return catalog, receipt, pointer


def load_checkpoint(
    run_root: Path, pointer: CheckpointPointer
) -> tuple[ArtifactCatalog, StageReceipt]:
    receipt_path = _contained_path(run_root, pointer.receipt_path)
    catalog_path = _contained_path(run_root, pointer.catalog_path)
    receipt = StageReceipt.from_record(read_json(receipt_path))
    if receipt.stage != pointer.stage:
        raise MprojIntegrationContractError("checkpoint stage mismatch")
    if receipt.to_record()["receipt_id"] != pointer.receipt_id:
        raise MprojIntegrationContractError("checkpoint identity mismatch")
    catalog = load_catalog(run_root, catalog_path)
    if receipt.output_catalog_id != catalog.to_record()["catalog_id"]:
        raise MprojIntegrationContractError("checkpoint catalog mismatch")
    return catalog, receipt


class EventJournal:
    """Append-only, fsynced operational events with monotonic sequence numbers."""

    def __init__(self, path: Path, *, sequence: int = 0) -> None:
        self.path = path
        self.sequence = sequence

    def emit(self, event: Mapping[str, Any]) -> None:
        forbidden = {key for key in event if "hash" in key.lower() or "digest" in key.lower()}
        if forbidden:
            raise MprojIntegrationContractError(
                "operational events must not contain identity fields"
            )
        self.sequence += 1
        record = {"sequence": self.sequence, **dict(event)}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
