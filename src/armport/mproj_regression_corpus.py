"""Identity and validation for accepted-ledger regression artifacts."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from .io import read_json, read_jsonl
from .mproj_block_anchors import MprojBlockAnchor
from .mproj_bridge import MprojCacheError
from .mproj_verification_ir import MprojVerificationUnit


MPROJ_REGRESSION_CORPUS_VERSION = (
    "accepted-ledger-current-backend-regression-v1"
)
MPROJ_REGRESSION_SUITE_VERSION = (
    "accepted-ledger-current-backend-regression-suite-v1"
)


@dataclass(frozen=True, slots=True)
class MprojRegressionSuiteCohort:
    ordinal: int
    campaign_id: str
    units_path: Path
    anchors_path: Path
    exact_pcs_path: Path
    units: int
    anchors: int
    source_instruction_occurrences: int
    exact_pcs: int


@dataclass(frozen=True, slots=True)
class MprojRegressionSuite:
    manifest_path: Path
    suite_id: str
    cohorts: tuple[MprojRegressionSuiteCohort, ...]
    units: int
    anchors: int
    source_instruction_occurrences: int
    exact_pcs: int
    historical_backend_identities: int
    required_current_backend_percent: float


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def mproj_regression_corpus_id(
    *,
    units: Iterable[Mapping[str, Any]],
    anchors: Iterable[Mapping[str, Any]],
    exact_pcs: Iterable[Mapping[str, Any]],
) -> str:
    """Bind all executable corpus records with one artifact identity."""

    digest = hashlib.sha256()
    digest.update(MPROJ_REGRESSION_CORPUS_VERSION.encode("ascii"))
    for label, records in (
        ("units", units),
        ("anchors", anchors),
        ("exact_pcs", exact_pcs),
    ):
        digest.update(b"\0")
        digest.update(label.encode("ascii"))
        for record in records:
            encoded = _canonical(record)
            digest.update(len(encoded).to_bytes(8, "big"))
            digest.update(encoded)
    return digest.hexdigest()


def _artifact_path(root: Path, value: Any) -> Path:
    relative = Path(str(value))
    if relative.is_absolute() or not relative.parts:
        raise MprojCacheError(
            "MPROJ_REGRESSION_SUITE: artifact path is invalid"
        )
    resolved = (root / relative).resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError as error:
        raise MprojCacheError(
            "MPROJ_REGRESSION_SUITE: artifact escapes the suite"
        ) from error
    return resolved


def _suite_identity(
    *,
    root: Path,
    manifest_body: Mapping[str, Any],
) -> str:
    """Bind the suite manifest and all cohort records with one identity."""

    digest = hashlib.sha256()
    digest.update(MPROJ_REGRESSION_SUITE_VERSION.encode("ascii"))
    digest.update(b"\0manifest\0")
    digest.update(_canonical(manifest_body))
    cohorts = manifest_body.get("cohorts", ())
    if not isinstance(cohorts, list):
        raise MprojCacheError("MPROJ_REGRESSION_SUITE: cohorts are invalid")
    for expected_ordinal, entry in enumerate(cohorts):
        if not isinstance(entry, Mapping):
            raise MprojCacheError("MPROJ_REGRESSION_SUITE: cohort is invalid")
        cohort_path = _artifact_path(root, entry.get("manifest", ""))
        cohort = read_json(cohort_path)
        digest.update(b"\0cohort\0")
        digest.update(expected_ordinal.to_bytes(8, "big"))
        digest.update(_canonical(cohort))
        artifacts = cohort.get("artifacts")
        if not isinstance(artifacts, Mapping):
            raise MprojCacheError(
                "MPROJ_REGRESSION_SUITE: cohort artifacts are invalid"
            )
        for label in ("units", "anchors", "exact_pcs"):
            digest.update(b"\0")
            digest.update(label.encode("ascii"))
            path = _artifact_path(cohort_path.parent, artifacts.get(label, ""))
            for record in read_jsonl(path):
                encoded = _canonical(record)
                digest.update(len(encoded).to_bytes(8, "big"))
                digest.update(encoded)
    return digest.hexdigest()


def mproj_regression_suite_id(
    *,
    root: Path,
    manifest_body: Mapping[str, Any],
) -> str:
    """Return the single immutable identity for a regression suite."""

    return _suite_identity(root=root, manifest_body=manifest_body)


def _pc_identity(record: Mapping[str, Any]) -> tuple[int, str, int]:
    try:
        return (
            int(str(record.get("guest_pc", "")), 0),
            str(record.get("isa_state", "")),
            int(record.get("size", 0)),
        )
    except (AttributeError, TypeError, ValueError) as error:
        raise MprojCacheError(
            "MPROJ_REGRESSION_SUITE: exact-PC record is invalid"
        ) from error


def _validate_cohort(
    *,
    suite_root: Path,
    entry: Mapping[str, Any],
    expected_ordinal: int,
) -> tuple[MprojRegressionSuiteCohort, set[str], set[tuple[int, str, int]]]:
    if int(entry.get("ordinal", -1)) != expected_ordinal:
        raise MprojCacheError(
            "MPROJ_REGRESSION_SUITE: cohort ordinals are not contiguous"
        )
    cohort_path = _artifact_path(suite_root, entry.get("manifest", ""))
    cohort = read_json(cohort_path)
    artifacts = cohort.get("artifacts")
    if (
        cohort.get("schema_version") != 1
        or cohort.get("kind") != "accepted_campaign_regression_cohort"
        or int(cohort.get("ordinal", -1)) != expected_ordinal
        or not isinstance(artifacts, Mapping)
    ):
        raise MprojCacheError(
            "MPROJ_REGRESSION_SUITE: cohort manifest is invalid"
        )
    campaign_id = str(cohort.get("campaign_id", ""))
    if len(campaign_id) != 64:
        raise MprojCacheError(
            "MPROJ_REGRESSION_SUITE: cohort campaign identity is invalid"
        )
    units_path = _artifact_path(
        cohort_path.parent,
        artifacts.get("units", ""),
    )
    anchors_path = _artifact_path(
        cohort_path.parent,
        artifacts.get("anchors", ""),
    )
    exact_pcs_path = _artifact_path(
        cohort_path.parent,
        artifacts.get("exact_pcs", ""),
    )
    unit_ids: set[str] = set()
    referenced_unit_ids: set[str] = set()
    ranges: list[tuple[int, int, int, str]] = []
    required: dict[str, tuple[str, str, str]] = {}
    expected_pcs: set[tuple[int, str, int]] = set()
    source_occurrences = 0
    for record in read_jsonl(units_path):
        unit = MprojVerificationUnit.from_record(record)
        if unit.unit_id in unit_ids:
            raise MprojCacheError(
                "MPROJ_REGRESSION_SUITE: cohort units contain a duplicate"
            )
        unit_ids.add(unit.unit_id)
        referenced_unit_ids.update(unit.entry_dependency_unit_ids)
        referenced_unit_ids.update(
            successor_id
            for paired in unit.paired_exits
            for successor_id in paired.successor_unit_ids
        )
        ranges.append(
            (
                unit.owner_fragment_index,
                unit.cache_start,
                unit.cache_end,
                unit.unit_id,
            )
        )
        contract = (unit.cache_sha256, unit.source_sha256, unit.runtime_sha256)
        for cutpoint in unit.entry_cutpoints:
            if cutpoint.entry_anchor_id is None:
                continue
            prior = required.setdefault(cutpoint.entry_anchor_id, contract)
            if prior != contract:
                raise MprojCacheError(
                    "MPROJ_REGRESSION_SUITE: anchor contracts conflict"
                )
        source_occurrences += len(unit.source_instructions)
        expected_pcs.update(
            instruction.identity for instruction in unit.source_instructions
        )
    if referenced_unit_ids - unit_ids:
        raise MprojCacheError(
            "MPROJ_REGRESSION_SUITE: dependency names an unknown cohort unit"
        )
    ranges.sort()
    for left, right in zip(ranges, ranges[1:]):
        if left[0] == right[0] and left[2] > right[1]:
            raise MprojCacheError(
                "MPROJ_REGRESSION_SUITE: cache unit ranges overlap within cohort"
            )

    anchors: dict[str, MprojBlockAnchor] = {}
    for record in read_jsonl(anchors_path):
        anchor = MprojBlockAnchor.from_record(record)
        if anchor.anchor_id in anchors:
            raise MprojCacheError(
                "MPROJ_REGRESSION_SUITE: cohort anchors contain a duplicate"
            )
        anchors[anchor.anchor_id] = anchor
    if set(anchors) != set(required):
        raise MprojCacheError(
            "MPROJ_REGRESSION_SUITE: cohort anchor closure differs"
        )
    for anchor_id, contract in required.items():
        anchor = anchors[anchor_id]
        observed = (
            anchor.cache_sha256,
            anchor.source_sha256,
            anchor.runtime_sha256,
        )
        if observed != contract:
            raise MprojCacheError(
                "MPROJ_REGRESSION_SUITE: anchor identity contract differs"
            )

    exact_records = tuple(read_jsonl(exact_pcs_path))
    observed_pcs = {_pc_identity(record) for record in exact_records}
    if (
        len(observed_pcs) != len(exact_records)
        or observed_pcs != expected_pcs
        or len(unit_ids) != int(cohort.get("units", -1))
        or len(anchors) != int(cohort.get("anchors", -1))
        or source_occurrences
        != int(cohort.get("source_instruction_occurrences", -1))
        or len(exact_records) != int(cohort.get("exact_pcs", -1))
    ):
        raise MprojCacheError(
            "MPROJ_REGRESSION_SUITE: cohort counts or exact PCs differ"
        )
    return (
        MprojRegressionSuiteCohort(
            ordinal=expected_ordinal,
            campaign_id=campaign_id,
            units_path=units_path,
            anchors_path=anchors_path,
            exact_pcs_path=exact_pcs_path,
            units=len(unit_ids),
            anchors=len(anchors),
            source_instruction_occurrences=source_occurrences,
            exact_pcs=len(exact_records),
        ),
        unit_ids,
        observed_pcs,
    )


def validate_mproj_regression_suite(
    manifest_path: Path,
) -> MprojRegressionSuite:
    """Validate every cohort and the one suite-level artifact identity."""

    manifest = read_json(manifest_path)
    manifest_body = {
        key: value for key, value in manifest.items() if key != "suite_id"
    }
    cohort_entries = manifest.get("cohorts")
    if (
        manifest.get("schema_version") != 1
        or manifest.get("suite_version") != MPROJ_REGRESSION_SUITE_VERSION
        or manifest.get("kind")
        != "accepted_ledger_current_backend_regression_suite"
        or float(manifest.get("required_current_backend_percent", 0)) != 100.0
        or not isinstance(cohort_entries, list)
        or not cohort_entries
    ):
        raise MprojCacheError(
            "MPROJ_REGRESSION_SUITE: manifest contract is invalid"
        )
    cohorts: list[MprojRegressionSuiteCohort] = []
    all_unit_ids: set[str] = set()
    all_pcs: set[tuple[int, str, int]] = set()
    campaign_ids: set[str] = set()
    for ordinal, entry in enumerate(cohort_entries):
        if not isinstance(entry, Mapping):
            raise MprojCacheError("MPROJ_REGRESSION_SUITE: cohort is invalid")
        cohort, unit_ids, exact_pcs = _validate_cohort(
            suite_root=manifest_path.parent,
            entry=entry,
            expected_ordinal=ordinal,
        )
        if campaign_ids & {cohort.campaign_id}:
            raise MprojCacheError(
                "MPROJ_REGRESSION_SUITE: campaign appears more than once"
            )
        if all_unit_ids & unit_ids:
            raise MprojCacheError(
                "MPROJ_REGRESSION_SUITE: unit appears in multiple cohorts"
            )
        campaign_ids.add(cohort.campaign_id)
        all_unit_ids.update(unit_ids)
        all_pcs.update(exact_pcs)
        cohorts.append(cohort)
    totals = {
        "cohort_count": len(cohorts),
        "units": sum(item.units for item in cohorts),
        "anchors": sum(item.anchors for item in cohorts),
        "source_instruction_occurrences": sum(
            item.source_instruction_occurrences for item in cohorts
        ),
        "exact_pcs": len(all_pcs),
    }
    if (
        any(int(manifest.get(key, -1)) != value for key, value in totals.items())
        or int(manifest.get("unassigned_units", -1)) != 0
        or int(manifest.get("unassigned_evidence", -1)) != 0
        or manifest.get("suite_id")
        != _suite_identity(root=manifest_path.parent, manifest_body=manifest_body)
    ):
        raise MprojCacheError(
            "MPROJ_REGRESSION_SUITE: suite identity or totals differ"
        )
    required = manifest.get("required_cohorts", ())
    if not isinstance(required, list):
        raise MprojCacheError(
            "MPROJ_REGRESSION_SUITE: required cohorts are invalid"
        )
    for shape in required:
        if not isinstance(shape, Mapping):
            raise MprojCacheError(
                "MPROJ_REGRESSION_SUITE: required cohort is invalid"
            )
        matches = [
            cohort
            for cohort in cohorts
            if cohort.units == int(shape.get("units", -1))
            and cohort.exact_pcs == int(shape.get("exact_pcs", -1))
        ]
        if len(matches) != 1:
            raise MprojCacheError(
                "MPROJ_REGRESSION_SUITE: required cohort shape is not unique"
            )
    return MprojRegressionSuite(
        manifest_path=manifest_path.resolve(),
        suite_id=str(manifest["suite_id"]),
        cohorts=tuple(cohorts),
        units=totals["units"],
        anchors=totals["anchors"],
        source_instruction_occurrences=totals[
            "source_instruction_occurrences"
        ],
        exact_pcs=totals["exact_pcs"],
        historical_backend_identities=int(
            manifest.get("historical_backend_identities", 0)
        ),
        required_current_backend_percent=100.0,
    )


def validate_mproj_regression_corpus(
    manifest_path: Path,
    *,
    units_path: Path,
    anchors_path: Path,
) -> dict[str, int | float]:
    """Validate a regression manifest against its three canonical artifacts."""

    manifest = read_json(manifest_path)
    artifacts = manifest.get("artifacts")
    if (
        manifest.get("schema_version") != 1
        or manifest.get("corpus_version") != MPROJ_REGRESSION_CORPUS_VERSION
        or manifest.get("kind")
        != "accepted_ledger_current_backend_regression"
        or not isinstance(artifacts, Mapping)
    ):
        raise MprojCacheError(
            "MPROJ_REGRESSION_CORPUS: manifest contract is invalid"
        )
    expected_units = manifest_path.parent / str(artifacts.get("units", ""))
    expected_anchors = manifest_path.parent / str(artifacts.get("anchors", ""))
    exact_pcs_path = manifest_path.parent / str(artifacts.get("exact_pcs", ""))
    if (
        units_path.resolve() != expected_units.resolve()
        or anchors_path.resolve() != expected_anchors.resolve()
        or not exact_pcs_path.is_file()
    ):
        raise MprojCacheError(
            "MPROJ_REGRESSION_CORPUS: campaign inputs differ from manifest"
        )
    units = list(read_jsonl(units_path))
    anchors = list(read_jsonl(anchors_path))
    exact_pcs = list(read_jsonl(exact_pcs_path))
    try:
        expected_pcs = {
            (
                int(str(instruction.get("guest_pc", "")), 0),
                str(instruction.get("isa_state", "")),
                int(instruction.get("size", 0)),
            )
            for unit in units
            for instruction in unit.get("source_instructions", ())
        }
        observed_pcs = {
            (
                int(str(record.get("guest_pc", "")), 0),
                str(record.get("isa_state", "")),
                int(record.get("size", 0)),
            )
            for record in exact_pcs
        }
    except (AttributeError, TypeError, ValueError) as error:
        raise MprojCacheError(
            "MPROJ_REGRESSION_CORPUS: exact-PC records are invalid"
        ) from error
    if (
        len(units) != int(manifest.get("units", -1))
        or len(anchors) != int(manifest.get("anchors", -1))
        or len(exact_pcs) != int(manifest.get("exact_pcs", -1))
        or len(observed_pcs) != len(exact_pcs)
        or observed_pcs != expected_pcs
        or float(manifest.get("required_current_backend_percent", 0)) != 100.0
        or manifest.get("corpus_id")
        != mproj_regression_corpus_id(
            units=units,
            anchors=anchors,
            exact_pcs=exact_pcs,
        )
    ):
        raise MprojCacheError(
            "MPROJ_REGRESSION_CORPUS: manifest identity or counts differ"
        )
    return {
        "units": len(units),
        "anchors": len(anchors),
        "exact_pcs": len(exact_pcs),
        "required_current_backend_percent": 100.0,
    }
