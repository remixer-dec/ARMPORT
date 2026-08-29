#!/usr/bin/env python3
"""Build a partitioned current-backend suite from an accepted Mproj ledger."""

from __future__ import annotations

import argparse
import gzip
import json
import os
import shutil
import sqlite3
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from armport.io import read_jsonl, write_gzip_jsonl, write_json
from armport.mproj_block_anchors import MprojBlockAnchor
from armport.mproj_bridge import MprojCacheError
from armport.mproj_regression_corpus import (
    MPROJ_REGRESSION_SUITE_VERSION,
    mproj_regression_suite_id,
    validate_mproj_regression_suite,
)
from armport.mproj_verification_ir import (
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
)


_REQUIRED_MUTATIONS = {
    "cutpoint",
    "source_pc_set",
    "live_in",
    "dominance",
    "comparator",
}


def _canonical(value: dict[str, Any]) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _connect(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA journal_mode=OFF")
    connection.execute("PRAGMA synchronous=OFF")
    connection.execute("PRAGMA temp_store=FILE")
    connection.executescript(
        """
        CREATE TABLE evidence (
            unit_id TEXT PRIMARY KEY,
            campaign_id TEXT NOT NULL,
            backend_id TEXT NOT NULL,
            differential_contract_id TEXT NOT NULL,
            claimed_promoted INTEGER NOT NULL,
            passing_witnesses INTEGER NOT NULL,
            satisfied_obligations TEXT NOT NULL,
            negative_mutations TEXT NOT NULL
        );
        CREATE INDEX evidence_campaign ON evidence(campaign_id);
        CREATE TABLE units (
            unit_id TEXT PRIMARY KEY,
            campaign_id TEXT NOT NULL,
            source_instruction_occurrences INTEGER NOT NULL
        );
        CREATE INDEX units_campaign ON units(campaign_id);
        CREATE TABLE exact_pcs (
            campaign_id TEXT NOT NULL,
            pc_key TEXT NOT NULL,
            guest_pc INTEGER NOT NULL,
            isa_state TEXT NOT NULL,
            size INTEGER NOT NULL,
            PRIMARY KEY (campaign_id, pc_key)
        );
        CREATE TABLE required_anchors (
            campaign_id TEXT NOT NULL,
            anchor_id TEXT NOT NULL,
            cache_identity TEXT NOT NULL,
            source_identity TEXT NOT NULL,
            runtime_identity TEXT NOT NULL,
            PRIMARY KEY (campaign_id, anchor_id)
        );
        CREATE INDEX required_anchor_identity
            ON required_anchors(anchor_id);
        CREATE TABLE anchors (
            anchor_id TEXT PRIMARY KEY,
            record TEXT NOT NULL
        );
        """
    )
    return connection


def _stage_evidence(connection: sqlite3.Connection, path: Path) -> int:
    count = 0
    for record in read_jsonl(path):
        item = MprojVerificationUnitEvidence.from_record(record)
        try:
            connection.execute(
                "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    item.unit_id,
                    item.campaign_id,
                    item.backend_id,
                    item.differential_contract_id,
                    int(item.claimed_promoted),
                    len(item.passing_witness_ids),
                    _canonical({"values": item.satisfied_obligation_ids}),
                    _canonical({"values": sorted(item.negative_mutation_ids)}),
                ),
            )
        except sqlite3.IntegrityError as error:
            raise MprojCacheError(
                "MPROJ_REGRESSION_SUITE: accepted evidence contains a duplicate"
            ) from error
        count += 1
    connection.commit()
    return count


def _evidence_for_unit(
    connection: sqlite3.Connection,
    unit_id: str,
) -> tuple[str, bool, int, set[str], set[str]]:
    row = connection.execute(
        """
        SELECT campaign_id, claimed_promoted, passing_witnesses,
               satisfied_obligations, negative_mutations
        FROM evidence WHERE unit_id = ?
        """,
        (unit_id,),
    ).fetchone()
    if row is None:
        raise MprojCacheError(
            "MPROJ_REGRESSION_SUITE: accepted unit has no evidence"
        )
    return (
        str(row[0]),
        bool(row[1]),
        int(row[2]),
        set(json.loads(str(row[3]))["values"]),
        set(json.loads(str(row[4]))["values"]),
    )


def _validate_proof(
    unit: MprojVerificationUnit,
    evidence: tuple[str, bool, int, set[str], set[str]],
) -> None:
    _, claimed_promoted, passing_witnesses, obligations, mutations = evidence
    valid = (
        claimed_promoted
        and not unit.opaque_dependencies
        and passing_witnesses > 0
        and obligations == set(unit.required_obligation_ids)
        and _REQUIRED_MUTATIONS <= mutations
    )
    if not valid:
        raise MprojCacheError(
            "MPROJ_REGRESSION_SUITE: accepted proof is incomplete"
        )


def _open_unit_streams(
    suite_root: Path,
    cohort_count: int,
):
    raw = []
    compressed = []
    for ordinal in range(cohort_count):
        cohort_root = suite_root / "cohorts" / f"cohort-{ordinal:05d}"
        cohort_root.mkdir(parents=True)
        handle = (cohort_root / "units.jsonl.gz").open("wb")
        raw.append(handle)
        compressed.append(
            gzip.GzipFile(
                filename="",
                mode="wb",
                compresslevel=9,
                fileobj=handle,
                mtime=0,
            )
        )
    return raw, compressed


def _close_unit_streams(raw, compressed) -> None:
    for stream in compressed:
        stream.close()
    for handle in raw:
        handle.flush()
        os.fsync(handle.fileno())
        handle.close()


def _stage_units(
    connection: sqlite3.Connection,
    path: Path,
    *,
    suite_root: Path,
    campaigns: list[str],
) -> int:
    count = 0
    ordinals = {campaign_id: ordinal for ordinal, campaign_id in enumerate(campaigns)}
    previous_unit_id: str | None = None
    raw, streams = _open_unit_streams(suite_root, len(campaigns))
    try:
        for record in read_jsonl(path):
            unit = MprojVerificationUnit.from_record(record)
            if previous_unit_id is not None and unit.unit_id <= previous_unit_id:
                raise MprojCacheError(
                    "MPROJ_REGRESSION_SUITE: accepted units are not canonical"
                )
            previous_unit_id = unit.unit_id
            evidence = _evidence_for_unit(connection, unit.unit_id)
            _validate_proof(unit, evidence)
            campaign_id = evidence[0]
            try:
                connection.execute(
                    "INSERT INTO units VALUES (?, ?, ?)",
                    (
                        unit.unit_id,
                        campaign_id,
                        len(unit.source_instructions),
                    ),
                )
            except sqlite3.IntegrityError as error:
                raise MprojCacheError(
                    "MPROJ_REGRESSION_SUITE: accepted units contain a duplicate"
                ) from error
            encoded = (_canonical(record) + "\n").encode("utf-8")
            streams[ordinals[campaign_id]].write(encoded)
            for instruction in unit.source_instructions:
                guest_pc, isa_state, size = instruction.identity
                connection.execute(
                    "INSERT OR IGNORE INTO exact_pcs VALUES (?, ?, ?, ?, ?)",
                    (
                        campaign_id,
                        f"{guest_pc:08x}:{isa_state}:{size}",
                        guest_pc,
                        isa_state,
                        size,
                    ),
                )
            contract = (
                unit.cache_sha256,
                unit.source_sha256,
                unit.runtime_sha256,
            )
            for cutpoint in unit.entry_cutpoints:
                if cutpoint.entry_anchor_id is None:
                    continue
                existing = connection.execute(
                    """
                    SELECT cache_identity, source_identity, runtime_identity
                    FROM required_anchors
                    WHERE campaign_id = ? AND anchor_id = ?
                    """,
                    (campaign_id, cutpoint.entry_anchor_id),
                ).fetchone()
                if existing is not None and tuple(existing) != contract:
                    raise MprojCacheError(
                        "MPROJ_REGRESSION_SUITE: anchor contracts conflict"
                    )
                connection.execute(
                    """
                    INSERT OR IGNORE INTO required_anchors
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (campaign_id, cutpoint.entry_anchor_id, *contract),
                )
            count += 1
            if count % 4096 == 0:
                connection.commit()
    finally:
        _close_unit_streams(raw, streams)
    connection.commit()
    return count


def _validate_membership(
    connection: sqlite3.Connection,
    *,
    unit_count: int,
    evidence_count: int,
) -> int:
    unassigned_evidence = int(
        connection.execute(
            """
            SELECT COUNT(*)
            FROM evidence
            LEFT JOIN units USING (unit_id)
            WHERE units.unit_id IS NULL
            """
        ).fetchone()[0]
    )
    inconsistent = connection.execute(
        """
        SELECT 1
        FROM evidence
        GROUP BY campaign_id
        HAVING COUNT(DISTINCT backend_id) != 1
            OR COUNT(DISTINCT differential_contract_id) != 1
        LIMIT 1
        """
    ).fetchone()
    if (
        unit_count != evidence_count
        or unassigned_evidence
        or inconsistent is not None
    ):
        raise MprojCacheError(
            "MPROJ_REGRESSION_SUITE: accepted campaign membership differs"
        )
    return unassigned_evidence


def _stage_anchors(
    connection: sqlite3.Connection,
    paths: list[Path],
) -> None:
    for path in paths:
        for record in read_jsonl(path):
            anchor_id = str(record.get("anchor_id", ""))
            required = connection.execute(
                """
                SELECT DISTINCT cache_identity, source_identity, runtime_identity
                FROM required_anchors
                WHERE anchor_id = ?
                """,
                (anchor_id,),
            ).fetchall()
            if not required:
                continue
            anchor = MprojBlockAnchor.from_record(record)
            contract = (
                anchor.cache_sha256,
                anchor.source_sha256,
                anchor.runtime_sha256,
            )
            if any(tuple(expected) != contract for expected in required):
                raise MprojCacheError(
                    "MPROJ_REGRESSION_SUITE: anchor identity contract differs"
                )
            encoded = _canonical(record)
            prior = connection.execute(
                "SELECT record FROM anchors WHERE anchor_id = ?",
                (anchor_id,),
            ).fetchone()
            if prior is not None and str(prior[0]) != encoded:
                raise MprojCacheError(
                    "MPROJ_REGRESSION_SUITE: anchor records conflict"
                )
            connection.execute(
                "INSERT OR IGNORE INTO anchors VALUES (?, ?)",
                (anchor_id, encoded),
            )
    connection.commit()
    missing = int(
        connection.execute(
            """
            SELECT COUNT(*)
            FROM required_anchors
            LEFT JOIN anchors USING (anchor_id)
            WHERE anchors.anchor_id IS NULL
            """
        ).fetchone()[0]
    )
    if missing:
        raise MprojCacheError(
            "MPROJ_REGRESSION_SUITE: required entry anchors are missing "
            f"({missing})"
        )


def _records(
    connection: sqlite3.Connection,
    query: str,
    values: tuple[Any, ...],
) -> Iterator[dict[str, Any]]:
    for row in connection.execute(query, values):
        yield json.loads(str(row[0]))


def _pc_records(
    connection: sqlite3.Connection,
    campaign_id: str,
) -> Iterator[dict[str, Any]]:
    rows = connection.execute(
        """
        SELECT pc_key, guest_pc, isa_state, size
        FROM exact_pcs
        WHERE campaign_id = ?
        ORDER BY pc_key
        """,
        (campaign_id,),
    )
    for pc_key, guest_pc, isa_state, size in rows:
        yield {
            "pc_key": str(pc_key),
            "guest_pc": f"0x{int(guest_pc):x}",
            "isa_state": str(isa_state),
            "size": int(size),
        }


def _global_exact_pc_count(connection: sqlite3.Connection) -> int:
    return int(
        connection.execute(
            """
            SELECT COUNT(*) FROM (
                SELECT guest_pc, isa_state, size
                FROM exact_pcs
                GROUP BY guest_pc, isa_state, size
            )
            """
        ).fetchone()[0]
    )


def _parse_required_shape(value: str) -> tuple[int, int]:
    try:
        units, exact_pcs = value.split(":", 1)
        result = (int(units), int(exact_pcs))
    except (TypeError, ValueError) as error:
        raise argparse.ArgumentTypeError(
            "required cohort shape must be UNITS:EXACT_PCS"
        ) from error
    if result[0] <= 0 or result[1] <= 0:
        raise argparse.ArgumentTypeError(
            "required cohort counts must be positive"
        )
    return result


def _write_suite(
    *,
    connection: sqlite3.Connection,
    temporary: Path,
    output: Path,
    historical_backends: int,
    expected_exact_pcs: int,
    required_shapes: list[tuple[int, int]],
) -> None:
    try:
        campaigns = [
            str(row[0])
            for row in connection.execute(
                "SELECT DISTINCT campaign_id FROM units ORDER BY campaign_id"
            )
        ]
        cohort_entries = []
        cohort_shapes: list[tuple[int, int]] = []
        total_units = 0
        total_anchors = 0
        total_occurrences = 0
        for ordinal, campaign_id in enumerate(campaigns):
            cohort_root = temporary / "cohorts" / f"cohort-{ordinal:05d}"
            cohort_root.mkdir(parents=True, exist_ok=True)
            unit_count, occurrences = connection.execute(
                """
                SELECT COUNT(*), SUM(source_instruction_occurrences)
                FROM units WHERE campaign_id = ?
                """,
                (campaign_id,),
            ).fetchone()
            anchor_count = int(
                connection.execute(
                    """
                    SELECT COUNT(*) FROM required_anchors
                    WHERE campaign_id = ?
                    """,
                    (campaign_id,),
                ).fetchone()[0]
            )
            exact_count = int(
                connection.execute(
                    "SELECT COUNT(*) FROM exact_pcs WHERE campaign_id = ?",
                    (campaign_id,),
                ).fetchone()[0]
            )
            write_gzip_jsonl(
                cohort_root / "anchors.jsonl.gz",
                _records(
                    connection,
                    """
                    SELECT anchors.record
                    FROM required_anchors
                    JOIN anchors USING (anchor_id)
                    WHERE campaign_id = ?
                    ORDER BY anchor_id
                    """,
                    (campaign_id,),
                ),
            )
            write_gzip_jsonl(
                cohort_root / "exact-pcs.jsonl.gz",
                _pc_records(connection, campaign_id),
            )
            cohort_body = {
                "schema_version": 1,
                "kind": "accepted_campaign_regression_cohort",
                "ordinal": ordinal,
                "campaign_id": campaign_id,
                "units": int(unit_count),
                "anchors": anchor_count,
                "source_instruction_occurrences": int(occurrences or 0),
                "exact_pcs": exact_count,
                "required_current_backend_percent": 100.0,
                "artifacts": {
                    "units": "units.jsonl.gz",
                    "anchors": "anchors.jsonl.gz",
                    "exact_pcs": "exact-pcs.jsonl.gz",
                },
            }
            write_json(cohort_root / "cohort-manifest.json", cohort_body)
            cohort_entries.append(
                {
                    "ordinal": ordinal,
                    "manifest": (
                        f"cohorts/cohort-{ordinal:05d}/cohort-manifest.json"
                    ),
                }
            )
            cohort_shapes.append((int(unit_count), exact_count))
            total_units += int(unit_count)
            total_anchors += anchor_count
            total_occurrences += int(occurrences or 0)
        exact_pcs = _global_exact_pc_count(connection)
        if exact_pcs != expected_exact_pcs:
            raise MprojCacheError(
                "MPROJ_REGRESSION_SUITE: accepted exact-PC union differs "
                f"({exact_pcs}/{expected_exact_pcs})"
            )
        required_cohorts = []
        for units, pcs in required_shapes:
            if cohort_shapes.count((units, pcs)) != 1:
                raise MprojCacheError(
                    "MPROJ_REGRESSION_SUITE: required cohort shape is not unique "
                    f"({units} units, {pcs} exact PCs)"
                )
            required_cohorts.append({"units": units, "exact_pcs": pcs})
        body = {
            "schema_version": 1,
            "suite_version": MPROJ_REGRESSION_SUITE_VERSION,
            "kind": "accepted_ledger_current_backend_regression_suite",
            "cohort_count": len(cohort_entries),
            "units": total_units,
            "anchors": total_anchors,
            "source_instruction_occurrences": total_occurrences,
            "exact_pcs": exact_pcs,
            "historical_backend_identities": historical_backends,
            "required_current_backend_percent": 100.0,
            "unassigned_units": 0,
            "unassigned_evidence": 0,
            "required_cohorts": required_cohorts,
            "cohorts": cohort_entries,
        }
        suite_id = mproj_regression_suite_id(root=temporary, manifest_body=body)
        write_json(
            temporary / "suite-manifest.json",
            {**body, "suite_id": suite_id},
        )
        validate_mproj_regression_suite(temporary / "suite-manifest.json")
        os.replace(temporary, output)
    except BaseException:
        raise


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("accepted_units", type=Path)
    parser.add_argument("accepted_evidence", type=Path)
    parser.add_argument("--anchors", type=Path, action="append", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--expected-exact-pcs", type=int, default=177_596)
    parser.add_argument(
        "--required-cohort-shape",
        type=_parse_required_shape,
        action="append",
        default=None,
        metavar="UNITS:EXACT_PCS",
    )
    args = parser.parse_args()
    if args.expected_exact_pcs <= 0:
        parser.error("--expected-exact-pcs must be positive")
    required_shapes = (
        args.required_cohort_shape
        if args.required_cohort_shape is not None
        else [(683, 8_896)]
    )

    if args.output.exists():
        raise MprojCacheError("MPROJ_REGRESSION_SUITE: output already exists")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    staging_root = Path(
        tempfile.mkdtemp(prefix=".mproj-regression-index-", dir=args.output.parent)
    )
    suite_root = Path(
        tempfile.mkdtemp(prefix=f".{args.output.name}.", dir=args.output.parent)
    )
    connection = _connect(staging_root / "index.sqlite")
    try:
        evidence_count = _stage_evidence(connection, args.accepted_evidence)
        campaigns = [
            str(row[0])
            for row in connection.execute(
                "SELECT DISTINCT campaign_id FROM evidence ORDER BY campaign_id"
            )
        ]
        unit_count = _stage_units(
            connection,
            args.accepted_units,
            suite_root=suite_root,
            campaigns=campaigns,
        )
        _validate_membership(
            connection,
            unit_count=unit_count,
            evidence_count=evidence_count,
        )
        _stage_anchors(connection, args.anchors)
        historical_backends = int(
            connection.execute(
                "SELECT COUNT(DISTINCT backend_id) FROM evidence"
            ).fetchone()[0]
        )
        _write_suite(
            connection=connection,
            temporary=suite_root,
            output=args.output,
            historical_backends=historical_backends,
            expected_exact_pcs=args.expected_exact_pcs,
            required_shapes=required_shapes,
        )
        cohort_count = int(
            connection.execute(
                "SELECT COUNT(DISTINCT campaign_id) FROM units"
            ).fetchone()[0]
        )
        anchor_count = int(
            connection.execute(
                "SELECT COUNT(*) FROM required_anchors"
            ).fetchone()[0]
        )
        print(
            f"regression suite: {cohort_count} cohorts, {unit_count} units, "
            f"{anchor_count} cohort anchors, {args.expected_exact_pcs} exact PCs; "
            "current-backend gate 100%"
        )
    finally:
        connection.close()
        shutil.rmtree(staging_root, ignore_errors=True)
        shutil.rmtree(suite_root, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
