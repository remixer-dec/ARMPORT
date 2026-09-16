"""Validate the isolated Dynarmic build input without installing dependencies."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any


class SetupError(ValueError):
    def __init__(self, reason_code: str, label: str):
        self.reason_code = reason_code
        super().__init__(f"{reason_code}: {label}")


def validate_setup(lock_path: Path, source_dir: Path, protocol_version: int) -> dict[str, Any]:
    """Validate approval, revision, and protocol before a native build.

    This function is intentionally read-only.  It never fetches source,
    initializes submodules, installs packages, or writes a build directory.
    """

    try:
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise SetupError("DYNARMIC_LOCK_INVALID", "lock file is unreadable") from error
    if not isinstance(lock, dict) or lock.get("schema_version") != 1:
        raise SetupError("DYNARMIC_LOCK_INVALID", "unsupported lock schema")
    if lock.get("contract_version") != "dynarmic-bridge-v1":
        raise SetupError("DYNARMIC_PROTOCOL_MISMATCH", "lock contract version is unsupported")
    if lock.get("approval_status") != "approved":
        raise SetupError("DYNARMIC_SOURCE_UNAPPROVED", "source/license approval is unresolved")
    dependency_mode = lock.get("build", {}).get("dependency_mode") if isinstance(lock.get("build"), dict) else None
    if dependency_mode not in {"bundled", "system", "bundled-snapshot"}:
        raise SetupError("DYNARMIC_DEPENDENCY_MODE_UNRESOLVED", "dependency selection is unresolved")
    if lock.get("protocol_schema_version") != protocol_version:
        raise SetupError("DYNARMIC_PROTOCOL_MISMATCH", "requested protocol version differs from lock")
    source = lock.get("source")
    revision = source.get("revision") if isinstance(source, dict) else None
    if not isinstance(revision, str) or not revision:
        raise SetupError("DYNARMIC_LOCK_INVALID", "source revision is missing")
    if not source_dir.is_dir():
        raise SetupError("DYNARMIC_SOURCE_MISSING", "approved source checkout is absent")
    snapshot_approval = lock.get("approval_basis") == "user-provided-snapshot-as-is"
    if snapshot_approval:
        if not (source_dir / "CMakeLists.txt").is_file():
            raise SetupError("DYNARMIC_SOURCE_MISSING", "supplied snapshot has no CMakeLists.txt")
        actual = revision
    else:
        actual = _source_revision(
            source_dir,
            str(source.get("revision_attestation_file", "DYNARMIC_SOURCE_REVISION")),
        )
        if actual != revision:
            raise SetupError("DYNARMIC_SOURCE_REVISION_MISMATCH", "source checkout is not the approved revision")
    submodules = source.get("submodules") if isinstance(source, dict) else None
    if snapshot_approval and isinstance(submodules, dict) and submodules.get("status") == "included-as-is":
        actual_submodules = {}
    elif not isinstance(submodules, dict) or submodules.get("status") != "approved":
        raise SetupError("DYNARMIC_SUBMODULES_UNRESOLVED", "submodule revisions are unresolved")
    else:
        expected_submodules = submodules.get("revisions")
        if not isinstance(expected_submodules, dict) or not expected_submodules:
            raise SetupError("DYNARMIC_SUBMODULES_UNRESOLVED", "approved submodule revisions are missing")
        actual_submodules = _submodule_revisions(
            source_dir,
            str(submodules.get("revision_attestation_file", "DYNARMIC_SUBMODULE_REVISIONS.json")),
        )
        if actual_submodules != {str(key): str(value) for key, value in expected_submodules.items()}:
            raise SetupError("DYNARMIC_SUBMODULE_REVISION_MISMATCH", "submodule checkout differs from the approved inventory")
    return {
        "status": "ready",
        "project": "Dynarmic",
        "host_backend": lock.get("host_backend"),
        "guest_frontend": lock.get("guest_frontend"),
        "protocol_schema_version": protocol_version,
        "dependency_mode": dependency_mode,
        "submodule_count": len(actual_submodules),
    }


def _source_revision(source_dir: Path, attestation_name: str) -> str:
    """Read a Git revision or the exact stamp used by source archives."""

    git_dir = source_dir / ".git"
    if git_dir.exists():
        try:
            completed = subprocess.run(
                ["git", "-C", str(source_dir), "rev-parse", "HEAD"],
                text=True,
                capture_output=True,
                check=False,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise SetupError("DYNARMIC_SOURCE_REVISION_UNAVAILABLE", "cannot inspect source revision") from error
        if completed.returncode == 0 and completed.stdout.strip():
            return completed.stdout.strip()
        raise SetupError("DYNARMIC_SOURCE_REVISION_UNAVAILABLE", "Git revision lookup failed")
    stamp = source_dir / attestation_name
    try:
        lines = stamp.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise SetupError("DYNARMIC_SOURCE_REVISION_UNAVAILABLE", "archive revision attestation is absent") from error
    if len(lines) != 1 or not lines[0].strip():
        raise SetupError("DYNARMIC_SOURCE_REVISION_INVALID", "archive revision attestation is malformed")
    return lines[0].strip()


def _submodule_revisions(source_dir: Path, attestation_name: str) -> dict[str, str]:
    """Read exact submodule revisions from Git or an archive manifest."""

    if (source_dir / ".git").exists():
        try:
            completed = subprocess.run(
                ["git", "-C", str(source_dir), "submodule", "status", "--recursive"],
                text=True,
                capture_output=True,
                check=False,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise SetupError("DYNARMIC_SUBMODULE_STATUS_UNAVAILABLE", "cannot inspect submodule revisions") from error
        if completed.returncode != 0:
            raise SetupError("DYNARMIC_SUBMODULE_STATUS_UNAVAILABLE", "submodule status failed")
        actual: dict[str, str] = {}
        for line in completed.stdout.splitlines():
            if len(line) < 42 or line[0] not in " +-U":
                raise SetupError("DYNARMIC_SUBMODULE_STATUS_INVALID", "submodule status is malformed")
            marker, revision, path = line[0], line[1:41], line[42:].strip().split(" ", 1)[0]
            if marker != " " or len(revision) != 40 or not path:
                raise SetupError("DYNARMIC_SUBMODULE_UNINITIALIZED", "submodule is missing or dirty")
            actual[path] = revision
        return actual
    try:
        value = json.loads((source_dir / attestation_name).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise SetupError("DYNARMIC_SUBMODULE_STATUS_UNAVAILABLE", "archive submodule attestation is absent") from error
    if not isinstance(value, dict) or any(not isinstance(path, str) or not isinstance(revision, str) for path, revision in value.items()):
        raise SetupError("DYNARMIC_SUBMODULE_STATUS_INVALID", "archive submodule attestation is malformed")
    if any(not (source_dir / path).is_dir() for path in value):
        raise SetupError("DYNARMIC_SUBMODULE_UNINITIALIZED", "archive submodule directory is absent")
    return {str(path): str(revision) for path, revision in value.items()}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", type=Path, default=Path("native/dynarmic_bridge/dynarmic.lock.json"))
    parser.add_argument("--source-dir", type=Path, required=True)
    parser.add_argument("--protocol-version", type=int, default=1)
    arguments = parser.parse_args(argv)
    try:
        result = validate_setup(arguments.lock, arguments.source_dir, arguments.protocol_version)
    except SetupError as error:
        print(f"status=unavailable reason={error.reason_code}", file=sys.stderr)
        return 2
    print("status=ready project=%s backend=%s frontend=%s protocol=%d" % (
        result["project"], result["host_backend"], result["guest_frontend"], result["protocol_schema_version"]
    ))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
