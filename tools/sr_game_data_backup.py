#!/usr/bin/env python3
"""Save a same-UID game snapshot through the authenticated ARM32 worker."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
from pathlib import Path, PurePosixPath
import shutil
import time
import uuid
import zipfile

from sr_reference_control import Client, ControlError, TransportError


def inspect_archive(path: Path, limit: int) -> dict:
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        names = [entry.filename for entry in entries]
        if len(names) != len(set(names)) or len(entries) > 1_000_001:
            raise ControlError("backup has duplicate or excessive entries")
        if any(name.startswith("/") or "\\" in name or ".." in PurePosixPath(name).parts for name in names):
            raise ControlError("backup has an unsafe entry path")
        manifest_entry = archive.getinfo("backup-manifest.json")
        if manifest_entry.file_size > 64 * 1024:
            raise ControlError("backup manifest is oversized")
        manifest = json.loads(archive.read(manifest_entry))
        if manifest.get("schema") != "armport_game_data_backup_v1":
            raise ControlError("backup manifest schema is unsupported")
        roots = manifest.get("roots")
        if not isinstance(roots, list) or not roots or len(roots) > 64:
            raise ControlError("backup root inventory is invalid")
        if any(not isinstance(root, dict) or not isinstance(root.get("label"), str) or
               not re.fullmatch(r"[A-Za-z0-9_-]+", root["label"]) for root in roots):
            raise ControlError("backup root labels are invalid")
        labels = [root["label"] for root in roots]
        if len(set(labels)) != len(labels) or any(root.get("state") not in {"present", "absent"} for root in roots):
            raise ControlError("backup root inventory is invalid")
        data = [entry for entry in entries if not entry.is_dir() and entry.filename != "backup-manifest.json"]
        byte_count = sum(entry.file_size for entry in data)
        if (type(manifest.get("files")) is not int or type(manifest.get("bytes")) is not int or
                len(data) != manifest["files"] or byte_count != manifest["bytes"] or byte_count > limit):
            raise ControlError("backup manifest does not match its complete payload")
        if any(name != "backup-manifest.json" and name.split("/")[0] not in labels for name in names):
            raise ControlError("backup entry is outside its declared roots")
        if ({name.split("/")[0] for name in names if name != "backup-manifest.json"} !=
                {root["label"] for root in roots if root["state"] == "present"}):
            raise ControlError("backup root presence does not match its payload")
        if archive.testzip() is not None:
            raise ControlError("backup ZIP payload integrity failed")
    return {"files": len(data), "source_bytes": byte_count,
            "present_roots": sum(root["state"] == "present" for root in roots),
            "absent_roots": [root["label"] for root in roots if root["state"] == "absent"],
            "excluded": {root["label"]: root.get("excluded", []) for root in roots if root.get("excluded")}}


def save_backup(client: Client, package: str, output: Path, limit: int, *, sleep=time.sleep, progress=print) -> dict:
    # Fresh namespace only. Rejected prefix bytes are retained, never overwritten.
    output.mkdir(parents=True, exist_ok=False)
    backup_id = "backup-" + uuid.uuid4().hex
    (output / "plan.json").write_text(json.dumps({"package": package, "backup_id": backup_id,
        "max_archive_bytes": limit, "decision": "PREDECLARED"}, sort_keys=True) + "\n")
    partial = output / "game-data.zip.part"
    client.request("POST", "/v1/sr-data-backup/begin", {"package": package, "backup_id": backup_id})
    next_update = time.monotonic()
    while True:
        status = client.request("GET", "/v1/sr-data-backup/status")
        if status.get("backup_id") != backup_id:
            raise ControlError("backup status belongs to another session")
        if status.get("state") == "failed":
            raise ControlError("backup failed: " + status.get("reason_code", "BACKUP_FAILED"))
        if status.get("state") in {"streaming", "complete"}:
            break
        if status.get("state") not in {"starting", "preparing"}:
            raise ControlError("backup state is invalid")
        if time.monotonic() >= next_update:
            progress("game-data-backup=PENDING phase=" + status["state"])
            next_update = time.monotonic() + 15
        sleep(0.5)
    digest = hashlib.sha256()  # One identity for the transferred immutable archive.
    offset = 0
    with partial.open("xb") as stream:
        while True:
            for attempt in range(3):
                try:
                    response = client.request("POST", "/v1/sr-data-backup/read", {
                        "backup_id": backup_id, "offset": offset, "length": 256 * 1024,
                    })
                    break
                except TransportError:
                    if attempt == 2:
                        raise
                    sleep(0.5)  # Same offset: the helper retains the last chunk for lost replies.
            if response.get("backup_id") != backup_id or response.get("offset") != offset:
                raise ControlError("backup chunk identity or cursor mismatch")
            try:
                data = base64.b64decode(response["bytes_base64"], validate=True)
            except (ValueError, KeyError) as failure:
                raise ControlError("backup chunk encoding is invalid") from failure
            if type(response.get("count")) is not int or response["count"] != len(data) or len(data) > 256 * 1024:
                raise ControlError("backup chunk length is invalid")
            if not data:
                break
            if offset + len(data) > limit:
                raise ControlError("backup exceeds the declared archive budget")
            if shutil.disk_usage(output).free < len(data) + 256 * 1024 * 1024:
                raise ControlError("backup host storage reserve reached; prefix retained")
            stream.write(data)
            digest.update(data)
            offset += len(data)
            if time.monotonic() >= next_update:
                progress(f"game-data-backup=STREAMING saved_mib={offset / 1048576:.1f}")
                next_update = time.monotonic() + 15
        stream.flush()
        os.fsync(stream.fileno())
    status = client.request("GET", "/v1/sr-data-backup/status")
    if (status.get("backup_id") != backup_id or status.get("state") != "complete" or
            status.get("archive_bytes") != offset or status.get("archive_sha256") != digest.hexdigest()):
        raise ControlError("complete backup finalization or archive identity mismatch")
    summary = inspect_archive(partial, limit)
    final = output / "game-data.zip"
    partial.rename(final)
    report = {"schema": "armport_game_data_backup_receipt_v1", "decision": "SAVED_VERIFIED",
        "package": package, "backup_id": backup_id, "archive_bytes": offset,
        "archive_sha256": digest.hexdigest(), **summary}
    (output / "receipt.json").write_text(json.dumps(report, sort_keys=True) + "\n")
    # Only after whole-artifact identity AND independent ZIP/manifest verification.
    client.request("POST", "/v1/sr-data-backup/close", {"backup_id": backup_id})
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", default=os.environ.get("ARMPORT_ENDPOINT", "http://192.168.172.153:49321"))
    parser.add_argument("--token-env", default="ARMPORT_TOKEN")
    parser.add_argument("--package", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--max-gib", type=int, default=8)
    args = parser.parse_args()
    if not 1 <= args.max_gib <= 32:
        parser.error("--max-gib must be in 1..32")
    token = os.environ.get(args.token_env)
    if not token:
        parser.error("worker token environment variable is missing")
    try:
        report = save_backup(Client(args.endpoint, token), args.package, args.output, args.max_gib * 1024**3)
    except (ControlError, OSError, ValueError, zipfile.BadZipFile) as failure:
        print(f"game-data-backup=STOP reason={failure} (no game data cleared; any prefix retained)", flush=True)
        return 1
    print(f"game-data-backup=SAVED_VERIFIED files={report['files']} "
          f"source_mib={report['source_bytes'] / 1048576:.1f} present_roots={report['present_roots']} "
          f"absent_roots={','.join(report['absent_roots']) or 'none'} archive={args.output / 'game-data.zip'}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
