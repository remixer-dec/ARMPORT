import base64
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
control_spec = importlib.util.spec_from_file_location("sr_reference_control", ROOT / "tools/sr_reference_control.py")
control = importlib.util.module_from_spec(control_spec)
control_spec.loader.exec_module(control)
with patch.dict(sys.modules, {"sr_reference_control": control}):
    spec = importlib.util.spec_from_file_location("sr_game_data_backup", ROOT / "tools/sr_game_data_backup.py")
    backup = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(backup)


class SrGameDataBackupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def archive(self, name="private/save.dat", declared_bytes=3, duplicate=False):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr(name, b"abc")
            if duplicate:
                archive.writestr(name, b"abc")
            archive.writestr("private/empty/", b"")
            archive.writestr("backup-manifest.json", json.dumps({
                "schema": "armport_game_data_backup_v1", "files": 1, "bytes": declared_bytes,
                "roots": [{"label": "private", "state": "present", "excluded": ["cache"]},
                          {"label": "shared_1", "state": "absent", "excluded": []}],
            }))
        return stream.getvalue()

    def client(self, payload, *, lost=False, bad_digest=False, failed=False, bad_cursor=False):
        class Client:
            def __init__(self): self.calls = []; self.id = None; self.lost = lost
            def request(self, method, path, body=None):
                self.calls.append((path, body))
                if path.endswith("begin"):
                    self.id = body["backup_id"]
                    return {"backup_id": self.id, "state": "starting"}
                if path.endswith("status"):
                    return {"backup_id": self.id, "state": "failed" if failed else "complete",
                            "reason_code": "SOURCE_CHANGED", "archive_bytes": len(payload),
                            "archive_sha256": "0" * 64 if bad_digest else hashlib.sha256(payload).hexdigest()}
                if path.endswith("read"):
                    if self.lost:
                        self.lost = False
                        raise control.TransportError("lost response")
                    data = payload[body["offset"]:body["offset"] + min(body["length"], 64)]
                    return {"backup_id": self.id, "offset": body["offset"] + int(bad_cursor),
                            "bytes_base64": base64.b64encode(data).decode(), "count": len(data)}
                return {"state": "closed"}
        return Client()

    def test_complete_archive_is_verified_before_close_and_generic_package_is_preserved(self):
        client = self.client(self.archive())
        report = backup.save_backup(client, "org.example.othergame", self.root / "save", 10000, progress=lambda _: None)
        self.assertEqual(report["decision"], "SAVED_VERIFIED")
        self.assertEqual(report["files"], 1)
        self.assertEqual(report["absent_roots"], ["shared_1"])
        self.assertEqual(report["package"], "org.example.othergame")
        self.assertTrue((self.root / "save/game-data.zip").is_file())
        self.assertTrue(client.calls[-1][0].endswith("close"))

    def test_lost_response_retries_exact_owned_offset_without_duplicate_bytes(self):
        payload = self.archive()
        client = self.client(payload, lost=True)
        backup.save_backup(client, "org.example.othergame", self.root / "save", 10000,
                           sleep=lambda _: None, progress=lambda _: None)
        reads = [body for path, body in client.calls if path.endswith("read")]
        self.assertEqual(reads[0], reads[1])
        self.assertEqual((self.root / "save/game-data.zip").read_bytes(), payload)

    def test_final_identity_failure_retains_prefix_and_never_closes_or_publishes(self):
        client = self.client(self.archive(), bad_digest=True)
        with self.assertRaisesRegex(control.ControlError, "identity mismatch"):
            backup.save_backup(client, "org.example.othergame", self.root / "save", 10000, progress=lambda _: None)
        self.assertTrue((self.root / "save/game-data.zip.part").is_file())
        self.assertFalse((self.root / "save/game-data.zip").exists())
        self.assertFalse(any(path.endswith("close") for path, _ in client.calls))

    def test_failed_source_and_foreign_cursor_never_publish(self):
        for options in ({"failed": True}, {"bad_cursor": True}):
            output = self.root / ("failed" if options.get("failed") else "cursor")
            client = self.client(self.archive(), **options)
            with self.assertRaises(control.ControlError):
                backup.save_backup(client, "org.example.othergame", output, 10000, progress=lambda _: None)
            self.assertFalse((output / "game-data.zip").exists())

    def test_unsafe_scope_wrong_manifest_and_duplicates_are_rejected(self):
        for payload in (self.archive(name="../escape"), self.archive(name="undeclared/save"),
                        self.archive(declared_bytes=4), self.archive(duplicate=True)):
            path = self.root / "case.zip"
            path.write_bytes(payload)
            with self.assertRaises(control.ControlError):
                backup.inspect_archive(path, 10000)

    def test_budget_and_existing_namespace_fail_closed(self):
        client = self.client(self.archive())
        with self.assertRaisesRegex(control.ControlError, "budget"):
            backup.save_backup(client, "org.example.othergame", self.root / "save", 32, progress=lambda _: None)
        with self.assertRaises(FileExistsError):
            backup.save_backup(client, "org.example.othergame", self.root / "save", 10000, progress=lambda _: None)
        self.assertFalse(any(path.endswith("close") for path, _ in client.calls))

    def test_zip_crc_rejects_payload_corruption_even_with_consistent_manifest_lengths(self):
        payload = self.archive().replace(b"abc", b"xyz", 1)
        path = self.root / "corrupt.zip"
        path.write_bytes(payload)
        with self.assertRaisesRegex(control.ControlError, "integrity"):
            backup.inspect_archive(path, 10000)
