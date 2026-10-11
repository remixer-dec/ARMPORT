import unittest
from ftplib import error_perm
from pathlib import Path
import tempfile
import subprocess
import hashlib
import shlex
import os

from tools.sr_game_data_ftp import (ui_texture_inventory, shared_texture_inventory,
                                  source_texture_dataset_identity, audio_root,
                                  audio_inventory, source_audio_dataset_identity)
from tools.sr_game_data_device import read_manifest, generate_batches, generate_publication


class UiTextureDataTests(unittest.TestCase):
    def test_audio_scope_includes_languages_and_stock_modules_only(self):
        for path, root in (("main/Sounds/languages/ru/voice.ogg", "main/Sounds"),
                           ("main/music/song.ogg", "main/music"),
                           ("patch/Modules/Native/Sounds/.nomedia", "patch/Modules/Native/Sounds"),
                           ("main/Modules/N_ative/Music/song.ogg", "main/Modules/N_ative/Music")):
            self.assertEqual(audio_root(path), root)
        for path in ("patch/Modules/Other/Sounds/x.ogg", "patch/Modules/Native/Other/Sounds/x.ogg",
                     "main/Sounds/../escape.ogg", "main//Sounds/x.ogg", "/main/Sounds/x.ogg"):
            with self.assertRaises(ValueError):
                audio_root(path)
        visited = []
        class Ftp:
            def mlsd(self, path):
                visited.append(path)
                entries = {"main": [("Sounds", {"type": "dir"})],
                           "main/Sounds": [("a.ogg", {"type": "file", "size": "3"})],
                           "patch": [("Modules", {"type": "dir"})],
                           "patch/Modules": [("Other", {"type": "dir"}), ("Native", {"type": "dir"})],
                           "patch/Modules/Native": [("Music", {"type": "dir"})],
                           "patch/Modules/Native/Music": [("b.ogg", {"type": "file", "size": "3"})]}
                return entries[path]
            def retrbinary(self, command, receive, blocksize):
                receive(b"abc")
        ftp = Ftp(); rows = audio_inventory(ftp)
        self.assertEqual([r[0] for r in rows], ["main/Sounds/a.ogg", "patch/Modules/Native/Music/b.ogg"])
        self.assertNotIn("patch/Modules/Other", visited)
        expected = hashlib.sha256(b"armport-audio-dataset-v1\0main/Sounds/a.ogg\0" +
            b"3\0abcpatch/Modules/Native/Music/b.ogg\0" + b"3\0abc").hexdigest()
        self.assertEqual(source_audio_dataset_identity(ftp, rows), expected)
        class Short(Ftp):
            def retrbinary(self, command, receive, blocksize): receive(b"ab")
        with self.assertRaisesRegex(ValueError, "size changed"):
            source_audio_dataset_identity(Short(), rows)

    def test_audio_manifest_rejects_third_party_and_duplicate_paths(self):
        with tempfile.TemporaryDirectory() as temporary:
            p = Path(temporary) / "inventory.tsv"
            for names in (["patch/Modules/Native/Sounds/.nomedia"],
                          ["patch/Modules/Other/Sounds/x.ogg"],
                          ["main/Sounds/a.ogg", "main/Sounds/a.ogg"]):
                p.write_text("path\tbytes\tmodified\tcategory\n" + "".join(
                    f"{n}\t0\tfixed\taudio\n" for n in names))
                if len(names) == 1 and "Native" in names[0]:
                    self.assertEqual(len(read_manifest(p, "audio")), 1)
                else:
                    with self.assertRaises(ValueError): read_manifest(p, "audio")

    def test_audio_publication_rejects_same_size_corruption_then_renames_allowed_roots(self):
        rows = [{"path": "main/Sounds/languages/ru/a.ogg", "bytes": "3"},
                {"path": "patch/Modules/Native/Music/b.ogg", "bytes": "3"}]
        identity = hashlib.sha256(b"armport-audio-dataset-v1\0main/Sounds/languages/ru/a.ogg\0" +
            b"3\0abcpatch/Modules/Native/Music/b.ogg\0" + b"3\0def").hexdigest()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); stage = root / "stage"; media = root / "media"
            media.mkdir(); unrelated = media / "patch/Modules/Other/Sounds/keep.ogg"
            unrelated.parent.mkdir(parents=True); unrelated.write_bytes(b"keep")
            for row, data in zip(rows, (b"abd", b"def")):
                p = stage / row["path"]; p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(data)
            script = generate_publication(rows, "/data/local/tmp/audio-stage", identity, "audio")
            script = script.replace("stage=/data/local/tmp/audio-stage", "stage=" + shlex.quote(str(stage)))
            script = script.replace("media=/data/media/0/mnb", "media=" + shlex.quote(str(media)))
            binaries = root / "bin"; binaries.mkdir()
            for name in ("chown", "restorecon"):
                p = binaries / name; p.write_text("#!/bin/sh\nexit 0\n"); p.chmod(0o755)
            env = dict(os.environ, PATH=str(binaries) + os.pathsep + os.environ["PATH"])
            bad = subprocess.run(["bash"], input=script, text=True, capture_output=True, env=env)
            self.assertNotEqual(bad.returncode, 0); self.assertFalse((stage / "published.txt").exists())
            self.assertTrue((stage / rows[0]["path"]).exists()); self.assertEqual(unrelated.read_bytes(), b"keep")
            (stage / rows[0]["path"]).write_bytes(b"abc")
            good = subprocess.run(["bash"], input=script, text=True, capture_output=True, env=env)
            self.assertEqual(good.returncode, 0, good.stderr)
            for row, data in zip(rows, (b"abc", b"def")):
                self.assertEqual((media / row["path"]).read_bytes(), data)
                self.assertFalse((stage / row["path"]).exists())
            self.assertEqual(unrelated.read_bytes(), b"keep")

    def test_shared_ui_subset_never_visits_modules_or_bulk_texture_trees(self):
        visited = []

        class Ftp:
            def mlsd(self, path):
                visited.append(path)
                if path == "patch/Textures":
                    raise error_perm("550 absent")
                return [("font.dds", {"type": "file", "size": "100"}),
                        ("cursor.dds", {"type": "file", "size": "5"}),
                        ("large_actor.dds", {"type": "file", "size": "99999999"}),
                        ("../font.dds", {"type": "file", "size": "1"}),
                        ("Modules", {"type": "dir"}),
                        ("Native", {"type": "dir"})]

        rows = ui_texture_inventory(Ftp())
        self.assertEqual(visited, ["main/Textures", "patch/Textures"])
        self.assertEqual({r[0] for r in rows}, {"main/Textures/font.dds", "main/Textures/cursor.dds"})
        self.assertEqual(sum(r[1] for r in rows), 105)

    def test_missing_font_fails_before_transfer(self):
        class Ftp:
            def mlsd(self, path):
                return [("cursor.dds", {"type": "file", "size": "5"})]

        with self.assertRaisesRegex(ValueError, "font.dds"):
            ui_texture_inventory(Ftp())

    def test_transport_failure_is_not_treated_as_absent_optional_root(self):
        class Ftp:
            def mlsd(self, path):
                raise TimeoutError("transport stopped")

        with self.assertRaises(TimeoutError):
            ui_texture_inventory(Ftp())

    def test_shared_dataset_never_descends_and_frames_names_sizes_and_bytes(self):
        visited = []
        class Ftp:
            files = {"a.dds": b"abc", "b.tga": b"def"}
            def mlsd(self, path):
                visited.append(path)
                if path == "patch/Textures":
                    raise error_perm("550 absent")
                return [(n, {"type": "file", "size": str(len(data)), "modify": "fixed"})
                        for n, data in self.files.items()] + [
                            ("Modules", {"type": "dir"}), ("script.txt", {"type": "file", "size": "9"})]
            def retrbinary(self, command, receive, blocksize):
                receive(self.files[command.rsplit("/", 1)[1]])
        ftp = Ftp()
        rows = shared_texture_inventory(ftp)
        initial = source_texture_dataset_identity(ftp, rows, progress=lambda _: None)
        self.assertEqual({r[0] for r in rows}, {"main/Textures/a.dds", "main/Textures/b.tga"})
        self.assertEqual(set(visited), {"main/Textures", "patch/Textures"})
        ftp.files = {"a.dds": b"abd", "b.tga": b"def"}
        self.assertNotEqual(initial, source_texture_dataset_identity(ftp, rows, progress=lambda _: None))
        ftp.files = {"c.dds": b"abd", "b.tga": b"def"}
        changed = shared_texture_inventory(ftp)
        self.assertNotEqual(initial, source_texture_dataset_identity(ftp, changed, progress=lambda _: None))

    def test_shared_dataset_rejects_unsafe_names_and_changed_source(self):
        class Ftp:
            def mlsd(self, path):
                if path == "patch/Textures":
                    raise error_perm("550 absent")
                return [("../a.dds", {"type": "file", "size": "3"})]
        with self.assertRaisesRegex(ValueError, "Unsafe"):
            shared_texture_inventory(Ftp())
        rows = [("main/Textures/a.dds", 3, "fixed", "shared_textures")]
        class Short(Ftp):
            def retrbinary(self, command, receive, blocksize): receive(b"ab")
        with self.assertRaisesRegex(ValueError, "size changed"):
            source_texture_dataset_identity(Short(), rows)
        class Changed(Ftp):
            def retrbinary(self, command, receive, blocksize): receive(b"abc")
            def mlsd(self, path):
                if path == "patch/Textures": raise error_perm("550 absent")
                return [("a.dds", {"type": "file", "size": "3", "modify": "changed"})]
        with self.assertRaisesRegex(ValueError, "inventory changed"):
            source_texture_dataset_identity(Changed(), rows)

    def test_device_manifest_rejects_module_paths_duplicates_and_traversal(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "inventory.tsv"
            def write(names):
                path.write_text("path\tbytes\tmodified\tcategory\n" + "".join(
                    f"{name}\t3\tfixed\tshared_textures\n" for name in names))
            write(["main/Textures/a.dds"])
            self.assertEqual(len(read_manifest(path)), 1)
            for names in (["patch/Modules/Other/a.dds"], ["main/Textures/../a.dds"],
                          ["main//Textures/a.dds"], ["main/Textures/a.dds"] * 2):
                write(names)
                with self.assertRaisesRegex(ValueError, "Unsafe"):
                    read_manifest(path)

    def test_device_batches_quote_and_stage_only_after_size_check(self):
        rows = [{"path": "main/Textures/a ' b.dds", "bytes": "3"}]
        name, script = next(generate_batches(rows, "192.168.84.3", 2121,
                                            "/data/local/tmp/frozen-stage", batch_size=1))
        self.assertIn("a%20%27%20b.dds", script)
        self.assertLess(script.index("stat -c"), script.index('mv "$file.ftp-partial"'))
        self.assertIn("test ! -e", script)
        self.assertNotIn("/sdcard", script)
        subprocess.run(["bash", "-n"], input=script, text=True, check=True)
        for stage in ("/sdcard/mnb", "/data/local/tmp", "/data/local/tmp/../escape"):
            with self.assertRaises(ValueError):
                list(generate_batches(rows, "192.168.84.3", 2121, stage))

    def test_publication_requires_source_identity_and_verifies_before_swapping(self):
        rows = [{"path": "main/Textures/a.dds", "bytes": "3"}]
        with self.assertRaises(ValueError):
            generate_publication(rows, "/data/local/tmp/frozen-stage", "")
        identity = hashlib.sha256(b"armport-shared-texture-dataset-v1\0main/Textures/a.dds\0" +
                                  b"3\0abc").hexdigest()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stage = root / "frozen-stage"
            texture = stage / "main/Textures/a.dds"
            texture.parent.mkdir(parents=True)
            texture.write_bytes(b"abd")  # Same size, wrong transferred content.
            destination = root / "data"
            old = destination / "main/Textures/original.dds"
            old.parent.mkdir(parents=True)
            old.write_bytes(b"original")
            script = generate_publication(rows, "/data/local/tmp/frozen-stage", identity)
            script = script.replace("stage=/data/local/tmp/frozen-stage", "stage=" + shlex.quote(str(stage)))
            script = script.replace("media=/data/media/0/mnb", "media=" + shlex.quote(str(destination)))
            binaries = root / "bin"
            binaries.mkdir()
            df = binaries / "df"
            df.write_text("#!/bin/sh\necho 'fixture 20000000 0 12000000 0% fixture'\n")
            df.chmod(0o755)
            for name in ("chown", "restorecon"):
                mock = binaries / name
                mock.write_text("#!/bin/sh\nexit 0\n")
                mock.chmod(0o755)
            env = dict(os.environ, PATH=str(binaries) + os.pathsep + os.environ["PATH"])
            bad = subprocess.run(["bash"], input=script, text=True, capture_output=True, env=env)
            self.assertNotEqual(bad.returncode, 0)
            self.assertEqual(old.read_bytes(), b"original")
            self.assertFalse((stage / "published.txt").exists())
            texture.write_bytes(b"abc")
            good = subprocess.run(["bash"], input=script, text=True, capture_output=True, env=env)
            self.assertEqual(good.returncode, 0, good.stderr)
            self.assertEqual((destination / "main/Textures/a.dds").read_bytes(), b"abc")
            backup = destination / "main/.Textures-before-frozen-stage/original.dds"
            self.assertEqual(backup.read_bytes(), b"original")
            self.assertFalse(texture.exists())  # Rename consumes staging, no full copy.
            repeated = subprocess.run(["bash"], input=script, text=True, capture_output=True, env=env)
            self.assertNotEqual(repeated.returncode, 0)
            self.assertEqual(backup.read_bytes(), b"original")
