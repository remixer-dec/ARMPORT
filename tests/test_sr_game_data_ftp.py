import unittest
from ftplib import error_perm
from pathlib import Path
import tempfile
import subprocess
import hashlib
import shlex
import os

from tools.sr_game_data_ftp import (ui_texture_inventory, shared_texture_inventory,
                                  source_texture_dataset_identity)
from tools.sr_game_data_device import read_manifest, generate_batches, generate_publication


class UiTextureDataTests(unittest.TestCase):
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
