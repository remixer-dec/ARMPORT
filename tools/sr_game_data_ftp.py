#!/usr/bin/env python3
"""Stage unpacked FTP data with an explicit module allowlist.

The core phase leaves shared meshes and audio for a later transfer. It provides
the scripts, scenes, language files and shaders needed for startup diagnosis.
Texture phases visit only shared roots; core phases omit all textures. No FTP
path outside main/patch is visited, and excluded modules are never listed.
"""
import argparse
import csv
from collections import Counter
from ftplib import FTP
import hashlib
from pathlib import Path, PurePosixPath


ALLOWED_MODULES = frozenset(("Native", "N_ative"))
TEXTURE_SUFFIXES = frozenset((".dds", ".ktx", ".pvr", ".tga", ".png", ".jpg", ".jpeg", ".bmp"))
# Small shared UI input for interactive compatibility stages, not a bulk texture
# transfer. No module directory is visited by this phase.
UI_TEXTURE_FILES = frozenset(("font.dds", "ui_gadgets.dds", "cursor.dds", "main_menu_nord.dds",
                              "interface.dds", "user_interface_b.dds", "ui_quick_battle.dds", "ui_options.dds",
                              "cb_ui_main.dds", "cb_ui_maps_a.dds", "cb_ui_comp.dds"))


def shared_texture_inventory(ftp):
    """Inventory only shared texture roots; never descend into module trees."""
    rows = []
    from ftplib import error_perm
    for root in ("main/Textures", "patch/Textures"):
        try:
            entries = sorted(ftp.mlsd(root))
        except error_perm as error:
            if str(error).startswith("550"):
                continue
            raise
        for name, facts in entries:
            if facts.get("type") != "file":
                continue
            if not name or name in (".", "..") or any(c in name for c in "/\\\r\n\t\0"):
                raise ValueError("Unsafe shared texture name")
            if PurePosixPath(name).suffix.lower() not in TEXTURE_SUFFIXES:
                continue
            size = int(facts["size"])
            if size <= 0:
                raise ValueError("Empty shared texture input")
            rows.append((f"{root}/{name}", size, facts.get("modify", ""), "shared_textures"))
    if not rows:
        raise ValueError("Shared texture dataset is absent")
    return sorted(rows)


def source_texture_dataset_identity(ftp, rows, progress=print):
    """One transfer-boundary identity for the complete, ordered dataset.

    Paths and lengths frame bytes unambiguously. No per-file identities are
    created; the manifest is checked again after reading the source dataset.
    """
    digest = hashlib.sha256(b"armport-shared-texture-dataset-v1\0")
    total = 0
    for index, (path, size, modified, group) in enumerate(rows, 1):
        digest.update(f"{path}\0{size}\0".encode("utf-8"))
        count = 0
        def receive(data):
            nonlocal count
            count += len(data)
            if count > size:
                raise ValueError("Source texture grew during verification")
            digest.update(data)
        ftp.retrbinary("RETR " + path, receive, blocksize=262144)
        if count != size:
            raise ValueError("Source texture size changed during verification")
        total += count
        if index % 100 == 0:
            progress(f"source_dataset files={index}/{len(rows)} mib={total / 1048576:.1f}")
    if shared_texture_inventory(ftp) != rows:
        raise ValueError("Source texture inventory changed during verification")
    return digest.hexdigest()


def ui_texture_inventory(ftp):
    rows = []
    for root in ("main/Textures", "patch/Textures"):
        try:
            entries = sorted(ftp.mlsd(root))
        except Exception as error:
            # FTP 550 means this optional shared root is absent. Transport and
            # authentication failures still stop; never silently drop them.
            from ftplib import error_perm
            if isinstance(error, error_perm) and str(error).startswith("550"):
                continue
            raise
        for name, facts in entries:
            if name in UI_TEXTURE_FILES and facts.get("type") == "file":
                rows.append((f"{root}/{name}", int(facts["size"]), facts.get("modify", ""), "ui_textures"))
    if not any(Path(r[0]).name == "font.dds" for r in rows):
        raise ValueError("Required shared font.dds is absent")
    return rows


def category(path):
    parts = PurePosixPath(path).parts
    if "CommonRes" in parts:
        return "shared_resources"
    if any(p.lower() in ("music", "sounds") for p in parts):
        return "audio"
    return "core"


def audio_root(path):
    """Allow shared audio and the declared stock modules, including subfolders."""
    parts = PurePosixPath(path).parts
    if (path != "/".join(parts) or any(c in path for c in "\\\r\n\t\0")
            or any(p in (".", "..") for p in parts) or not parts
            or parts[0] not in ("main", "patch")):
        raise ValueError("Unsafe audio manifest path")
    if len(parts) >= 3 and parts[1].lower() in ("sounds", "music"):
        return "/".join(parts[:2])
    if (len(parts) >= 5 and parts[1] == "Modules" and parts[2] in ALLOWED_MODULES
            and parts[3].lower() in ("sounds", "music")):
        return "/".join(parts[:4])
    raise ValueError("Audio path is outside shared/stock-module roots")


def audio_inventory(ftp):
    files, _, _ = inventory(ftp)
    rows = [r for r in files if r[3] == "audio"]
    if not rows:
        raise ValueError("Audio dataset is absent")
    for path, size, _, _ in rows:
        audio_root(path)
        if size < 0:
            raise ValueError("Invalid audio input size")
    return rows


def source_audio_dataset_identity(ftp, rows, progress=print):
    """Stream one immutable audio transfer boundary without a local asset copy."""
    digest = hashlib.sha256(b"armport-audio-dataset-v1\0")
    total = 0
    for index, (path, size, _, group) in enumerate(rows, 1):
        audio_root(path)
        if group != "audio" or size < 0:
            raise ValueError("Invalid audio dataset row")
        digest.update(f"{path}\0{size}\0".encode("utf-8"))
        count = 0
        def receive(data):
            nonlocal count
            count += len(data)
            if count > size:
                raise ValueError("Source audio grew during verification")
            digest.update(data)
        ftp.retrbinary("RETR " + path, receive, blocksize=262144)
        if count != size:
            raise ValueError("Source audio size changed during verification")
        total += count
        if index % 50 == 0:
            progress(f"source_audio files={index}/{len(rows)} mib={total / 1048576:.1f}")
    if audio_inventory(ftp) != rows:
        raise ValueError("Source audio inventory changed during verification")
    return digest.hexdigest()


def inventory(ftp):
    files, skipped, found = [], Counter(), set()
    pending = ["main", "patch"]
    visited = 0
    while pending:
        directory = pending.pop()
        visited += 1
        if visited > 10000:
            raise ValueError("FTP directory limit exceeded")
        for name, facts in sorted(ftp.mlsd(directory)):
            if facts.get("type") in ("cdir", "pdir"):
                continue
            if not name or name in (".", "..") or any(c in name for c in "/\\\r\n\t"):
                raise ValueError("Unsafe FTP name")
            path = f"{directory}/{name}"
            if PurePosixPath(directory).name.lower() == "modules":
                if name not in ALLOWED_MODULES or facts.get("type") != "dir":
                    skipped["other_module_entries"] += 1
                    continue
                found.add(name)
            if name.lower() == "textures" or PurePosixPath(name).suffix.lower() in TEXTURE_SUFFIXES:
                skipped["texture_entries"] += 1
                continue
            kind = facts.get("type")
            if kind == "dir":
                pending.append(path)
            elif kind == "file":
                files.append((path, int(facts["size"]), facts.get("modify", ""), category(path)))
            else:
                raise ValueError("Unsupported FTP entry type")
    return sorted(files), skipped, sorted(ALLOWED_MODULES - found)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=2121)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--phase", choices=("inventory", "core", "shared_resources", "audio", "all", "ui_textures", "shared_textures"), default="inventory")
    parser.add_argument("--inventory-only", action="store_true", help="write a manifest without local data copies")
    parser.add_argument("--source-identity", action="store_true", help="stream and bind the complete shared texture dataset")
    args = parser.parse_args()
    if args.source_identity and (args.phase not in ("shared_textures", "audio") or not args.inventory_only):
        parser.error("--source-identity requires --phase shared_textures/audio --inventory-only")
    args.output.mkdir(parents=True, exist_ok=True)
    with FTP() as ftp:
        ftp.connect(args.host, args.port, timeout=30)
        ftp.login()
        if args.phase == "shared_textures":
            files, skipped, missing = shared_texture_inventory(ftp), Counter(), []
        elif args.phase == "audio":
            files, skipped, missing = audio_inventory(ftp), Counter(), []
        elif args.phase == "ui_textures":
            files, skipped, missing = ui_texture_inventory(ftp), Counter(), []
        else:
            files, skipped, missing = inventory(ftp)
        with (args.output / "inventory.tsv").open("w", newline="") as handle:
            writer = csv.writer(handle, delimiter="\t")
            writer.writerow(("path", "bytes", "modified", "category"))
            writer.writerows(files)
        for group in ((args.phase,) if args.phase in ("ui_textures", "shared_textures") else ("core", "shared_resources", "audio")):
            rows = [row for row in files if row[3] == group]
            print(f"data_group={group} files={len(rows)} bytes={sum(r[1] for r in rows)}", flush=True)
        if args.phase in ("ui_textures", "shared_textures"):
            policy = "EXPLICIT_SHARED_UI_ALLOWLIST" if args.phase == "ui_textures" else "SHARED_TEXTURE_ROOTS_ONLY"
            print(f"module_directories_visited=0 textures={policy}", flush=True)
        else:
            print(f"missing_modules={','.join(missing) or 'none'} excluded_module_entries={skipped['other_module_entries']} texture_entries_omitted={skipped['texture_entries']}", flush=True)
        if args.source_identity:
            identity_function = source_audio_dataset_identity if args.phase == "audio" else source_texture_dataset_identity
            identity = identity_function(ftp, files,
                progress=lambda message: print(message, flush=True))
            (args.output / "source-dataset-identity.txt").write_text(identity + "\n")
            print(f"source_dataset=VERIFIED files={len(files)} bytes={sum(r[1] for r in files)}", flush=True)
        if args.phase == "inventory" or args.inventory_only:
            return
        selected = [r for r in files if args.phase == "all" or r[3] == args.phase]
        copied, total = 0, 0
        for path, size, modified, group in selected:
            target = args.output / "data" / path
            # Do not reuse size-only matches: each invocation receives fresh bytes.
            target.parent.mkdir(parents=True, exist_ok=True)
            partial = target.with_name(target.name + ".ftp-partial")
            with partial.open("wb") as handle:
                ftp.retrbinary("RETR " + path, handle.write, blocksize=262144)
            if partial.stat().st_size != size:
                raise ValueError("FTP file size changed during transfer")
            partial.replace(target)
            copied += 1
            total += size
            if copied % 100 == 0:
                print(f"data_transfer files={copied}/{len(selected)} bytes={total}", flush=True)
        texture_policy = "EXPLICIT_SHARED_UI_ALLOWLIST" if args.phase == "ui_textures" else "OMITTED"
        print(f"data_transfer=PASS phase={args.phase} files={copied} bytes={total} textures={texture_policy}", flush=True)


if __name__ == "__main__":
    main()
