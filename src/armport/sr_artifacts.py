"""Dashboard artifact views: a pipeline's input and output libraries and APKs.

``pipeline_artifacts`` lists, per product library, the ARMv7 input and every
ARM64 output the current stage runs hold, plus the local APKs and the packaged
APK record (the packaged APK itself stays on the builder). ``elf_summary`` and
``apk_summary`` describe one file for side-by-side comparison.
"""

from __future__ import annotations

import json
import re
import struct
import threading
import zipfile
from pathlib import Path
from typing import Any

from elftools.common.exceptions import ELFError
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import NoteSection, SymbolTableSection

from . import sr_pipeline
from .errors import InputError

# Stage outputs that hold built libraries: (stage, directory inside its run, label).
_LIBRARY_OUTPUTS = (
    ("link-kit", "c5/linux/libraries", "Linux link kit"),
    ("android", "android/libraries", "Android"),
    ("android", "android/named-libraries", "Android, named symbols"),
    ("opt-link-kit", "c5/linux/libraries", "Optimized Linux link kit"),
    ("opt-android", "android/libraries", "Optimized Android"),
    ("opt-android", "android/named-libraries", "Optimized Android, named symbols"),
)
_PACKAGE_STAGES = ("package", "opt-package", "mod-frontend-apk")
_APK_SEARCH_DEPTH = 3
_DIR = re.compile(r"\{dir:([^}]+)\}")
_cache: dict[tuple[str, int, int], dict[str, Any]] = {}
_cache_lock = threading.Lock()


def _pipeline(pipelines_root: Path, pipeline_id: str) -> sr_pipeline.Pipeline:
    directory = pipelines_root / pipeline_id
    if not sr_pipeline._ID.fullmatch(pipeline_id) or not (directory / "pipeline.json").is_file():
        raise KeyError(pipeline_id)
    return sr_pipeline.Pipeline(directory)


def _relative(path: Path, workspace: Path) -> str:
    return str(path.relative_to(workspace)) if path.is_relative_to(workspace) else str(path)


def pipeline_artifacts(pipelines_root: Path, pipeline_id: str) -> dict[str, Any]:
    pipeline = _pipeline(pipelines_root, pipeline_id)
    workspace = pipelines_root.resolve().parent
    state = pipeline.load_state()
    stage_dirs = {stage_id: Path(record["dir"]) for stage_id, record in state["stages"].items()
                  if record.get("dir") and record.get("status") == "passed"}

    def resolve(value: str) -> Path | None:
        missing = [name for name in _DIR.findall(value) if name not in stage_dirs]
        if missing:
            return None
        path = Path(_DIR.sub(lambda match: str(stage_dirs[match.group(1)]), value))
        return (path if path.is_absolute() else pipeline.repo / path).resolve()

    def artifact(label: str, path: Path | None, stage: str | None) -> dict[str, Any]:
        exists = path is not None and path.is_file()
        return {"label": label, "stage": stage, "path": _relative(path, workspace) if path else None,
                "exists": exists, "size": path.stat().st_size if exists else None}

    libraries = []
    for item in pipeline.variables.get("LIBRARIES") or []:
        name = item.get("name")
        if not isinstance(name, str):
            continue
        source = item.get("source")
        entries = [artifact("ARMv7 input", resolve(source) if isinstance(source, str) else None, None)]
        for stage, inner, label in _LIBRARY_OUTPUTS:
            if stage in stage_dirs:
                path = stage_dirs[stage] / inner / name
                if path.is_file():
                    entries.append(artifact(label, path, stage))
        libraries.append({"name": name, "kind": item.get("kind"), "artifacts": entries})

    apks = []
    source_apk = pipeline.variables.get("APK")
    seen: set[Path] = set()
    if isinstance(source_apk, str) and source_apk:
        path = resolve(source_apk)
        if path and path.is_file():  # Some pipelines name a directory of extracted inputs.
            apks.append(artifact("Source APK", path, None))
            seen.add(path)
    project_root = pipeline.runs_root.parent
    for path in sorted(project_root.glob("*/*.apk")) + sorted(project_root.glob("*/*/*.apk")):
        resolved = path.resolve()
        if resolved not in seen and "runs" not in path.relative_to(project_root).parts[:1]:
            apks.append(artifact(f"{path.parent.name}/{path.name}", resolved, None))
            seen.add(resolved)
    packages = []
    for stage in _PACKAGE_STAGES:
        if stage not in stage_dirs:
            continue
        for record_path in sorted(stage_dirs[stage].glob("*/package.json"))[:4]:
            try:
                record = json.loads(record_path.read_text())
            except (OSError, ValueError):
                continue
            packages.append({"stage": stage, "run": stage_dirs[stage].name, "record": {
                key: record.get(key) for key in ("decision", "build_id", "builder_apk", "detail", "installation",
                                                 "libraries", "guest_symbols", "original_apk")}})
    return {"pipeline": pipeline.id, "title": pipeline.definition.get("title", pipeline.id),
            "libraries": libraries, "apks": apks, "packages": packages}


def _artifact_path(pipelines_root: Path, value: str, suffix: str) -> Path:
    """Only files the artifact listing offers can be read."""
    listed = set()
    for directory in sr_pipeline.discover(pipelines_root):
        try:
            document = pipeline_artifacts(pipelines_root, directory.name)
        except (InputError, OSError, ValueError, KeyError):
            continue
        listed.update(item["path"] for library in document["libraries"] for item in library["artifacts"] if item["exists"])
        listed.update(item["path"] for item in document["apks"] if item["exists"])
    if value not in listed or not value.endswith(suffix):
        raise KeyError(value)
    path = Path(value)
    return (path if path.is_absolute() else pipelines_root.resolve().parent / path).resolve()


def _cached(path: Path, build) -> dict[str, Any]:
    stat = path.stat()
    key = (str(path), stat.st_mtime_ns, stat.st_size)
    with _cache_lock:
        if key in _cache:
            return _cache[key]
    value = build(path)
    with _cache_lock:
        if len(_cache) > 64:
            _cache.clear()
        _cache[key] = value
    return value


def elf_summary(pipelines_root: Path, value: str) -> dict[str, Any]:
    path = _artifact_path(pipelines_root, value, ".so")
    return {"path": value, **_cached(path, _elf)}


def _elf(path: Path) -> dict[str, Any]:
    with path.open("rb") as handle:
        try:
            elf = ELFFile(handle)
        except ELFError as error:
            return {"size": path.stat().st_size, "error": f"not an ELF file: {error}"}
        sections = [{"name": section.name, "type": section["sh_type"], "size": section["sh_size"],
                     "alloc": bool(section["sh_flags"] & 0x2)}
                    for section in elf.iter_sections() if section.name]
        needed, soname, build_id = [], None, None
        exports = imports = local_symbols = 0
        for section in elf.iter_sections():
            if isinstance(section, DynamicSection):
                for tag in section.iter_tags():
                    if tag.entry.d_tag == "DT_NEEDED":
                        needed.append(tag.needed)
                    elif tag.entry.d_tag == "DT_SONAME":
                        soname = tag.soname
            elif isinstance(section, NoteSection):
                for note in section.iter_notes():
                    if note["n_type"] == "NT_GNU_BUILD_ID":
                        build_id = note["n_desc"]
            elif isinstance(section, SymbolTableSection):
                if section.name == ".dynsym":
                    for symbol in section.iter_symbols():
                        if not symbol.name:
                            continue
                        if symbol["st_shndx"] == "SHN_UNDEF":
                            imports += 1
                        elif symbol["st_info"]["bind"] in ("STB_GLOBAL", "STB_WEAK"):
                            exports += 1
                elif section.name == ".symtab":
                    local_symbols = section.num_symbols()
        loads = [segment for segment in elf.iter_segments() if segment["p_type"] == "PT_LOAD"]
        return {
            "size": path.stat().st_size,
            "class": elf.elfclass,
            "machine": elf.header["e_machine"],
            "type": elf.header["e_type"],
            "soname": soname,
            "needed": needed,
            "build_id": build_id,
            "exports": exports,
            "imports": imports,
            "symtab_symbols": local_symbols,
            "load_span": max((segment["p_vaddr"] + segment["p_memsz"] for segment in loads), default=0),
            "segments": [{"flags": _segment_flags(segment["p_flags"]), "file_size": segment["p_filesz"],
                          "memory_size": segment["p_memsz"]} for segment in loads],
            "sections": sections,
        }


def _segment_flags(flags: int) -> str:
    return "".join(letter if flags & bit else "-" for letter, bit in (("r", 4), ("w", 2), ("x", 1)))


def apk_summary(pipelines_root: Path, value: str) -> dict[str, Any]:
    path = _artifact_path(pipelines_root, value, ".apk")
    return {"path": value, **_cached(path, _apk)}


def _apk_group(name: str) -> str:
    parts = name.split("/")
    if name.startswith("lib/") and len(parts) >= 3:
        return f"lib/{parts[1]}"
    if parts[0] in ("assets", "res", "META-INF", "kotlin"):
        return parts[0]
    if re.fullmatch(r"classes\d*\.dex", name):
        return "dex"
    return "other"


def _apk(path: Path) -> dict[str, Any]:
    with zipfile.ZipFile(path) as archive:
        entries = [{"name": item.filename, "size": item.file_size, "compressed": item.compress_size,
                    "crc": f"{item.CRC:08x}", "stored": item.compress_type == zipfile.ZIP_STORED}
                   for item in archive.infolist() if not item.is_dir()]
    groups: dict[str, dict[str, int]] = {}
    for entry in entries:
        group = groups.setdefault(_apk_group(entry["name"]), {"files": 0, "size": 0, "compressed": 0})
        group["files"] += 1
        group["size"] += entry["size"]
        group["compressed"] += entry["compressed"]
    return {
        "size": path.stat().st_size,
        "entries": len(entries),
        "groups": dict(sorted(groups.items())),
        "abis": sorted({entry["name"].split("/")[1] for entry in entries if entry["name"].startswith("lib/")
                        and entry["name"].count("/") >= 2}),
        "signature": {"v1": any(re.fullmatch(r"META-INF/[^/]+\.(RSA|DSA|EC)", entry["name"]) for entry in entries),
                      "v2_or_later": _has_signing_block(path)},
        "files": entries,
    }


def _has_signing_block(path: Path) -> bool:
    """APK Signature Scheme v2+ block sits right before the central directory."""
    with path.open("rb") as handle:
        handle.seek(0, 2)
        size = handle.tell()
        handle.seek(max(0, size - 65557))
        tail = handle.read()
        end = tail.rfind(b"PK\x05\x06")
        if end < 0 or end + 20 > len(tail):
            return False
        central = struct.unpack_from("<I", tail, end + 16)[0]
        if central < 24:
            return False
        handle.seek(central - 16)
        return handle.read(16) == b"APK Sig Block 42"
