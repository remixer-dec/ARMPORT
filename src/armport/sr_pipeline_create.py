"""Propose and create an SR product pipeline from an APK (dashboard "New pipeline").

``inspect_apk`` reads the APK's ARMv7 libraries and proposes the product
profile and pipeline variables of the shared ``sr-product`` graph;
``create_pipeline`` validates an edited proposal and writes the project inputs,
the product profile and ``pipelines/<id>/pipeline.json``. Nothing that already
exists is overwritten.
"""

from __future__ import annotations

import io
import json
import re
import zipfile
from pathlib import Path
from typing import Any

from elftools.common.exceptions import ELFError
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile

from . import sr_pipeline
from .errors import InputError
from .io import write_json
from .sr_contract import get_sr_contract
from .sr_guest_optimizations import OPTION_PROPERTIES
from .sr_product import GL_UPLOAD_SYMBOLS, product_image_ranges, validate_product_profile

GRAPH = "sr-product"
ABI_DIRECTORY = "lib/armeabi-v7a/"
SUPPORT = {"key": "support", "kind": "support", "name": "libsr_guest_support.so",
           "image_name": "sr_guest_support",
           "source": "{dir:support-build}/support/build-1/libsr_guest_support.so"}
_SUPPORT_RESERVATION = 16 * 1024 * 1024
_IMAGE_ALIGNMENT = 1024 * 1024
# The NDK system libraries a translated library may link against. libc is implicit.
ANDROID_SYSTEM_LIBRARIES = frozenset({
    "m", "dl", "log", "android", "EGL", "GLESv1_CM", "GLESv2", "GLESv3", "OpenSLES",
    "z", "jnigraphics", "mediandk", "vulkan", "aaudio", "camera2ndk", "OpenMAXAL",
})
# Android's libstdc++.so only has new/delete; a GNU C++ runtime user needs a guest copy.
_CXX_RUNTIMES = {"libstdc++.so", "libgnustl_shared.so", "libc++_shared.so"}
_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


def _graph() -> dict[str, Any]:
    return json.loads((Path(sr_pipeline.__file__).with_name("sr_pipeline_graphs") / f"{GRAPH}.json").read_text())


def options(pipelines_root: Path, uploads: Path | None = None) -> dict[str, Any]:
    """Choices the page offers: APKs in the workspace, optimizations, optional groups.

    ``uploads`` is the dashboard's input directory, where uploaded APKs land.
    """

    workspace = pipelines_root.resolve().parent
    found = [path for pattern in ("projects/*/inputs/*.apk", "projects/*/inputs/**/*.apk")
             for path in workspace.glob(pattern)]
    if uploads is not None and uploads.is_dir():
        found += uploads.glob("*.apk")
    apks = [_relative(path.resolve(), workspace) for path in found if path.is_file()]
    graph = _graph()
    groups: dict[str, list[str]] = {}
    for stage in graph["stages"]:
        if stage.get("optional_group"):
            groups.setdefault(stage["optional_group"], []).append(stage["id"])
    endpoints = []
    for directory in sr_pipeline.discover(pipelines_root):
        try:
            definition = json.loads((directory / "pipeline.json").read_text())
        except (OSError, ValueError):
            continue
        endpoint = (definition.get("vars") or {}).get("ENDPOINT")
        if isinstance(endpoint, str) and endpoint:
            endpoints.append(((directory / "pipeline.json").stat().st_mtime, endpoint))
    return {
        "workspace": workspace.name,
        "apks": sorted(set(apks)),
        "optimizations": [
            {"name": name, "goal": item.goal, "mods": item.mods, "arch": item.arch,
             "disclaimer": item.disclaimer, "hold": item.hold, "requires": sorted(item.requires),
             "default": name in graph["vars"]["GUEST_OPTIMIZATIONS"]}
            for name, item in OPTION_PROPERTIES.items()
        ],
        "groups": [{"name": name, "stages": stages, "enabled": name not in graph.get("disabled_groups", [])}
                   for name, stages in sorted(groups.items())],
        "endpoint": max(endpoints)[1] if endpoints else "",
        "pipelines": [directory.name for directory in sr_pipeline.discover(pipelines_root)],
    }


def _resolve_apk(pipelines_root: Path, value: str) -> Path:
    workspace = pipelines_root.resolve().parent
    path = Path(value).expanduser()
    path = (path if path.is_absolute() else workspace / path).resolve()
    if path.suffix.lower() != ".apk" or not path.is_file():
        raise InputError(f"SR_NEW_PIPELINE: not an APK file: {value}")
    return path


def _library_facts(name: str, data: bytes) -> dict[str, Any]:
    try:
        elf = ELFFile(io.BytesIO(data))
    except ELFError as error:
        return {"name": name, "size": len(data), "error": f"not an ELF file: {error}"}
    if elf.header["e_machine"] != "EM_ARM" or elf.elfclass != 32:
        return {"name": name, "size": len(data), "error": "not a 32-bit ARM library"}
    needed: list[str] = []
    soname = None
    for section in elf.iter_sections():
        if isinstance(section, DynamicSection):
            for tag in section.iter_tags():
                if tag.entry.d_tag == "DT_NEEDED":
                    needed.append(tag.needed)
                elif tag.entry.d_tag == "DT_SONAME":
                    soname = tag.soname
    imports: set[str] = set()
    symbols = elf.get_section_by_name(".dynsym")
    if symbols is not None:
        imports = {symbol.name for symbol in symbols.iter_symbols()
                   if symbol["st_shndx"] == "SHN_UNDEF" and symbol.name}
    loads = [segment for segment in elf.iter_segments() if segment["p_type"] == "PT_LOAD"]
    span = max((segment["p_vaddr"] + segment["p_memsz"] for segment in loads), default=0)
    return {"name": name, "size": len(data), "soname": soname, "needed": needed, "span": span,
            "gl_uploads": [symbol for symbol in GL_UPLOAD_SYMBOLS if symbol in imports]}


def _tag(name: str, taken: set[str]) -> str:
    stem = re.sub(r"^lib", "", name.removesuffix(".so")).lower()
    tag = re.sub(r"[^a-z0-9_]", "_", stem) or "lib"
    tag = tag if re.match(r"[a-z_]", tag) else f"l{tag}"
    candidate, index = tag, 2
    while candidate in taken or candidate == SUPPORT["key"]:
        candidate, index = f"{tag}{index}", index + 1
    taken.add(candidate)
    return candidate


def inspect_apk(pipelines_root: Path, value: str) -> dict[str, Any]:
    """The APK's ARMv7 libraries and a proposed configuration for all of them."""

    apk = _resolve_apk(pipelines_root, value)
    with zipfile.ZipFile(apk) as archive:
        entries = sorted(item.filename for item in archive.infolist()
                         if item.filename.startswith(ABI_DIRECTORY) and item.filename.endswith(".so")
                         and "/" not in item.filename[len(ABI_DIRECTORY):])
        libraries = [_library_facts(entry[len(ABI_DIRECTORY):], archive.read(entry)) for entry in entries]
        other_abis = sorted({item.filename.split("/")[1] for item in archive.infolist()
                             if item.filename.startswith("lib/") and item.filename.count("/") >= 2}
                            - {"armeabi-v7a"})
    if not libraries:
        raise InputError("SR_NEW_PIPELINE: the APK has no lib/armeabi-v7a libraries")
    workspace = pipelines_root.resolve().parent
    project = re.sub(r"[^a-z0-9-]+", "-", apk.parent.parent.name.lower() if apk.parent.name == "inputs"
                     else apk.stem.lower()).strip("-") or "project"
    usable = [item["name"] for item in libraries if "error" not in item]
    return {
        "apk": str(apk.relative_to(workspace)) if apk.is_relative_to(workspace) else str(apk),
        "other_abis": other_abis,
        "libraries": libraries,
        "proposal": propose(libraries, usable, project=project),
    }


def propose(libraries: list[dict[str, Any]], selected: list[str], *, project: str) -> dict[str, Any]:
    """Profile and variables for ``selected``; the page re-proposes on every selection change."""

    facts = {item["name"]: item for item in libraries}
    chosen = [name for name in selected if name in facts and "error" not in facts[name]]
    taken: set[str] = set()
    records = []
    for name in chosen:
        item = facts[name]
        records.append({
            "name": name,
            "tag": _tag(name, taken),
            "dependencies": [needed for needed in item["needed"] if needed in chosen and needed != name],
            "android_libraries": [
                stem for needed in item["needed"]
                if needed not in chosen and (stem := re.sub(r"^lib", "", needed.removesuffix(".so"))) in ANDROID_SYSTEM_LIBRARIES
            ],
            "gl_uploads": item["gl_uploads"],
        })
    warnings = []
    for name in chosen:
        unknown = [needed for needed in facts[name]["needed"]
                   if needed not in chosen and needed != "libc.so"
                   and re.sub(r"^lib", "", needed.removesuffix(".so")) not in ANDROID_SYSTEM_LIBRARIES]
        for needed in unknown:
            if needed in _CXX_RUNTIMES and needed not in facts:
                warnings.append(f"{name} needs {needed}: Android's copy is not a full C++ runtime, so the "
                                "pipeline needs a guest C++ runtime library (as dmtest's guest-cxx stage builds).")
                continue
            where = "ships in this APK but is not selected" if needed in facts else "is not an Android system library"
            warnings.append(f"{name} needs {needed}, which {where}.")
    # The runtime owner is the library every other one links against.
    runtime = next((name for name in chosen
                    if all(name == other or name in record["dependencies"]
                           for other, record in zip(chosen, records))), chosen[0] if chosen else "")
    depended = {dep for record in records for dep in record["dependencies"]}
    top = [name for name in chosen if name not in depended]
    region = next(item for item in get_sr_contract()["window"]["regions"] if item["name"] == "guest_images")
    base = region["start"]
    for record in records:
        record["guest_base"] = base
        base = -(-(base + max(facts[record["name"]]["span"], 1)) // _IMAGE_ALIGNMENT) * _IMAGE_ALIGNMENT
    support_base = -(-base // (16 * _IMAGE_ALIGNMENT)) * (16 * _IMAGE_ALIGNMENT)
    if support_base + _SUPPORT_RESERVATION > region["end"]:
        warnings.append("The selected libraries do not fit the 128 MiB guest-image region.")
    return {
        "project": project,
        "pipeline": f"{project}-sr",
        "title": f"{project} {' + '.join(chosen)} SR",
        "libraries": records,
        "runtime_owner": runtime,
        "lookup_owners": [],
        "mod_support": True,
        "support_base": support_base,
        "runner_library": top[0] if top else runtime,
        "endpoint": "",
        "optimizations": sorted(_graph()["vars"]["GUEST_OPTIMIZATIONS"]),
        "disabled_groups": list(_graph().get("disabled_groups", [])),
        "instruction_canaries": True,
        "warnings": warnings,
    }


def product_profile(proposal: dict[str, Any]) -> dict[str, Any]:
    libraries = proposal["libraries"]
    runtime = proposal["runtime_owner"]
    profile = {
        "schema": "armport_sr_product_v1",
        "runtime_owner": runtime,
        "boundary_owner": runtime,
        "boundary_base": 65536,
        "lookup_owners": list(proposal.get("lookup_owners") or []),
        "libraries": [{"name": item["name"], "tag": item["tag"], "dependencies": list(item["dependencies"]),
                       "android_libraries": list(item["android_libraries"])} for item in libraries],
        "images": [{"name": item["name"], "owner": item["name"], "guest_base": int(item["guest_base"])}
                   for item in libraries]
                  + [{"name": SUPPORT["image_name"], "owner": runtime, "guest_base": int(proposal["support_base"])}],
        "gl_uploads": {item["name"]: list(item["gl_uploads"]) for item in libraries if item["gl_uploads"]},
    }
    if proposal.get("mod_support") is False:
        profile["mod_support"] = False
    return profile


def create_pipeline(pipelines_root: Path, apk_value: str, proposal: dict[str, Any], *, start: bool = False) -> dict[str, Any]:
    """Validate ``proposal`` and write the project inputs, profile and pipeline."""

    pipelines_root = pipelines_root.resolve()
    workspace = pipelines_root.parent
    repo = sr_pipeline.REPO_ROOT
    project, pipeline_id = str(proposal.get("project", "")), str(proposal.get("pipeline", ""))
    if not _ID.fullmatch(project) or not _ID.fullmatch(pipeline_id) or not sr_pipeline._ID.fullmatch(pipeline_id):
        raise InputError("SR_NEW_PIPELINE: project and pipeline ids use lowercase letters, digits and dashes")
    directory = pipelines_root / pipeline_id
    if directory.exists():
        raise InputError(f"SR_NEW_PIPELINE: pipeline {pipeline_id} already exists")
    libraries = proposal.get("libraries") or []
    if not libraries:
        raise InputError("SR_NEW_PIPELINE: select at least one library")
    endpoint = str(proposal.get("endpoint") or "").strip()
    if not re.fullmatch(r"https?://[^\s/]+(:\d+)?/?", endpoint):
        raise InputError("SR_NEW_PIPELINE: the device worker endpoint must be http://HOST:PORT")
    optimizations = list(proposal.get("optimizations") or [])
    unknown = sorted(set(optimizations) - set(OPTION_PROPERTIES))
    if unknown:
        raise InputError(f"SR_NEW_PIPELINE: unknown optimizations {unknown}")
    for name in optimizations:
        missing = OPTION_PROPERTIES[name].requires - set(optimizations)
        if missing:
            raise InputError(f"SR_NEW_PIPELINE: {name} requires {sorted(missing)}")
    profile = product_profile(proposal)
    validate_product_profile(profile)
    product_image_ranges(profile)

    apk = _resolve_apk(pipelines_root, apk_value)
    project_root = workspace / "projects" / project
    inputs = project_root / "inputs" / "armeabi-v7a"
    profile_path = project_root / "configs" / f"{pipeline_id}-product.json"
    runs_root = project_root / "runs"
    if profile_path.exists():
        raise InputError(f"SR_NEW_PIPELINE: {_relative(profile_path, repo)} already exists")

    def relative(path: Path) -> str:
        return _relative(path, repo)

    created: list[Path] = []
    try:
        with zipfile.ZipFile(apk) as archive:
            for item in libraries:
                data = archive.read(ABI_DIRECTORY + item["name"])
                target = inputs / item["name"]
                if target.exists():
                    if target.read_bytes() != data:
                        raise InputError(f"SR_NEW_PIPELINE: {relative(target)} exists with different contents")
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                created.append(target)
        write_json(profile_path, profile)
        created.append(profile_path)
        runs_root.mkdir(parents=True, exist_ok=True)
        variables: dict[str, Any] = {
            "APK": relative(apk),
            "APP_NAME": project,
            "ENDPOINT": endpoint.rstrip("/"),
            "PROFILE": relative(profile_path),
            "QUALIFICATION_RUNNER_LIBRARY": proposal.get("runner_library") or proposal["runtime_owner"],
            "GUEST_OPTIMIZATIONS": optimizations,
            "LIBRARIES": [
                {"key": item["tag"], "kind": "product", "name": item["name"], "image_name": item["name"],
                 "base": hex(int(item["guest_base"])), "source": relative(inputs / item["name"])}
                for item in libraries
            ] + [{**SUPPORT, "base": hex(int(proposal["support_base"]))}],
        }
        definition = {
            "schema": sr_pipeline.PIPELINE_SCHEMA,
            "id": pipeline_id,
            "title": str(proposal.get("title") or pipeline_id),
            "project": project,
            "graph": GRAPH,
            "repo": str(repo),
            "runs_root": relative(runs_root),
            "disabled_groups": list(proposal.get("disabled_groups") or []),
            "instruction_canaries": bool(proposal.get("instruction_canaries", True)),
            "vars": variables,
        }
        if (repo / ".env").is_file():
            definition["env_file"] = ".env"  # Worker token and builder settings for the stages.
        directory.mkdir(parents=True)
        created.append(directory)
        write_json(directory / "pipeline.json", definition)
        created.append(directory / "pipeline.json")
        sr_pipeline.Pipeline(directory)  # The graph accepts the definition.
    except Exception:
        for path in reversed(created):
            if path.is_dir():
                path.rmdir()
            else:
                path.unlink(missing_ok=True)
        raise
    if start:
        sr_pipeline.start(directory)
    return {"pipeline": pipeline_id, "started": start,
            "files": [relative(path) for path in created if path.is_file()]}


def _relative(path: Path, root: Path) -> str:
    return str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
