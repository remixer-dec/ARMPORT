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
import os
import re
import shutil
import zipfile
from pathlib import Path
from typing import Any

from elftools.common.exceptions import ELFError
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile

from . import sr_pipeline
from .apk_libraries import ABI_DIRECTORY, armv7_library, armv7_library_entries
from .errors import InputError
from .game_fixes import game_fixes
from .game_engines import detect_engine
from .guest_libc import FAMILIES, GUEST_LIBC, PROVIDED, with_families
from .io import sha256_file, write_json
from .sr_boundary import undeclared_imports
from .sr_contract import get_sr_contract
from .sr_exports import scan_apk_dex
from .sr_guest_optimizations import OPTION_PROPERTIES
from .sr_product import GL_UPLOAD_SYMBOLS, product_image_ranges, validate_product_profile
from .unity_engine import ENGINE_ASSEMBLY, text_functions
from .unity_games import compiled_csharp, inspect_unity
from .unity_text import GameText, extract_csv, read_translations

GRAPH = "sr-product"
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
# Android's own C++ ABI library. new/delete cross the boundary; the guest-cxx stage builds
# its remaining functions from Android's source, because 32-bit guard objects need 32-bit code.
ANDROID_CXX = "libstdc++.so"
_ANDROID_CXX_KEY = "stdcpp"
_GUEST_LIBC_KEY = "libc32"
_FAMILY_NAMES = frozenset().union(*FAMILIES)
# What each optimization does, for the page. Kept here so wording changes never touch translator sources.
OPTIMIZATION_SUMMARIES = {
    "fp-status-unobserved": "Skips recording floating-point error flags when the game provably never reads them.",
    "flag-liveness": "Skips saving ARM condition flags that no later instruction uses.",
    "image-constants": "Puts constant values and addresses straight into the code instead of computing them each time.",
    "guest-base-registers": "Currently has no effect: the translator no longer contains this optimization.",
    "stack-alignment": "Drops address alignment checks on stack accesses, which the ARM calling rules already keep aligned.",
    "fpscr-flag-liveness": "Passes a floating-point comparison's result directly to the branch that uses it, without storing it first.",
    "register-liveness": "Skips saving register values that the ARM calling rules say are discarded after a call or return.",
    "dead-guest-writes": "Removes register writes that are overwritten before anything reads them.",
    "reentrant-regions": "Drops the spare second copy of optimized code where mods can safely re-enter the main copy.",
    "pair-block-transfers": "Loads and stores groups of registers two at a time instead of one by one.",
    "unreachable-fall-off-traps": "Removes safety stops placed after jumps, where execution can never arrive.",
    "paired-word-transfers": "Merges two neighbouring memory accesses of one original instruction into one.",
    "mapped-alignment-traps": "Shortens alignment error stops by looking up the failing address in a table instead of storing it in the code.",
    "scratch-temporaries": "Removes needless copies through temporary registers.",
    "shared-return-tails": "Lets a function's identical return sequences share one copy.",
    "cross-pc-pairs": "Merges neighbouring memory accesses of two consecutive original instructions into one.",
    "trusted-returns": "Removes the check that a function returns to the place that called it.",
    "ldar-alignment-checks": "Uses load and store instructions that check alignment themselves, replacing separate checks.",
    "image-words": "Builds constants and call targets stored in the library's data into the code, so calls go direct.",
    "vfp-scalar-lanes": "Keeps common floating-point values in their own registers, avoiding packing and unpacking.",
    "writable-got-words": "Extends image-words to address tables that stay writable while the game runs.",
    "noreturn-local-calls": "Turns calls to a function's own error-throwing code into plain jumps, since that code never comes back.",
}
# The practical cost of the options that have one; the page shows the exact disclaimer as a tooltip.
OPTIMIZATION_NOTES = {
    "dead-guest-writes": "Off until mod patches can handle the removed writes.",
    "trusted-returns": "A corrupted return address is no longer caught.",
    "ldar-alignment-checks": "Only for CPUs older than ARMv8.4; newer ones can miss a misaligned access.",
    "image-words": "Mods can no longer change those constants.",
    "vfp-scalar-lanes": "Off until its effect on frequently used code is measured.",
    "writable-got-words": "Needs image-words. The game or a mod must never change those tables.",
    "noreturn-local-calls": "A mod must never make that error-throwing code return.",
}
# Stage groups that build the Warband mod launcher from android-mod-starter; no other game can use them.
_WARBAND_GROUPS = frozenset({"mod-release"})
_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_PROJECT_LENGTH = 48  # Leaves room for the pipeline id's suffix.


def _graph() -> dict[str, Any]:
    return json.loads((Path(sr_pipeline.__file__).with_name("sr_pipeline_graphs") / f"{GRAPH}.json").read_text())


class ApkUpload:
    """One uploaded APK, held in memory only until a pipeline is created from it."""

    def __init__(self, filename: str) -> None:
        self.filename = filename
        self.token = ""  # Set once the content is complete; names this exact upload.
        self._fd = os.memfd_create("armport-apk-upload")

    @property
    def path(self) -> Path:
        return Path(f"/proc/{os.getpid()}/fd/{self._fd}")

    def finish(self, digest: str) -> None:
        self.token = f"upload:{digest[:12]}/{self.filename}"

    def close(self) -> None:
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1


def options(pipelines_root: Path) -> dict[str, Any]:
    """Choices the page offers: APKs in the workspace, optimizations, optional groups."""

    workspace = pipelines_root.resolve().parent
    found = [path for pattern in ("projects/*/inputs/*.apk", "projects/*/inputs/**/*.apk")
             for path in workspace.glob(pattern)]
    apks = [_relative(path.resolve(), workspace) for path in found if path.is_file()]
    graph = _graph()
    groups: dict[str, list[str]] = {}
    for stage in graph["stages"]:
        if stage.get("optional_group") and stage["optional_group"] not in _WARBAND_GROUPS:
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
            {"name": name, "summary": OPTIMIZATION_SUMMARIES[name], "note": OPTIMIZATION_NOTES.get(name, ""),
             "goal": item.goal, "mods": item.mods, "arch": item.arch,
             "disclaimer": item.disclaimer, "hold": item.hold, "requires": sorted(item.requires),
             "default": name in graph["vars"]["GUEST_OPTIMIZATIONS"]}
            for name, item in OPTION_PROPERTIES.items()
        ],
        "groups": [{"name": name, "stages": stages, "enabled": name not in graph.get("disabled_groups", [])}
                   for name, stages in sorted(groups.items())],
        "endpoint": max(endpoints)[1] if endpoints else "",
        "pipelines": [directory.name for directory in sr_pipeline.discover(pipelines_root)],
    }


def _resolve_apk(pipelines_root: Path, value: str, upload: ApkUpload | None = None) -> Path:
    if value.startswith("upload:"):
        if upload is None or value != upload.token:
            raise InputError("SR_NEW_PIPELINE: this upload is no longer in memory; upload the APK again")
        return upload.path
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
    exports: set[str] = set()
    symbols = elf.get_section_by_name(".dynsym")
    if symbols is not None:
        imports = {symbol.name for symbol in symbols.iter_symbols()
                   if symbol["st_shndx"] == "SHN_UNDEF" and symbol.name}
        exports = {symbol.name for symbol in symbols.iter_symbols()
                   if symbol["st_shndx"] != "SHN_UNDEF" and symbol["st_info"]["bind"] != "STB_LOCAL"}
    loads = [segment for segment in elf.iter_segments() if segment["p_type"] == "PT_LOAD"]
    span = max((segment["p_vaddr"] + segment["p_memsz"] for segment in loads), default=0)
    return {"name": name, "size": len(data), "soname": soname, "needed": needed, "span": span,
            "gl_uploads": [symbol for symbol in GL_UPLOAD_SYMBOLS if symbol in imports],
            "undeclared": sorted(undeclared_imports(elf)), "shared_state": sorted(imports & _FAMILY_NAMES),
            "exports": exports}


def _name_exporters(libraries: list[dict[str, Any]]) -> None:
    """Turn each library's undeclared imports into {name: the libraries that define it}."""

    exports = {item["name"]: item.pop("exports", set()) for item in libraries}
    for item in libraries:
        item["undeclared"] = {name: sorted(other for other, names in exports.items()
                                           if other != item["name"] and name in names)
                              for name in item.get("undeclared", ())}


def _tag(name: str, taken: set[str]) -> str:
    stem = re.sub(r"^lib", "", name.removesuffix(".so")).lower()
    tag = re.sub(r"[^a-z0-9_]", "_", stem) or "lib"
    tag = tag if re.match(r"[a-z_]", tag) else f"l{tag}"
    candidate, index = tag, 2
    while candidate in taken or candidate in (SUPPORT["key"], _ANDROID_CXX_KEY, _GUEST_LIBC_KEY):
        candidate, index = f"{tag}{index}", index + 1
    taken.add(candidate)
    return candidate


def _project_name(apk: Path, workspace: Path) -> str:
    """The project directory of a project's own APK, otherwise the APK's file name."""

    projects = workspace / "projects"
    if apk.is_relative_to(projects) and len(apk.relative_to(projects).parts) > 1:
        name = apk.relative_to(projects).parts[0]
    else:
        name = apk.stem
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower())
    return slug[:_PROJECT_LENGTH].strip("-") or "project"


def inspect_apk(pipelines_root: Path, value: str, upload: ApkUpload | None = None) -> dict[str, Any]:
    """The APK's ARMv7 libraries and a proposed configuration for all of them."""

    apk = _resolve_apk(pipelines_root, value, upload)
    uploaded = upload is not None and value == upload.token
    with zipfile.ZipFile(apk) as archive:
        libraries = [
            {**_library_facts(name, archive.read(entry)), "entry": entry.filename,
             "loader": entry.filename != ABI_DIRECTORY + name and ABI_DIRECTORY + name in archive.namelist()}
            for name, entry in armv7_library_entries(archive).items()
        ]
        _name_exporters(libraries)
        other_abis = sorted({item.filename.split("/")[1] for item in archive.infolist()
                             if item.filename.startswith("lib/") and item.filename.count("/") >= 2}
                            - {"armeabi-v7a"})
        shipped = {item.filename for item in archive.infolist()}
        unity = inspect_unity(archive)
        csharp = compiled_csharp(archive, unity)
    if not libraries:
        if "arm64-v8a" in other_abis:
            raise InputError("SR_NEW_PIPELINE: this APK only has 64-bit libraries, so it does not need translating")
        raise InputError("SR_NEW_PIPELINE: the APK has no armeabi-v7a libraries")
    game_notes = list(unity["notes"]) if unity else []
    if all(f"lib/arm64-v8a/{item['name']}" in shipped for item in libraries):
        game_notes = ["This APK already has 64-bit versions of all its libraries, so it does not need translating."]
    try:
        runtime_named_loads = bool(scan_apk_dex(apk)["runtime_named_loads"])
        java_warnings = []
    except InputError as error:
        runtime_named_loads = False
        java_warnings = [f"The native product stage will stop on this APK's Java code: {error}"]
    workspace = pipelines_root.resolve().parent
    project = _project_name(Path(upload.filename) if uploaded else apk, workspace)
    if csharp:
        libraries.append(csharp)
    usable = [item["name"] for item in libraries if "error" not in item]
    proposal = propose(libraries, usable, project=project)
    proposal["game_options"]["deep_depth"] = bool(unity and unity["shallow_depth"])
    return {
        "apk": value if uploaded else str(apk.relative_to(workspace)) if apk.is_relative_to(workspace) else str(apk),
        "other_abis": other_abis,
        "libraries": libraries,
        "unity": unity,
        "game_notes": game_notes,
        "engine": detect_engine(libraries, unity),
        "java_warnings": java_warnings,
        "runtime_named_loads": runtime_named_loads,
        "system_libraries": ["libc.so", ANDROID_CXX, *sorted(f"lib{stem}.so" for stem in ANDROID_SYSTEM_LIBRARIES)],
        "proposal": proposal,
    }


def game_text(pipelines_root: Path, value: str, upload: ApkUpload | None = None) -> dict[str, str]:
    """The texts of a Unity game as a CSV file."""

    try:
        apk = _resolve_apk(pipelines_root, value, upload)
        data = extract_csv(apk, game_fixes(apk).get("languages"))
    except ValueError as error:
        raise InputError(f"SR_NEW_PIPELINE: {error}") from error
    return {"csv": data.decode("utf-8")}


def check_text(pipelines_root: Path, value: str, text: dict[str, Any], upload: ApkUpload | None = None) -> dict[str, Any]:
    """Whether the game can show translations: the letters that some of its fonts lack, by language and font."""

    try:
        apk = _resolve_apk(pipelines_root, value, upload)
    except ValueError as error:
        raise InputError(f"SR_NEW_PIPELINE: {error}") from error
    return {"unshown": _translations(apk, text)[1]}


def _translations(apk: Path, text: dict[str, Any]) -> tuple[bytes, dict[str, dict[str, str]]]:
    """The checked CSV file of ``text``, for the languages it names, and what check_text() reports."""

    data, unshown = str(text.get("csv") or "").encode(), {}
    try:
        filled = read_translations(data)
        with zipfile.ZipFile(apk) as archive:
            if not text_functions(armv7_library(apk, "libunity.so") or b"", archive.read(ENGINE_ASSEMBLY)):
                raise ValueError("this version of Unity draws text in a way that is not supported yet")
            game = GameText(archive)
            for language in text["languages"]:
                if language not in filled:
                    raise ValueError(f"choose filled translation columns: {', '.join(filled) or 'there are none'}")
                game.translated(filled[language])
                if game.unshown:
                    unshown[language] = game.unshown
    except ValueError as error:
        raise InputError(f"SR_NEW_PIPELINE: {error}") from error
    return data, unshown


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
            **({"build": item["build"]} if item.get("build") else {}),
        })
    # Compiled C# must be registered with Mono before anything starts Mono.
    for record in records:
        if record.get("build", {}).get("mono"):
            for other in records:
                if record["build"]["mono"] in other["dependencies"] and other is not record:
                    other["dependencies"].append(record["name"])
    warnings = []
    for name in chosen:
        unknown = [needed for needed in facts[name]["needed"]
                   if needed not in chosen and needed != "libc.so"
                   and (needed != ANDROID_CXX or needed in facts)
                   and re.sub(r"^lib", "", needed.removesuffix(".so")) not in ANDROID_SYSTEM_LIBRARIES]
        for needed in unknown:
            where = "ships in this APK but is not selected" if needed in facts else "is not an Android system library"
            warnings.append(f"{name} needs {needed}, which {where}.")
    imported = {name for item in chosen for name in facts[item].get("shared_state", ())}
    missing = {item: {name for name, owners in facts[item].get("undeclared", {}).items() if not set(owners) & set(chosen)}
               for item in chosen}
    for name, functions in missing.items():
        if unknown := sorted(functions - PROVIDED):
            warnings.append(f"{name} uses Android functions ARMport does not have yet, so the boundary step will stop: "
                            + ", ".join(unknown[:8]) + (f" and {len(unknown) - 8} more" if len(unknown) > 8 else "") + ".")
    functions = with_families(set().union(*missing.values()) & PROVIDED, imported)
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
    cxx_base = None
    if ANDROID_CXX not in facts and any(ANDROID_CXX in facts[name]["needed"] for name in chosen):
        cxx_base = base
        base += _IMAGE_ALIGNMENT  # A few small functions.
    libc_base = None
    if functions:
        libc_base = base
        base += _IMAGE_ALIGNMENT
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
        "game_options": {"immersive": False, "refresh_rate": "", "shape": "", "thread_booster": False,
                         "deep_depth": False},
        "android_cxx_base": cxx_base,
        "guest_libc_base": libc_base,
        "guest_libc_functions": sorted(functions),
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
        # Libraries depend on the compiled C# only to load after it; none imports from it.
        "libraries": [{"name": item["name"], "tag": item["tag"], "dependencies": list(item["dependencies"]),
                       "android_libraries": list(item["android_libraries"]),
                       **({"order_only": True} if item.get("build", {}).get("mono") else {})}
                      for item in libraries],
        "images": [{"name": item["name"], "owner": item["name"], "guest_base": int(item["guest_base"])}
                   for item in libraries]
                  + ([{"name": ANDROID_CXX, "owner": runtime, "guest_base": int(proposal["android_cxx_base"])}]
                     if proposal.get("android_cxx_base") else [])
                  + ([{"name": GUEST_LIBC, "owner": runtime, "guest_base": int(proposal["guest_libc_base"])}]
                     if proposal.get("guest_libc_base") else [])
                  + [{"name": SUPPORT["image_name"], "owner": runtime, "guest_base": int(proposal["support_base"])}],
        "gl_uploads": {item["name"]: list(item["gl_uploads"]) for item in libraries if item["gl_uploads"]},
    }
    if proposal.get("mod_support") is False:
        profile["mod_support"] = False
    extras = proposal.get("game_options") or {}
    display = {**({"immersive": True} if extras.get("immersive") else {}),
               **({"refresh_rate": extras["refresh_rate"]} if extras.get("refresh_rate") else {}),
               **({"shape": extras["shape"]} if extras.get("shape") else {})}
    if display:
        profile["display"] = display
    if extras.get("deep_depth"):
        profile["egl_depth_bits"] = 24
    if extras.get("thread_booster"):
        profile["thread_booster"] = True
    if proposal.get("game_text"):
        profile["game_text"] = {"file": proposal["game_text"]["file"], "languages": list(proposal["game_text"]["languages"])}
    return profile


def create_pipeline(pipelines_root: Path, apk_value: str, proposal: dict[str, Any], *,
                    start: bool = False, upload: ApkUpload | None = None) -> dict[str, Any]:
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
    text_path = workspace / "projects" / project / "configs" / f"{pipeline_id}-text.csv"
    text = proposal.get("game_text") or None
    if text:
        text = {**text, "languages": [str(name) for name in text.get("languages") or []]}
        proposal = {**proposal, "game_text": {"languages": text["languages"], "file": _relative(text_path, repo)}}
    apk = _resolve_apk(pipelines_root, apk_value, upload)
    fixes = game_fixes(apk)
    profile = {**product_profile(proposal), **fixes.get("profile", {})}
    if text and fixes.get("translation_prefs"):
        profile["game_text"]["player_prefs"] = fixes["translation_prefs"]
    validate_product_profile(profile)
    ranges = product_image_ranges(profile)
    if ("display" in profile or "thread_booster" in profile) and profile.get("mod_support", True):
        raise InputError("SR_NEW_PIPELINE: the game options need mod support to be off")

    project_root = workspace / "projects" / project
    inputs = project_root / "inputs" / "armeabi-v7a"
    profile_path = project_root / "configs" / f"{pipeline_id}-product.json"
    runs_root = project_root / "runs"
    for path in (profile_path, text_path):
        if path.exists():
            raise InputError(f"SR_NEW_PIPELINE: {_relative(path, repo)} already exists")
    translations = _translations(apk, text)[0] if text else b""

    def relative(path: Path) -> str:
        return _relative(path, repo)

    created: list[Path] = []
    try:
        if upload is not None and apk_value == upload.token:
            stored = project_root / "inputs" / "source.apk"
            if not stored.exists():
                stored.parent.mkdir(parents=True, exist_ok=True)
                created.append(stored)
                shutil.copyfile(apk, stored)
            elif sha256_file(stored) != sha256_file(apk):
                raise InputError(f"SR_NEW_PIPELINE: {relative(stored)} is a different APK; choose another project name")
            apk = stored
        with zipfile.ZipFile(apk) as archive:
            entries = armv7_library_entries(archive)
            for item in libraries:
                if item.get("build"):
                    if item["build"] != (compiled_csharp(archive, inspect_unity(archive)) or {}).get("build"):
                        raise InputError(f"SR_NEW_PIPELINE: the pipeline cannot build {item['name']} from this APK")
                    continue
                if item["name"] not in entries:
                    raise InputError(f"SR_NEW_PIPELINE: the APK has no {item['name']}")
                data = archive.read(entries[item["name"]])
                start, end = ranges[item["name"]]
                if _library_facts(item["name"], data).get("span", 0) > end - start:
                    raise InputError(f"SR_NEW_PIPELINE: {item['name']} at {start:#x} does not fit below {end:#x}; "
                                     "move the next guest base up")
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
        if text:
            text_path.write_bytes(translations)
            created.append(text_path)
        runs_root.mkdir(parents=True, exist_ok=True)
        variables: dict[str, Any] = {
            "APK": relative(apk),
            "APP_NAME": project,
            "ENDPOINT": endpoint.rstrip("/"),
            "PROFILE": relative(profile_path),
            "QUALIFICATION_RUNNER_LIBRARY": proposal.get("runner_library") or proposal["runtime_owner"],
            "GUEST_OPTIMIZATIONS": optimizations,
            **({"CSHARP_STRIP": "on"} if proposal.get("csharp_strip") else {}),
            "LIBRARIES": [
                {"key": item["tag"], "kind": "product", "name": item["name"], "image_name": item["name"],
                 "base": hex(int(item["guest_base"])),
                 **(item["build"] | {"source": f"{{dir:{item['build']['build']}.{item['tag']}}}/csharp/{item['name']}"}
                    if item.get("build") else {"source": relative(inputs / item["name"])})}
                for item in libraries
            ] + ([{"key": _ANDROID_CXX_KEY, "kind": "dependency", "build": "guest-cxx", "name": ANDROID_CXX,
                   "image_name": ANDROID_CXX, "base": hex(int(proposal["android_cxx_base"])),
                   "source": f"{{dir:guest-cxx.{_ANDROID_CXX_KEY}}}/guest-stdcpp/build-1/{ANDROID_CXX}"}]
                 if proposal.get("android_cxx_base") else [])
              + ([{"key": _GUEST_LIBC_KEY, "kind": "dependency", "build": "guest-libc", "name": GUEST_LIBC,
                   "image_name": GUEST_LIBC, "base": hex(int(proposal["guest_libc_base"])),
                   "source": f"{{dir:guest-libc.{_GUEST_LIBC_KEY}}}/guest-libc/build-1/{GUEST_LIBC}"}]
                 if proposal.get("guest_libc_base") else []) + [{**SUPPORT, "base": hex(int(proposal["support_base"]))}],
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
