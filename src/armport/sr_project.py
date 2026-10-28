"""SR game workspaces, with a read-only adapter for the original Warband tree.

Project metadata is navigation, never qualification evidence or a new cache key.
Existing artifacts remain at their original paths and retain their identities.
"""

from __future__ import annotations

import re
import shutil
import tempfile
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any

from .apk import inventory_apk
from .errors import InputError
from .io import read_json, write_json
from .sr_product import LEGACY_PROFILE, load_product_profile, product_image_bases
from .sr_unsupported import scan_unsupported_elf

PROJECT_SCHEMA = "armport_sr_project_v1"
LEGACY_ID = "warband"
LEGACY_BUILD_SCRIPT = Path("/workspace/android-mod-starter/remote-build.sh")
_PROJECT_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_LIBRARY_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.+-]*\.so$")


def _project_root(workspace: Path, project_id: str) -> Path:
    if not isinstance(project_id, str) or not _PROJECT_ID.fullmatch(project_id):
        raise InputError("SR_PROJECT: ID must use lowercase letters, digits, '-' or '_'")
    root = workspace.resolve() / "projects" / project_id
    if not root.resolve().is_relative_to((workspace.resolve() / "projects").resolve()):
        raise InputError("SR_PROJECT: project directory escapes the project collection")
    return root


def load_sr_project(workspace: Path, project_id: str) -> dict[str, Any]:
    root = _project_root(workspace, project_id)
    if project_id == LEGACY_ID:
        return {
            "schema": PROJECT_SCHEMA,
            "id": LEGACY_ID,
            "name": "Mount & Blade: Warband",
            "mode": "sr",
            "status": "LEGACY",
            "root": str(workspace.resolve()),
            "product_profile": str(LEGACY_PROFILE),
            "build_script": str(LEGACY_BUILD_SCRIPT),
            "sources": {},
            "source_apk": None,
            "inputs": str(workspace.resolve() / "inputs"),
            "configs": str(workspace.resolve() / "configs"),
            "runs": str(workspace.resolve() / "runs"),
            "cache": str(workspace.resolve() / "cache"),
        }
    value = read_json(root / "project.json")
    if (value.get("schema") != PROJECT_SCHEMA or value.get("id") != project_id
            or value.get("mode") != "sr" or not isinstance(value.get("name"), str)
            or not value["name"].strip()
            or value.get("status") not in {"AWAITING_INPUTS", "STAGED_UNQUALIFIED"}):
        raise InputError("SR_PROJECT: schema, identity, name or mode differs")
    sources = value.get("sources")
    if (not isinstance(sources, dict) or any(
            not _LIBRARY_NAME.fullmatch(name) or not isinstance(path, str) or not path
            for name, path in sources.items())):
        raise InputError("SR_PROJECT: invalid library sources")

    def resolve(path: str) -> str:
        return str((root / path).resolve())

    for key in ("product_profile", "source_apk"):
        path = value.get(key)
        if path is not None and (not isinstance(path, str) or not path):
            raise InputError("SR_PROJECT: invalid " + key)
    profile = value.get("product_profile")
    if profile:
        load_product_profile(Path(resolve(profile)))
    return {
        **value,
        "root": str(root.resolve()),
        "sources": {name: resolve(path) for name, path in sources.items()},
        "product_profile": resolve(profile) if profile else None,
        "source_apk": resolve(value["source_apk"]) if value.get("source_apk") else None,
        "build_script": None,
        **{name: str(root.resolve() / name) for name in ("inputs", "configs", "runs")},
        "cache": str(workspace.resolve() / "cache"),
    }


def list_sr_projects(workspace: Path) -> list[dict[str, Any]]:
    collection = workspace.resolve() / "projects"
    names = [LEGACY_ID]
    if collection.is_dir():
        names.extend(sorted(path.parent.name for path in collection.glob("*/project.json")
                            if path.parent.name != LEGACY_ID))
    return [load_sr_project(workspace, name) for name in names]


def init_sr_project(workspace: Path, project_id: str, *, name: str | None = None,
                    apk: Path | None = None, sources: dict[str, Path] | None = None,
                    product_profile: Path | None = None, progress_callback=None) -> dict[str, Any]:
    """Stage inputs into a fresh project; never build, accept, or publish them."""
    root = _project_root(workspace, project_id)
    if project_id == LEGACY_ID:
        raise InputError("SR_PROJECT: warband is the reserved read-only legacy adapter")
    if root.exists():
        raise InputError("SR_PROJECT: project already exists; use a fresh ID")
    if name is not None and (not isinstance(name, str) or not name.strip()):
        raise InputError("SR_PROJECT: name must be nonempty")
    inputs = dict(sources or {})
    if any(not _LIBRARY_NAME.fullmatch(label) or not path.is_file()
           for label, path in inputs.items()):
        raise InputError("SR_PROJECT: invalid library name or missing source")
    profile = load_product_profile(product_profile) if product_profile else None
    if profile is not None:
        product_image_bases(profile)
    if apk is not None and not apk.is_file():
        raise InputError("SR_PROJECT: APK does not exist")

    def report(phase: str, completed: int, total: int) -> None:
        if progress_callback:
            progress_callback(stage="sr-project-intake", phase=phase,
                              progress=100 * completed / max(1, total),
                              items_completed=completed, items_total=total)

    report("inventory inputs", 0, 1)
    # Publish only after intake completes. A failed import cannot replace an
    # existing project or leave a seemingly complete manifest behind.
    root.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".sr-intake-", dir=root.parent) as temporary:
        staging = Path(temporary) / "project"
        for child in ("inputs/armeabi-v7a", "configs", "runs"):
            (staging / child).mkdir(parents=True, exist_ok=True)
        manifest: dict[str, Any] = {
            "schema": PROJECT_SCHEMA, "id": project_id, "name": name or project_id,
            "mode": "sr", "status": "AWAITING_INPUTS", "sources": {},
            "product_profile": None, "source_apk": None,
        }
        if apk is not None:
            # Keep the existing APK inventory/source identity at its artifact
            # boundary. Per-image detector identities use their existing contract.
            shutil.copyfile(apk, staging / "inputs/source.apk")
            apk_inventory = inventory_apk(staging / "inputs/source.apk")
            apk_libraries = [item for item in apk_inventory["native_libraries"]
                             if item["abi"] == "armeabi-v7a"]
            if not apk_libraries:
                raise InputError("SR_PROJECT: APK has no armeabi-v7a libraries")
            if any(not _LIBRARY_NAME.fullmatch(item["soname"]) for item in apk_libraries):
                raise InputError("SR_PROJECT: invalid APK library name")
            if set(inputs) & {item["soname"] for item in apk_libraries}:
                raise InputError("SR_PROJECT: duplicate APK and explicit library source")
            manifest["source_apk"] = "inputs/source.apk"
            # Inventory paths describe the final snapshot, not temporary intake.
            apk_inventory["input"] = str(root / "inputs/source.apk")
            write_json(staging / "inputs/apk-inventory.json", apk_inventory)
            with zipfile.ZipFile(staging / "inputs/source.apk") as archive:
                for item in apk_libraries:
                    destination = staging / "inputs/armeabi-v7a" / item["soname"]
                    with archive.open(item["path"]) as source, destination.open("wb") as target:
                        shutil.copyfileobj(source, target)
                    inputs[item["soname"]] = destination
        total = len(inputs)
        for index, (label, source) in enumerate(sorted(inputs.items()), 1):
            relative = "inputs/armeabi-v7a/" + label
            destination = staging / relative
            if source.resolve() != destination.resolve():
                shutil.copyfile(source, destination)
            manifest["sources"][label] = relative
            report("staged " + label, index, total + 1)
        if inputs:
            manifest["status"] = "STAGED_UNQUALIFIED"
        if profile is not None:
            write_json(staging / "configs/product.json", profile)
            manifest["product_profile"] = "configs/product.json"
        write_json(staging / "project.json", manifest)
        # mkdir reserves the name against a concurrent intake. Publish the
        # manifest last, so a partial publication cannot look complete.
        root.mkdir()
        for child in staging.iterdir():
            if child.name != "project.json":
                child.rename(root / child.name)
        (staging / "project.json").rename(root / "project.json")
    report("project staged; qualification pending", 1, 1)
    return load_sr_project(workspace, project_id)


def inspect_sr_project(project: dict[str, Any], *, progress_callback=None) -> dict[str, Any]:
    """Report static blockers, with no execution, promotion, or cache writes."""
    reasons: Counter[str] = Counter()
    sources = project["sources"]
    if not sources:
        reasons["SOURCE_INPUTS_REQUIRED"] += 1
    profile_path = project["product_profile"]
    profile = None
    if not profile_path:
        reasons["PRODUCT_PROFILE_REQUIRED"] += 1
    elif project["status"] != "LEGACY":
        profile = load_product_profile(Path(profile_path))
        product_image_bases(profile)
        # Runtime support may be constructed separately; all game images must
        # have their own source before construction can be considered.
        for image in profile["images"]:
            if image["name"] != "sr_guest_support" and image["name"] not in sources:
                reasons["PROFILE_SOURCE_MISSING"] += 1
        image_names = {image["name"] for image in profile["images"]}
        undeclared = len(set(sources) - image_names)
        if undeclared:
            reasons["SOURCE_IMAGE_UNDECLARED"] += undeclared
    guards: set[str] = set()
    libraries = []
    for index, (label, path) in enumerate(sorted(sources.items()), 1):
        if progress_callback:
            progress_callback(stage="sr-project-inspect", phase=label,
                              progress=(index - 1) * 100 / len(sources))
        report = scan_unsupported_elf(Path(path))
        reasons.update(item["class"] for item in report["findings"])
        guards.update(report["runtime_guards"])
        if not report["findings"]:
            libraries.append(_library_summary(label, Path(path)))
    if libraries and not any(item["native_activity"] for item in libraries):
        reasons["APPLICATION_ENTRY_CONTRACT_REQUIRED"] += 1
    if any(item["jni_onload"] for item in libraries):
        reasons["JNI_ONLOAD_CONTRACT_REQUIRED"] += 1
    if profile is not None:
        # Each next base bounds the preceding reservation, including support
        # images that are constructed later. Never approve overlapping layouts.
        images = sorted(profile["images"], key=lambda image: image["guest_base"])
        summaries = {item["name"]: item for item in libraries}
        for index, image in enumerate(images):
            summary = summaries.get(image["name"])
            end = images[index + 1]["guest_base"] if index + 1 < len(images) else 0x18000000
            if summary is not None and image["guest_base"] + summary["load_span"] > end:
                reasons["IMAGE_RESERVATION_EXCEEDED"] += 1
    result = {
        "id": project["id"], "sources": len(sources),
        "decision": "BLOCKED" if reasons else "STATIC_INPUTS_ONLY",
        "reasons": dict(sorted(reasons.items())), "runtime_guards": sorted(guards),
        "qualification": "REQUIRED",
        "libraries": libraries,
    }
    if progress_callback:
        progress_callback(stage="sr-project-inspect", phase=result["decision"], progress=100)
    return result


def _library_summary(name: str, path: Path) -> dict[str, Any]:
    from elftools.elf.elffile import ELFFile

    with path.open("rb") as handle:
        elf = ELFFile(handle)
        dynamic = elf.get_section_by_name(".dynamic")
        needed = ([] if dynamic is None else
                  sorted(tag.needed for tag in dynamic.iter_tags()
                         if tag.entry.d_tag == "DT_NEEDED"))
        symbols = elf.get_section_by_name(".dynsym")
        exports = (set() if symbols is None else
                   {symbol.name for symbol in symbols.iter_symbols()
                    if symbol["st_shndx"] != "SHN_UNDEF"
                    and symbol["st_info"]["type"] == "STT_FUNC"
                    and symbol["st_info"]["bind"] in {"STB_GLOBAL", "STB_WEAK"}
                    and symbol["st_other"]["visibility"] in {"STV_DEFAULT", "STV_PROTECTED"}})
        loads = [segment for segment in elf.iter_segments() if segment["p_type"] == "PT_LOAD"]
        return {
            "name": name, "needed": needed,
            "load_span": max((int(segment["p_vaddr"]) + int(segment["p_memsz"])
                              for segment in loads), default=0),
            "native_activity": "ANativeActivity_onCreate" in exports,
            "jni_onload": "JNI_OnLoad" in exports,
            "jni_exports": sum(symbol.startswith("Java_") for symbol in exports),
        }
