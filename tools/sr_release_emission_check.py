#!/usr/bin/env python3
"""Fail closed unless a link kit carries exactly the qualified optimized emission.

Check qualification and optimizer settings, compare the kit's bound
emission inputs against the qualified objects, and compare the partial link's
function bytes with those objects.
"""
from __future__ import annotations

import argparse
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from armport.sr_range_optimizer import read_range_optimizer_report
from armport.errors import InputError
from armport.sr_qualification_source import (
    construction_config,
    require_current_baseline,
    require_translator_digest,
)
from armport.io import read_json, stable_digest, tree_identity, write_json
from armport.sr_module import load_product_module_inputs, translated_emission_identity
from armport.sr_product import profile_from_manifest, safe_library_name


def function_text(path: Path) -> dict[str, bytes]:
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        table = elf.get_section_by_name(".symtab")
        text = elf.get_section_by_name(".text")
        if (elf["e_type"] != "ET_REL" or elf["e_machine"] != "EM_AARCH64"
                or not elf.little_endian or table is None or text is None
                or not text["sh_flags"] & 4):
            raise InputError(f"SR_RELEASE_CHECK: {path.name} is not an AArch64 translated object")
        section_index = elf.get_section_index(".text")
        data = text.data()
        functions = {}
        for symbol in table.iter_symbols():
            if (not symbol.name.startswith("sr_f_") or symbol["st_shndx"] == "SHN_UNDEF"
                    or symbol["st_info"]["type"] == "STT_FILE"):
                continue
            start = int(symbol["st_value"])
            size = int(symbol["st_size"])
            if (symbol["st_info"]["type"] != "STT_FUNC" or symbol["st_shndx"] != section_index
                    or symbol.name in functions or not 0 <= start < start + size <= len(data)):
                raise InputError(f"SR_RELEASE_CHECK: invalid translated symbol {symbol.name}")
            functions[symbol.name] = data[start:start + size]
        if not functions:
            raise InputError(f"SR_RELEASE_CHECK: {path.name} has no translated functions")
        return functions


def _many(paths: list[Path]) -> dict[str, bytes]:
    merged: dict[str, bytes] = {}
    for path in paths:
        functions = function_text(path)
        if merged.keys() & functions.keys():
            raise InputError("SR_RELEASE_CHECK: a translated function appears twice")
        merged.update(functions)
    return merged


def emission_text(objects: list[Path], workers: int) -> dict[str, bytes]:
    if workers < 1:
        raise InputError("SR_RELEASE_CHECK: workers must be positive")
    workers = min(workers, len(objects))
    if workers <= 1:
        return _many(objects)
    chunks = [objects[index::workers] for index in range(workers)]
    functions: dict[str, bytes] = {}
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for part in pool.map(_many, chunks):
            if functions.keys() & part.keys():
                raise InputError("SR_RELEASE_CHECK: a translated function is emitted twice")
            functions.update(part)
    return functions


def check_linked_text(name: str, expected: dict[str, bytes], linked: dict[str, bytes]) -> None:
    if linked == expected:
        return
    missing = sorted(expected.keys() - linked.keys())
    extra = sorted(linked.keys() - expected.keys())
    common = expected.keys() & linked.keys()
    resized = sorted(symbol for symbol in common if len(expected[symbol]) != len(linked[symbol]))
    changed = sorted(symbol for symbol in common
                     if len(expected[symbol]) == len(linked[symbol]) and expected[symbol] != linked[symbol])
    raise InputError(f"SR_RELEASE_CHECK: {name} linked code differs from the qualified emission "
                     f"(missing={len(missing)} extra={len(extra)} resized={len(resized)} "
                     f"changed={len(changed)} first={(missing or extra or resized or changed)[:1]})")


def check(args: argparse.Namespace) -> dict:
    try:
        return check_artifacts(args)
    except KeyError as error:
        raise InputError(f"SR_RELEASE_CHECK: missing required field {error.args[0]!r}") from error
    except (ELFError, OSError, TypeError, ValueError) as error:
        raise InputError(f"SR_RELEASE_CHECK: {error}") from error


def check_artifacts(args: argparse.Namespace) -> dict:
    qualification = args.qualification.resolve()
    qualification_config = read_json(qualification / "qualification-config.json")
    construction = Path(qualification_config.get("construction_root", qualification)).resolve()
    if construction != qualification:
        from sr_fp_status_qualify import validate_reused_construction
        validate_reused_construction(qualification_config,
            read_json(construction_config(construction)), construction)
    emission = construction / "emission-1"
    status = read_json(qualification / "qualification-status.json")
    if status.get("decision") != "PASS" or status.get("through") != "campaign":
        raise InputError("SR_RELEASE_CHECK: optimized emission is not campaign-qualified")
    proof = getattr(args, "construction_proof", None)
    construction_status = read_json(proof or construction / "construction-status.json")
    if construction_status.get("decision") != "PASS":
        raise InputError("SR_RELEASE_CHECK: optimized construction did not pass")
    if proof is not None and (
        Path(construction_status.get("first_construction", "")).resolve() != construction
        or "determinism-size" not in construction_status.get("completed", ())
        or require_translator_digest(construction_status.get("translator_digest")) != status.get("translator_digest")
    ):
        raise InputError("SR_RELEASE_CHECK: determinism proof does not bind the qualified emission")
    f_tier = None
    if proof is not None or "f_tier" in qualification_config:
        baseline = require_current_baseline(qualification_config)
        f_tier = {
            "qualified": baseline["qualified_exact_pcs"],
            "waived": baseline["waived_exact_pcs"],
            "total": baseline["f_tier_exact_pcs"],
        }
    inputs = load_product_module_inputs(args.build_config)
    emit_dirs = {}
    for name, image in sorted(inputs.images.items()):
        directory = image["emit_dir"].resolve()
        if directory.parent != emission:
            raise InputError(f"SR_RELEASE_CHECK: {name} links {directory}, not {emission}")
        emit_dirs[name] = directory
    libraries = {}
    for directory in emit_dirs.values():
        summary = read_json(directory / "emit-summary.json")
        lowering = summary.get("engine_lowering", {}).get("version")
        optimizer_version = read_range_optimizer_report(summary, {}).get("version")
        if (summary.get("decision") != "PASS" or optimizer_version != args.range_optimizer
                or (args.engine_lowering and lowering != args.engine_lowering)):
            raise InputError(f"SR_RELEASE_CHECK: {directory.name} optimizer versions differ "
                             f"(range={optimizer_version}, lowering={lowering})")
        libraries[directory.name] = {
            "range_optimizer": optimizer_version, "engine_lowering": lowering,
            "guest_optimizations": summary.get("guest_optimizations", {}).get("enabled", []),
            # Options that are not exact and mod-safe on every ARMv8.0 CPU.
            "option_disclaimers": summary.get("guest_optimizations", {}).get("disclaimers", {}),
            "functions": summary.get("functions"),
        }
    manifest = read_json(args.link_kit / "manifest.json")
    bindings = manifest.get("translated_emission_identities")
    if (manifest.get("schema") != "armport_sr_c5_link_kit_v1"
            or not isinstance(bindings, dict) or bindings.keys() != emit_dirs.keys()
            or manifest.get("artifact_identity") != tree_identity(args.link_kit, exclude=("manifest.json",))):
        raise InputError("SR_RELEASE_CHECK: link kit emission binding is missing or invalid")
    product = profile_from_manifest(manifest, inputs.product)
    objects_by_owner = {item["name"]: [] for item in product["libraries"]}
    image_owners = {item["name"]: item["owner"] for item in product["images"]}
    translated = {name: args.link_kit / "libraries" / safe_library_name(name) / "translated.o"
                  for name in objects_by_owner}
    if set(translated.values()) != set((args.link_kit / "libraries").glob("*/translated.o")):
        raise InputError("SR_RELEASE_CHECK: translated objects do not match the configured images")
    for name, directory in emit_dirs.items():
        objects = sorted((directory / "functions").glob("sr_f_*.o"))
        if not objects or bindings[name] != translated_emission_identity(directory, objects):
            raise InputError(f"SR_RELEASE_CHECK: {name} emission object bytes differ")
        objects_by_owner[image_owners[name]].extend(objects)
    sizes = {}
    for owner, objects in objects_by_owner.items():
        # ld -r retains relocation fixups, so compare the exact function bytes.
        expected = emission_text(objects, args.workers)
        check_linked_text(owner, expected, function_text(translated[owner]))
        if sizes.keys() & expected.keys():
            raise InputError("SR_RELEASE_CHECK: a translated function is emitted twice")
        sizes.update((symbol, len(code)) for symbol, code in expected.items())
    report = {
        "schema": "sr_release_emission_check_v1", "decision": "PASS",
        "emission": str(emission), "libraries": libraries,
        "functions": len(sizes), "code_bytes": sum(sizes.values()),
        "function_size_identity": stable_digest(sorted(sizes.items())),
        "linked_function_bytes": "exact-relocatable-text",
    }
    if f_tier is not None:
        report["f_tier_exact_pcs"] = f_tier
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-config", type=Path, required=True)
    parser.add_argument("--link-kit", type=Path, required=True)
    parser.add_argument("--qualification", type=Path, required=True,
                        help="opt-construct/opt-qualify run directory")
    parser.add_argument("--construction-proof", type=Path)
    parser.add_argument("--range-optimizer", required=True)
    parser.add_argument("--engine-lowering", default="")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = check(args)
    except InputError as failure:
        report = {"schema": "sr_release_emission_check_v1", "decision": "FAIL", "reason": str(failure)}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    write_json(args.output, report)
    f_tier = report.get("f_tier_exact_pcs")
    print(f"sr-release-emission-check={report['decision']} "
          + (f"functions={report['functions']} code_bytes={report['code_bytes']}"
             if report["decision"] == "PASS" else f"reason={report['reason']}")
          + (f" F-tier={f_tier['total']} qualified={f_tier['qualified']} waived={f_tier['waived']}"
             if f_tier else ""))
    return 0 if report["decision"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
