#!/usr/bin/env python3
"""Fail closed unless a link kit carries exactly the qualified optimized emission.

The optimized release links the qualification's declared construction emission.
This check binds
the kit to it: every image's emission directory must be that emission, each
library summary must carry the configured optimizer versions, qualification
must have passed, and the kit's ``translated.o`` must contain exactly the
emission's translated functions with the same sizes. A kit built from any other
emission (for example the unoptimized baseline) differs in function sizes.
"""
from __future__ import annotations

import argparse
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.io import read_json, stable_digest, write_json


def function_sizes(path: Path) -> dict[str, int]:
    with path.open("rb") as stream:
        table = ELFFile(stream).get_section_by_name(".symtab")
        if table is None:
            raise InputError(f"SR_RELEASE_CHECK: {path.name} has no symbol table")
        return {symbol.name: int(symbol["st_size"]) for symbol in table.iter_symbols()
                if symbol.name.startswith("sr_f_") and not symbol.name.endswith(".o")
                and symbol["st_shndx"] != "SHN_UNDEF"}


def _many(paths: list[Path]) -> dict[str, int]:
    merged: dict[str, int] = {}
    for path in paths:
        merged.update(function_sizes(path))
    return merged


def emission_sizes(emit_dirs: list[Path], workers: int) -> dict[str, int]:
    objects = sorted(path for directory in emit_dirs for path in (directory / "functions").glob("sr_f_*.o"))
    chunks = [objects[index::workers] for index in range(workers)]
    sizes: dict[str, int] = {}
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for part in pool.map(_many, chunks):
            if sizes.keys() & part.keys():
                raise InputError("SR_RELEASE_CHECK: a translated function is emitted twice")
            sizes.update(part)
    return sizes


def check(args: argparse.Namespace) -> dict:
    qualification = args.qualification.resolve()
    qualification_config = read_json(qualification / "qualification-config.json")
    construction = Path(qualification_config.get("construction_root", qualification)).resolve()
    if construction != qualification:
        from sr_fp_status_qualify import validate_reused_construction
        validate_reused_construction(qualification_config,
            read_json(construction / "construction-config.json"), construction)
    emission = construction / "emission-1"
    status = read_json(qualification / "qualification-status.json")
    if status.get("decision") != "PASS" or status.get("through") != "campaign":
        raise InputError("SR_RELEASE_CHECK: optimized emission is not campaign-qualified")
    if read_json(construction / "construction-status.json").get("decision") != "PASS":
        raise InputError("SR_RELEASE_CHECK: optimized construction did not pass")
    config = read_json(args.build_config)
    base = Path(config.get("relative_to") or ".")
    emit_dirs = []
    for name, image in sorted(config["images"].items()):
        directory = (base / image["emit_dir"]).resolve()
        if directory.parent != emission:
            raise InputError(f"SR_RELEASE_CHECK: {name} links {directory}, not {emission}")
        emit_dirs.append(directory)
    libraries = {}
    for directory in emit_dirs:
        summary = read_json(directory / "emit-summary.json")
        lowering = summary.get("engine_lowering", {}).get("version")
        peephole = summary.get("peephole", {}).get("version")
        if (summary.get("decision") != "PASS" or peephole != args.range_optimizer
                or (args.engine_lowering and lowering != args.engine_lowering)):
            raise InputError(f"SR_RELEASE_CHECK: {directory.name} optimizer versions differ "
                             f"(range={peephole}, lowering={lowering})")
        libraries[directory.name] = {
            "range_optimizer": peephole, "engine_lowering": lowering,
            "guest_optimizations": summary.get("guest_optimizations", {}).get("enabled", []),
            "functions": summary.get("functions"),
        }
    expected = emission_sizes(emit_dirs, args.workers)
    linked: dict[str, int] = {}
    for path in sorted((args.link_kit / "libraries").glob("*/translated.o")):
        linked.update(function_sizes(path))
    if linked != expected:
        missing = sorted(expected.keys() - linked.keys())
        extra = sorted(linked.keys() - expected.keys())
        resized = sorted(name for name in expected.keys() & linked.keys() if expected[name] != linked[name])
        raise InputError(f"SR_RELEASE_CHECK: linked code differs from the qualified emission "
                         f"(missing={len(missing)} extra={len(extra)} resized={len(resized)}; "
                         f"first={(missing or extra or resized)[:1]})")
    return {
        "schema": "sr_release_emission_check_v1", "decision": "PASS",
        "emission": str(emission), "libraries": libraries,
        "functions": len(expected), "code_bytes": sum(expected.values()),
        "function_size_identity": stable_digest(sorted(expected.items())),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-config", type=Path, required=True)
    parser.add_argument("--link-kit", type=Path, required=True)
    parser.add_argument("--qualification", type=Path, required=True,
                        help="opt-construct/opt-qualify run directory")
    parser.add_argument("--range-optimizer", required=True)
    parser.add_argument("--engine-lowering", default="")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = check(args)
    except (InputError, OSError, KeyError) as failure:
        report = {"schema": "sr_release_emission_check_v1", "decision": "FAIL", "reason": str(failure)}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    write_json(args.output, report)
    print(f"sr-release-emission-check={report['decision']} "
          + (f"functions={report['functions']} code_bytes={report['code_bytes']}"
             if report["decision"] == "PASS" else f"reason={report['reason']}"))
    return 0 if report["decision"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
