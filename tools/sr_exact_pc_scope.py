#!/usr/bin/env python3
"""Export the SR-A9 exact-PC scope ({rva, mode, size, section_index, section_offset} per PC).

The scope is every distinct PC the canonical census enumerates from the
admitted packets (``load_library_functions``), the same denominator B2 uses.
Rejected extraction regions stay outside it. The gate requires the count to
equal the ownership ledger's ``proved_instruction_count``.
"""
from __future__ import annotations

import argparse
import bisect
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.io import read_json, write_gzip_jsonl, write_json
from armport.sr_function import EmitLibrary, load_library_functions


def _library(value: str) -> EmitLibrary:
    parts = value.split(":")
    if len(parts) != 5 or not all(parts):
        raise argparse.ArgumentTypeError("library must be NAME:SOURCE:PACKETS:CENSUS:OWNERSHIP")
    name, source, packets, census, ownership = parts
    return EmitLibrary(name=name, source=Path(source), packets=Path(packets), census=Path(census),
                       image_base=0, executable_ownership=Path(ownership))


def _executable_sections(source: Path) -> list[tuple[int, int, int]]:
    """(address, end, index) of the allocated executable sections, by address."""
    with source.open("rb") as handle:
        return sorted(
            (int(section["sh_addr"]), int(section["sh_addr"]) + int(section["sh_size"]), index)
            for index, section in enumerate(ELFFile(handle).iter_sections())
            if int(section["sh_flags"]) & 0x6 == 0x6 and section["sh_type"] == "SHT_PROGBITS"
        )


def _location(sections: list[tuple[int, int, int]], starts: list[int], rva: int, size: int):
    position = bisect.bisect_right(starts, rva) - 1
    if position < 0 or rva + size > sections[position][1]:
        raise InputError(f"SR_A9_SCOPE_EXPORT: PC 0x{rva:x} is outside the executable sections")
    address, _, index = sections[position]
    return index, rva - address


def export_scope(library: EmitLibrary, output: Path) -> dict:
    functions, _, _ = load_library_functions(library)
    keys = sorted({(pc.rva, pc.isa, pc.size) for function in functions for pc in function.pcs})
    sections = _executable_sections(library.source)
    starts = [address for address, _, _ in sections]

    def records():
        for rva, isa, size in keys:
            index, offset = _location(sections, starts, rva, size)
            yield {"rva": rva, "mode": "arm" if isa == "A32" else "thumb", "size": size,
                   "section_index": index, "section_offset": offset}

    write_gzip_jsonl(output, records())
    denominator = read_json(library.executable_ownership).get("denominator", {})
    expected = denominator.get("proved_instruction_count")
    return {"library": library.name, "exact_pcs": len(keys), "proved_instruction_count": expected,
            "rejected_bytes": denominator.get("byte_counts", {}).get("rejected_bytes"),
            "output": output.name, "decision": "PASS" if expected == len(keys) else "STOP"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--library", type=_library, action="append", required=True)
    parser.add_argument("-o", "--output-dir", type=Path, required=True)
    args = parser.parse_args()
    names = [library.name for library in args.library]
    if len(set(names)) != len(names):
        parser.error("duplicate library")
    args.output_dir.mkdir(parents=True, exist_ok=True)
    try:
        rows = [export_scope(library, args.output_dir / f"{library.name}.exact-pcs.jsonl.gz")
                for library in args.library]
    except (InputError, OSError, ValueError) as error:
        print(f"sr-exact-pc-scope error: {error}", file=sys.stderr)
        return 2
    decision = "PASS" if all(row["decision"] == "PASS" for row in rows) else "STOP"
    write_json(args.output_dir / "exact-pc-scope-summary.json",
               {"schema": "sr_exact_pc_scope_v1", "decision": decision, "libraries": rows})
    for row in rows:
        print(f"sr-exact-pc-scope library={row['library']} exact_pcs={row['exact_pcs']} "
              f"proved={row['proved_instruction_count']} decision={row['decision']}")
    return 0 if decision == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
