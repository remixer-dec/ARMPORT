"""Audit existing entries against symbolized runtime archive objects.

This reports candidate build correspondences only. Relocation validation is a
separate requirement before any correspondence can become ISA-state evidence.
"""
from __future__ import annotations

import argparse
import base64
from collections import Counter, defaultdict
import io
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection
from armport.io import read_jsonl


def members(raw: bytes):
    if raw.startswith(b"!<arch>\n"):
        data = raw
    else:
        data = base64.b64decode(raw, validate=False)
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("not an ar archive")
    cursor, names = 8, b""
    while cursor < len(data):
        header = data[cursor:cursor+60]
        if len(header) != 60 or header[58:60] != b"`\n":
            raise ValueError("invalid ar member header")
        size = int(header[48:58])
        name = header[:16].decode().strip()
        content = data[cursor+60:cursor+60+size]
        cursor += 60+size+(size % 2)
        if name == "//":
            names = content
        elif name == "/":
            continue
        else:
            if name.startswith("/"):
                name = names[int(name[1:]):].split(b"/\n", 1)[0].decode()
            yield name.rstrip("/"), content


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("scan", type=Path)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--all-entries", action="store_true")
    parser.add_argument("--include-known-state", action="store_true",
                        help="also match rejected functions whose ISA state is already proved")
    parser.add_argument(
        "--allow-contained-functions",
        action="store_true",
        help=(
            "allow a complete archive function to occupy a prefix of an exact "
            "candidate boundary; the full symbol still has to match"
        ),
    )
    parser.add_argument(
        "--minimum-fixed-bytes",
        type=int,
        default=4,
        help="minimum immutable bytes required from one archive symbol",
    )
    args = parser.parse_args()
    if args.minimum_fixed_bytes < 4:
        parser.error("--minimum-fixed-bytes must be at least 4")
    with args.elf.open("rb") as handle:
        elf = ELFFile(handle)
        sections = {i: (int(s["sh_addr"]), s.data()) for i, s in enumerate(elf.iter_sections()) if int(s["sh_flags"]) & 4}
    candidates = {}
    rejected_path = args.scan / "rejected_decode.jsonl"
    if not rejected_path.exists():
        rejected_path = rejected_path.with_suffix('.jsonl.gz')
    for record in read_jsonl(rejected_path):
        evidence = record.get("entry_evidence", {})
        if (not args.all_entries and not args.include_known_state
                and evidence.get("entry_mode_proof", {}).get("selected_mode") is not None):
            continue
        boundary = evidence["boundary"]
        candidates[(boundary["section_index"], boundary["section_offset"])] = boundary["size"]
    if args.all_entries:
        functions_path = args.scan / "functions.jsonl"
        if not functions_path.exists():
            functions_path = functions_path.with_suffix('.jsonl.gz')
        for record in read_jsonl(functions_path):
            boundary = record["extraction_evidence"]["boundary"]
            candidates[(boundary["section_index"], boundary["section_offset"])] = boundary["size"]
    matches = defaultdict(list)
    relocation_types = Counter()
    functions = objects = 0
    for name, content in members(args.archive.read_bytes()):
        if not content.startswith(b"\x7fELF"):
            continue
        obj = ELFFile(io.BytesIO(content))
        if obj.header["e_machine"] != "EM_ARM":
            continue
        objects += 1
        relocations = defaultdict(list)
        for section in obj.iter_sections():
            if isinstance(section, RelocationSection):
                relocations[int(section["sh_info"])].extend(section.iter_relocations())
        for symbols in obj.iter_sections():
            if not isinstance(symbols, SymbolTableSection):
                continue
            for symbol in symbols.iter_symbols():
                index, size = symbol["st_shndx"], int(symbol["st_size"])
                if symbol["st_info"]["type"] != "STT_FUNC" or not isinstance(index, int) or size <= 0:
                    continue
                section = obj.get_section(index)
                if not int(section["sh_flags"]) & 4:
                    continue
                functions += 1
                start = int(symbol["st_value"]) & ~1
                raw = section.data()[start:start+size]
                variable = set()
                rels = []
                for relocation in relocations[index]:
                    offset = int(relocation["r_offset"])-start
                    if 0 <= offset < size:
                        variable.update(range(offset, min(offset+4, size)))
                        kind = int(relocation["r_info_type"])
                        rels.append((offset, kind))
                        relocation_types[kind] += 1
                fixed = []
                low = 0
                for i in range(size+1):
                    if i == size or i in variable:
                        if low < i:
                            fixed.append((low, raw[low:i]))
                        low = i+1
                if not fixed:
                    continue
                anchor_offset, anchor = max(fixed, key=lambda p: len(p[1]))
                fixed_size = size-len(variable)
                if len(anchor) < 4 or fixed_size < args.minimum_fixed_bytes:
                    continue
                for section_index, (_address, source) in sections.items():
                    cursor = 0
                    while True:
                        hit = source.find(anchor, cursor)
                        if hit < 0:
                            break
                        cursor = hit+1
                        target = hit-anchor_offset
                        if (section_index, target) not in candidates:
                            continue
                        candidate_size = candidates[(section_index, target)]
                        if (
                            size != candidate_size
                            and not (
                                args.allow_contained_functions
                                and size < candidate_size
                            )
                        ):
                            continue
                        if not all(source[target+offset:target+offset+len(chunk)] == chunk for offset, chunk in fixed):
                            continue
                        matches[(section_index, target)].append({
                            "member": name, "symbol": symbol.name,
                            "reference_section": index, "reference_offset": start,
                            "mode": "thumb" if int(symbol["st_value"]) & 1 else "arm",
                            "size": size, "relocations": rels,
                            "fixed_bytes": fixed_size,
                            "candidate_boundary_size": candidate_size,
                        })
    modes = Counter()
    for key, choices in matches.items():
        selected = {item["mode"] for item in choices}
        modes[next(iter(selected)) if len(selected) == 1 else "conflict"] += 1
    relation = "contained" if args.allow_contained_functions else "exact"
    print(f"archive={args.archive.name} relation={relation} objects={objects} functions={functions} unknown={len(candidates)} candidate_matches={len(matches)} modes={dict(modes)}")
    print("relocation_types", " ".join(f"{kind}:{count}" for kind, count in relocation_types.most_common()))
    for key, choices in sorted(matches.items())[:8]:
        print(f"  section={key[0]} offset={key[1]} alternatives={len(choices)} symbol={choices[0]['symbol']} fixed_bytes={choices[0]['fixed_bytes']}")
    if args.output:
        with args.output.open("x") as handle:
            for (section, offset), choices in sorted(matches.items()):
                handle.write(json.dumps({"section_index": section, "section_offset": offset, "matches": choices}, sort_keys=True)+"\n")


if __name__ == "__main__":
    main()
