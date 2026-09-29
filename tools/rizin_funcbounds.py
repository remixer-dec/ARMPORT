#!/usr/bin/env python3
"""Normalize a retained Rizin function analysis into conservative TSV bounds."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("analysis", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--type",
        dest="function_type",
        default="sym",
        choices=("sym", "fcn", "loc"),
        help="Rizin function confidence class to retain (default: sym)",
    )
    args = parser.parse_args()

    with args.elf.open("rb") as handle:
        elf = ELFFile(handle)
        executable = [
            (
                int(section["sh_addr"]),
                int(section["sh_addr"]) + int(section["sh_size"]),
            )
            for section in elf.iter_sections()
            if int(section["sh_flags"]) & 0x4 and section.name != ".plt"
        ]
        symbol_sizes: dict[int, set[int]] = {}
        for section in elf.iter_sections():
            if not hasattr(section, "iter_symbols"):
                continue
            for symbol in section.iter_symbols():
                if symbol["st_info"]["type"] != "STT_FUNC":
                    continue
                address = int(symbol["st_value"]) & ~1
                size = int(symbol["st_size"])
                if size > 0:
                    symbol_sizes.setdefault(address, set()).add(size)
    raw = json.loads(args.analysis.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError("Rizin analysis is not a function list")
    rows: dict[int, dict[str, object]] = {}
    for item in raw:
        if not isinstance(item, dict) or item.get("type") != args.function_type:
            continue
        address = int(item.get("offset", -1)) & ~1
        if not any(start <= address < end for start, end in executable):
            continue
        if args.function_type == "sym":
            sizes = symbol_sizes.get(address, set())
            if len(sizes) > 1:
                raise ValueError("ELF has conflicting positive function sizes")
            size = next(iter(sizes), 0)
            source = "rizin_aflj_sym_elf_stt_func"
        else:
            size = int(item.get("size", 0))
            if size <= 0:
                continue
            source = f"rizin_aflj_{args.function_type}"
        if address in rows:
            raise ValueError("Rizin analysis has duplicate retained starts")
        rows[address] = {
            "rva": f"0x{address:x}",
            "size": size,
            "thumb": 1 if int(item.get("bits", 32)) == 16 else 0,
            "source": source,
            "name": str(item.get("name") or ""),
        }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=("rva", "size", "thumb", "source", "name"),
            delimiter="\t",
            lineterminator="\n",
        )
        writer.writeheader()
        writer.writerows(rows[address] for address in sorted(rows))
    print(
        f"retained_type={args.function_type} functions={len(rows)} "
        f"output={args.output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
