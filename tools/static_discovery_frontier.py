"""Read-only, bounded diagnostics for one retained static discovery frontier.

Disassembly of unexplained bytes is diagnostic only, never entry/state evidence.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import re

import capstone
from capstone import arm_const
from elftools.elf.elffile import ELFFile

from armport.extract_instructions import _writes_pc_indirectly


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("scan", type=Path)
    parser.add_argument("--examples", type=int, default=2)
    parser.add_argument("--baseline", type=Path)
    args = parser.parse_args()
    with args.elf.open("rb") as handle:
        elf = ELFFile(handle)
        sections = {
            i: (int(section["sh_addr"]), section.data())
            for i, section in enumerate(elf.iter_sections())
            if int(section["sh_flags"]) & 4
        }
    with (args.scan / "rejected_decode.jsonl").open() as handle:
        rejected = [json.loads(line) for line in handle if line.strip()]
    with (args.scan / "executable-ownership.json").open() as handle:
        ownership = json.load(handle)["denominator"]
    print("ownership", " ".join(f"{key}={value}" for key, value in ownership["byte_counts"].items()),
          f"complete={ownership['complete']}")
    if args.baseline:
        def starts(path):
            result = set()
            with (path / "functions.jsonl").open() as handle:
                for line in handle:
                    boundary = json.loads(line)["extraction_evidence"]["boundary"]
                    result.add((boundary["section_index"], boundary["section_offset"]))
            return result
        old, current = starts(args.baseline), starts(args.scan)
        print(f"accepted={len(current)} baseline={len(old)} gained={len(current-old)} regressions={len(old-current)}")
        if old-current:
            raise SystemExit("STOP: accepted-entry regression")
    groups: dict[str, list] = {}
    indirect: Counter[str] = Counter()
    for record in rejected:
        evidence = record.get("entry_evidence", {})
        mode = evidence.get("entry_mode_proof", {}).get("selected_mode")
        reason = record["reason"]
        category = (
            "unknown_state" if mode is None else
            "indirect" if "indirect control" in reason else
            "data_conflict" if "embedded data" in reason else
            "unexplained" if "unexplained range" in reason else
            "boundary" if "falls through" in reason else "other"
        )
        groups.setdefault(category, []).append(record)
    for category, items in sorted(groups.items()):
        total = sum(r.get("entry_evidence", {}).get("boundary", {}).get("size", 0) for r in items)
        print(f"class={category} candidates={len(items)} bytes={total}")
        if category == "unknown_state":
            continue
        for ordinal, record in enumerate(sorted(items, key=lambda r: -r["entry_evidence"]["boundary"]["size"])):
            evidence = record["entry_evidence"]
            boundary = evidence["boundary"]
            mode = evidence["entry_mode_proof"]["selected_mode"]
            base, raw = sections[boundary["section_index"]]
            start = boundary["section_offset"]
            size = boundary["size"]
            decoder = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB if mode == "thumb" else capstone.CS_MODE_ARM)
            decoder.detail = True
            focus = 0
            if category == "indirect":
                for region in evidence.get("regions", []):
                    if region["kind"] != "code":
                        continue
                    offset = start + region["offset"]
                    for instruction in decoder.disasm(raw[offset:offset+region["size"]], base+offset):
                        if _writes_pc_indirectly(instruction, arm_const):
                            indirect[f"{instruction.mnemonic} {instruction.op_str}"] += 1
                            focus = instruction.address - base - start
            else:
                match = re.search(r"offset (\d+)", record["reason"])
                focus = int(match[1]) if match else max(0, size-4)
            if ordinal >= args.examples:
                continue
            print(f"  example={record.get('symbol')} mode={mode} rva={base+start:#x} size={size} focus={focus} reason={record['reason']}")
            low = max(0, focus-24)
            high = min(size, focus+40)
            print(f"    bytes@{low}: {raw[start+low:start+high].hex()}")
            for instruction in decoder.disasm(raw[start+low:start+high], base+start+low):
                print(f"    +{instruction.address-base-start:5d} {instruction.mnemonic} {instruction.op_str}")
    for shape, count in indirect.most_common(16):
        print(f"indirect_shape count={count} {shape}")


if __name__ == "__main__":
    main()
