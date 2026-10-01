"""Use one known-good function from a paired AArch64 sample as a model oracle."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

SELECTED_SYMBOL = "Java_androidx_datastore_core_NativeSharedCounter_nativeGetCounterValue"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--elf", type=Path, required=True)
    args = parser.parse_args()
    request = json.load(sys.stdin)
    task = request.get("task")
    if task == "plan_layouts":
        print(json.dumps(_plan_legacy_layouts(request)))
        return 0
    if task != "translate_function":
        print(json.dumps({"status": "failed", "reason": f"unexpected task {task}"}))
        return 0
    if request["function"]["symbol"] != SELECTED_SYMBOL:
        print(
            json.dumps(
                {
                    "status": "failed",
                    "reason": "oracle intentionally covers one reloc-free function",
                }
            )
        )
        return 0
    assembly = _extract_reassemblable_function(args.elf, SELECTED_SYMBOL)
    print(
        json.dumps(
            {
                "status": "translated",
                "analysis": {
                    "function_kind": "atomic_load",
                    "argument_roles": {"r0": "pointer"},
                    "control_flow_changes": [],
                    "layout_facts_used": [
                        item["object_family"]
                        for item in request.get("frozen_layout_facts", [])
                    ],
                    "assumptions": [],
                },
                "assembly": assembly,
                "model_metadata": {
                    "oracle_elf": str(args.elf),
                    "oracle_symbol": SELECTED_SYMBOL,
                },
            }
        )
    )
    return 0


def _plan_legacy_layouts(request: dict[str, Any]) -> dict[str, Any]:
    families = []
    for ordinal, candidate in enumerate(
        request["layout_candidates"].get("object_candidates", []), 1
    ):
        fields = [
            {
                "armv7_offset": int(field["armv7_offset"]),
                "aarch64_offset": int(field["armv7_offset"]),
                "role": str(field.get("suggested_role", "unknown")),
                "confidence": float(field.get("confidence", 0.0)),
            }
            for field in candidate.get("fields", [])
        ]
        families.append(
            {
                "object_family": f"sample_oracle_{ordinal}",
                "source_candidates": [candidate["candidate_id"]],
                "outcome": "legacy_layout",
                "fields": fields,
                "armv7_size": None,
                "aarch64_size": None,
                "assumptions": ["sample oracle preserves observed offsets"],
            }
        )
    return {
        "status": "planned",
        "object_families": families,
        "unresolved_candidates": [],
    }


def _extract_reassemblable_function(elf: Path, symbol: str) -> str:
    completed = subprocess.run(
        ["objdump", "-d", f"--disassemble={symbol}", str(elf)],
        text=True,
        capture_output=True,
        check=True,
        timeout=30,
    )
    header = re.compile(rf"<{re.escape(symbol)}(?:@@Base)?>:")
    instruction = re.compile(
        r"^\s*[0-9a-f]+:\s+[0-9a-f]{8}\s+([a-z0-9.]+)(?:\s+(.*?))?\s*$",
        re.I,
    )
    active = False
    lines: list[str] = []
    for line in completed.stdout.splitlines():
        if header.search(line):
            active = True
            continue
        if not active:
            continue
        match = instruction.match(line)
        if match:
            mnemonic = match.group(1)
            operands = (match.group(2) or "").split("//", 1)[0].rstrip()
            # Objdump prints a linked direct branch as
            # ``1140 <symbol@plt>``. Preserve its symbolic dependency in the
            # relocatable oracle object instead of baking in the paired
            # image's original address.
            if mnemonic in {"b", "bl"}:
                target = re.fullmatch(
                    r"[0-9a-f]+\s+<([^<>]+?)(?:@plt)?>", operands, re.I,
                )
                if target is not None:
                    operands = target.group(1)
            lines.append(f"    {mnemonic}" + (f" {operands}" if operands else ""))
        elif lines and not line.strip():
            break
    if not lines:
        raise RuntimeError(f"objdump did not find {symbol}")
    return (
        ".text\n.p2align 2\n"
        f".global {symbol}\n.type {symbol}, %function\n{symbol}:\n"
        + "\n".join(lines)
        + f"\n.size {symbol}, .-{symbol}\n"
    )


if __name__ == "__main__":
    raise SystemExit(main())
