"""Deterministic cross-backend exact-PC coverage accounting.

The accepted backend artifacts remain independent.  This module only joins
their exact source instruction keys against an explicitly supplied structural
set; it never creates acceptance evidence.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any

from .io import read_json, read_jsonl, sha256_file


ExactPC = tuple[int, str, int]


class CoverageUnionError(ValueError):
    """A coverage input is ambiguous or violates its structural boundary."""


def normalize_isa(value: str) -> str:
    normalized = str(value).strip().lower()
    if normalized in {"thumb", "thumb1", "thumb2", "t16", "t32"}:
        return "thumb"
    if normalized in {"arm", "a32"}:
        return "arm"
    raise CoverageUnionError(f"unsupported ISA state {value!r}")


def input_identity(path: Path) -> dict[str, str]:
    return {"path": str(path.resolve()), "sha256": sha256_file(path)}


def executable_sections(path: Path) -> dict[int, dict[str, int | str]]:
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError as error:  # pragma: no cover - package dependency
        raise CoverageUnionError("pyelftools is required") from error

    result: dict[int, dict[str, int | str]] = {}
    with path.open("rb") as handle:
        elf = ELFFile(handle)
        for index, section in enumerate(elf.iter_sections()):
            if int(section["sh_flags"]) & 0x4:
                result[index] = {
                    "name": section.name,
                    "address": int(section["sh_addr"]),
                    "offset": int(section["sh_offset"]),
                    "size": int(section["sh_size"]),
                }
    if not result:
        raise CoverageUnionError(f"{path} has no executable sections")
    return result


def _checked_add(
    result: set[ExactPC],
    by_rva: dict[int, tuple[str, int]],
    key: ExactPC,
    *,
    source: str,
) -> None:
    rva, isa, size = key
    if rva < 0 or size not in {2, 4}:
        raise CoverageUnionError(f"invalid exact-PC key in {source}")
    previous = by_rva.get(rva)
    current = (isa, size)
    if previous is not None and previous != current:
        raise CoverageUnionError(
            f"conflicting ISA/size for RVA 0x{rva:x} in {source}"
        )
    by_rva[rva] = current
    result.add(key)


def validated_exact_pcs(keys: Iterable[ExactPC], *, source: str) -> set[ExactPC]:
    result: set[ExactPC] = set()
    by_rva: dict[int, tuple[str, int]] = {}
    for rva, isa, size in keys:
        _checked_add(
            result,
            by_rva,
            (int(rva), normalize_isa(isa), int(size)),
            source=source,
        )
    return result


def load_structural_exact_pcs(path: Path) -> set[ExactPC]:
    return validated_exact_pcs(
        (
            (int(row["rva"]), str(row.get("mode") or row.get("isa")), int(row["size"]))
            for row in read_jsonl(path)
        ),
        source=str(path),
    )


def load_mproj_accepted_units(path: Path) -> set[ExactPC]:
    def keys() -> Iterator[ExactPC]:
        for unit in read_jsonl(path):
            for instruction in unit.get("source_instructions", []):
                yield (
                    int(str(instruction["guest_pc"]), 0),
                    normalize_isa(str(instruction["isa_state"])),
                    int(instruction["size"]),
                )

    return validated_exact_pcs(keys(), source=str(path))


def _resolve_rvas(
    rvas: Iterable[int], structural: set[ExactPC], *, source: str
) -> set[ExactPC]:
    by_rva: dict[int, list[ExactPC]] = {}
    for key in structural:
        by_rva.setdefault(key[0], []).append(key)
    result: list[ExactPC] = []
    for rva in rvas:
        matches = by_rva.get(int(rva), [])
        if len(matches) != 1:
            raise CoverageUnionError(
                f"{source} RVA 0x{int(rva):x} has {len(matches)} structural matches"
            )
        result.append(matches[0])
    return validated_exact_pcs(result, source=source)


def load_dynarmic_accepted(path: Path, structural: set[ExactPC]) -> set[ExactPC]:
    record = read_json(path)
    rows = record.get("source_instruction_keys")
    if not isinstance(rows, list):
        raise CoverageUnionError(f"{path} has no source_instruction_keys")
    exact: list[ExactPC] = []
    rvas: list[int] = []
    for row in rows:
        if not isinstance(row, list) or len(row) not in {2, 4}:
            raise CoverageUnionError(f"malformed Dynarmic key in {path}")
        if len(row) == 4:
            exact.append((int(row[1]), normalize_isa(str(row[2])), int(row[3])))
        else:
            rvas.append(int(row[1]))
    result = validated_exact_pcs(exact, source=str(path))
    result.update(_resolve_rvas(rvas, structural, source=str(path)))
    return validated_exact_pcs(result, source=str(path))


def packet_exact_pcs(
    packet: Mapping[str, Any], sections: Mapping[int, Mapping[str, int | str]]
) -> list[ExactPC]:
    evidence = packet.get("extraction_evidence") or {}
    boundary = evidence.get("boundary") or {}
    section_index = int(boundary["section_index"])
    section = sections.get(section_index)
    if section is None:
        raise CoverageUnionError(
            f"packet {packet.get('function_id')} names missing executable section"
        )
    base = int(section["address"]) + int(boundary["section_offset"])
    isa = normalize_isa(str(packet["source_isa"]))
    return [
        (base + int(item["offset"]), isa, int(item["size"]))
        for item in packet.get("instructions", [])
    ]


def load_packets(path: Path) -> list[dict[str, Any]]:
    return list(read_jsonl(path))


def packet_index(
    packets: Iterable[Mapping[str, Any]], sections: Mapping[int, Mapping[str, int | str]]
) -> tuple[dict[str, dict[int, ExactPC]], set[ExactPC]]:
    by_function: dict[str, dict[int, ExactPC]] = {}
    all_keys: list[ExactPC] = []
    for packet in packets:
        function_id = str(packet["function_id"])
        instructions = list(packet.get("instructions", []))
        keys = packet_exact_pcs(packet, sections)
        offsets: dict[int, ExactPC] = {}
        for instruction, key in zip(instructions, keys, strict=True):
            offset = int(instruction["offset"])
            if offset in offsets and offsets[offset] != key:
                raise CoverageUnionError(f"duplicate packet offset in {function_id}")
            offsets[offset] = key
        if function_id in by_function:
            raise CoverageUnionError(f"duplicate packet function {function_id}")
        by_function[function_id] = offsets
        all_keys.extend(keys)
    return by_function, validated_exact_pcs(all_keys, source="packet inventory")


def load_verified_rules(
    path: Path,
    packets_by_function: Mapping[str, Mapping[int, ExactPC]],
) -> set[ExactPC]:
    keys: list[ExactPC] = []
    for row in read_jsonl(path):
        if row.get("engine") != "rules" or row.get("status") != "verified":
            continue
        function_id = str(row.get("function_id") or "")
        offset = int(row["source_offset"])
        key = packets_by_function.get(function_id, {}).get(offset)
        if key is None:
            raise CoverageUnionError(
                f"verified rule row has no packet instruction: {function_id}+{offset}"
            )
        if int(row["source_size"]) != key[2]:
            raise CoverageUnionError("verified rule row size differs from packet")
        keys.append(key)
    return validated_exact_pcs(keys, source=str(path))


def load_scope_exact_pcs(
    path: Path, packet_keys: set[ExactPC]
) -> set[ExactPC]:
    scope = read_json(path)
    rows = scope.get("eligible_source_instructions")
    if not isinstance(rows, list):
        raise CoverageUnionError(f"{path} has no eligible_source_instructions")
    by_pair = {(key[0], key[1]): key for key in packet_keys}
    result: list[ExactPC] = []
    for row in rows:
        pair = (int(row[0]), normalize_isa(str(row[1])))
        key = by_pair.get(pair)
        if key is None:
            raise CoverageUnionError(
                f"coverage-scope PC 0x{pair[0]:x}/{pair[1]} is absent from packets"
            )
        result.append(key)
    return validated_exact_pcs(result, source=str(path))


def ensure_within_structural_set(
    backend: str, keys: set[ExactPC], structural: set[ExactPC]
) -> None:
    outside = keys - structural
    if outside:
        raise CoverageUnionError(
            f"{backend} contains {len(outside)} exact PCs outside the structural set"
        )


def coverage_percentage(exact: int, denominator: int) -> float:
    if denominator <= 0 or not 0 <= exact <= denominator:
        raise CoverageUnionError("invalid coverage fraction")
    return round(exact * 100.0 / denominator, 6)


def role_for_instruction(instruction: Mapping[str, Any]) -> str:
    mnemonic = str(instruction.get("mnemonic") or "").lower()
    base = mnemonic.split(".", 1)[0]
    registers = [
        str(item.get("name") or "").lower()
        for item in instruction.get("operands", [])
        if item.get("type") == "register"
    ]
    call_conditions = {
        "eq", "ne", "lt", "gt", "le", "ge", "hi", "ls", "cc", "cs",
        "mi", "pl", "lo", "hs",
    }
    if base in {"bl", "blx"} or (
        mnemonic.startswith("bl") and mnemonic[2:] in call_conditions
    ):
        return "call"
    if mnemonic.startswith(("push", "vpush")):
        return "prologue"
    if mnemonic.startswith(("pop", "vpop")):
        return "epilogue"
    if mnemonic.startswith("bx") and "lr" in registers:
        return "return"
    if mnemonic.startswith("ldm") and "pc" in registers:
        return "epilogue"
    if mnemonic.startswith("stmdb") and registers[:1] == ["sp"]:
        return "prologue"
    if mnemonic in {"add", "sub"} and registers[:1] == ["sp"]:
        return "sp-adjust"
    return "interior"


def component_for_symbol(symbol: str) -> str:
    if symbol.startswith("hidden_"):
        return "stripped"
    if symbol.startswith(("Curl_", "curl_")):
        return "curl"
    if re.match(r"^_ZN[KVR]*St", symbol) or symbol.startswith("_ZSt"):
        return "libstdc++"
    if re.match(r"^_ZN[KVR]*\d+rgl", symbol) or re.match(r"^_Z\d+rgl_", symbol):
        return "rgl_engine"
    if symbol.startswith("_Z"):
        return "game_cpp"
    return "other_c"


def pairwise_overlaps(backends: Mapping[str, set[ExactPC]]) -> dict[str, int]:
    names = sorted(backends)
    return {
        f"{left}__{right}": len(backends[left] & backends[right])
        for ordinal, left in enumerate(names)
        for right in names[ordinal + 1 :]
    }


def union_of(backends: Mapping[str, set[ExactPC]]) -> set[ExactPC]:
    result: set[ExactPC] = set()
    for keys in backends.values():
        result.update(keys)
    return result
