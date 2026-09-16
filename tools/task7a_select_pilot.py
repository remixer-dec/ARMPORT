#!/usr/bin/env python3
"""Reproduce the bounded Task 7A scalar-VFP pilot selection.

This is a planning check only.  It builds an in-memory four-part-key index and
static single-instruction execution plans; it does not invoke Dynarmic, execute
the corpus, create evidence, or write an identity-bearing artifact.
"""

from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Iterable, Mapping
import gzip
import json
from pathlib import Path
import re
from typing import Any

from elftools.elf.elffile import ELFFile

from armport.io import read_json

if __package__:
    from tools.coverage_funnel.artifacts import require_unchanged, validate_manifest
else:
    from coverage_funnel.artifacts import require_unchanged, validate_manifest


PILOT_LABEL = "arm_scalar_vfp_f32_add_sub_mul"
PILOT_COHORT = "SIMD/FP arithmetic"
PILOT_MNEMONICS = frozenset({"vadd.f32", "vsub.f32", "vmul.f32"})
_S_REGISTER = re.compile(r"s(?:[0-9]|[12][0-9]|3[01])\Z")

ADMITTED = "ADMITTED"
OPCODE_OUTSIDE_SLICE = "A3_OPCODE_OUTSIDE_SLICE"
SOURCE_MODE_OR_WIDTH = "A3_SOURCE_MODE_OR_WIDTH"
OPERAND_FORM = "A3_OPERAND_FORM"
WRITEBACK_UNSUPPORTED = "A3_WRITEBACK_UNSUPPORTED"
DECODE_EFFECT_MISMATCH = "A3_DECODE_EFFECT_MISMATCH"
FPSCR_MODE_UNSUPPORTED = "A3_FPSCR_MODE_UNSUPPORTED"

_ALIAS_PATTERNS = (
    ("s0", "s2", "s4"),
    ("s31", "s31", "s4"),
    ("s30", "s2", "s30"),
    ("s17", "s17", "s17"),
)
_FPSCR_PROFILES = {
    "nearest_default": 0,
    "plus_infinity_flush_to_zero": (1 << 22) | (1 << 24),
    "minus_infinity_default_nan": (2 << 22) | (1 << 25),
    "toward_zero_flush_default_nan_sticky":
        (3 << 22) | (1 << 24) | (1 << 25) | 0x9F,
}
_OPERAND_VALUE_PAIRS = (
    "positive_and_negative_zero",
    "ordinary_exact_normals",
    "ordinary_inexact_normals",
    "overflow_boundary",
    "underflow_boundary",
    "subnormal_inputs",
    "infinity_and_finite",
    "quiet_and_signaling_nan",
)


def verification_matrix() -> tuple[tuple[str, tuple[str, str, str], str, str], ...]:
    """Return the frozen 384-case semantic cross-product for B0/B6."""

    return tuple(
        (operation, aliases, fpscr, values)
        for operation in sorted(PILOT_MNEMONICS)
        for aliases in _ALIAS_PATTERNS
        for fpscr in _FPSCR_PROFILES
        for values in _OPERAND_VALUE_PAIRS
    )


def classify_initial_fpscr(fpscr: int) -> str:
    """Reject trapping and vector-mode state before helper invocation."""

    if type(fpscr) is not int or not 0 <= fpscr <= 0xFFFF_FFFF:
        return FPSCR_MODE_UNSUPPORTED
    exception_enable_mask = (1 << 15) | (0x1F << 8)
    vector_mode_mask = (0x7 << 16) | (0x3 << 20)
    if fpscr & (exception_enable_mask | vector_mode_mask):
        return FPSCR_MODE_UNSUPPORTED
    return ADMITTED


def classify_instruction(
    instruction: Mapping[str, Any], *, source_isa: str
) -> str:
    """Apply the frozen semantic operand/state admission boundary."""

    mnemonic = str(instruction.get("mnemonic", ""))
    if mnemonic not in PILOT_MNEMONICS:
        return OPCODE_OUTSIDE_SLICE
    if source_isa != "arm" or instruction.get("size") != 4:
        return SOURCE_MODE_OR_WIDTH
    operands = instruction.get("operands")
    if not isinstance(operands, list) or len(operands) != 3:
        return OPERAND_FORM
    if any(
        not isinstance(operand, Mapping)
        or operand.get("type") != "register"
        or not _S_REGISTER.fullmatch(str(operand.get("name", "")))
        for operand in operands
    ):
        return OPERAND_FORM
    if instruction.get("writeback") is not False:
        return WRITEBACK_UNSUPPORTED
    names = [str(operand["name"]) for operand in operands]
    reads = instruction.get("registers_read")
    writes = instruction.get("registers_written")
    if (
        not isinstance(reads, list)
        or not isinstance(writes, list)
        or set(map(str, reads)) != set(names[1:])
        or list(map(str, writes)) != [names[0]]
    ):
        return DECODE_EFFECT_MISMATCH
    return ADMITTED


def build_execution_plan(
    *, key: tuple[str, int, str, int], instruction: Mapping[str, Any], code: bytes
) -> dict[str, Any]:
    """Build one bounded, dependency-free instruction execution plan."""

    operands = tuple(str(item["name"]) for item in instruction["operands"])
    return {
        "candidate": PILOT_LABEL,
        "source_key": key,
        "source_code": bytes(code),
        "operation": str(instruction["mnemonic"]),
        "operands": operands,
        "source_order": (key,),
        "state_reads": tuple(dict.fromkeys((*operands[1:], "fpscr"))),
        "state_writes": (operands[0], "fpscr"),
        "observable_projection": (
            "s0-s31",
            "fpscr",
            "r0-r15",
            "cpsr_nzcv",
        ),
        "initial_state_profiles": tuple(_FPSCR_PROFILES),
        "operand_value_pairs": _OPERAND_VALUE_PAIRS,
        "reset": "fresh_engine_and_zeroed_state_per_case",
        "entry": "source_instruction",
        "exits": ("next_source_instruction",),
        "memory": "none",
        "faults": "none",
        "runtime_calls": (),
        "target_mapping": "one_source_key_to_one_nonempty_target_range",
        "verification_provider": "fresh_unicorn_arm_and_arm64",
        "dependencies": (),
    }


def validate_execution_plan(plan: Mapping[str, Any]) -> None:
    expected = {
        "candidate",
        "source_key",
        "source_code",
        "operation",
        "operands",
        "source_order",
        "state_reads",
        "state_writes",
        "observable_projection",
        "initial_state_profiles",
        "operand_value_pairs",
        "reset",
        "entry",
        "exits",
        "memory",
        "faults",
        "runtime_calls",
        "target_mapping",
        "verification_provider",
        "dependencies",
    }
    if set(plan) != expected or plan["candidate"] != PILOT_LABEL:
        raise ValueError("TASK7A_PLAN_SCHEMA")
    key = plan["source_key"]
    if (
        not isinstance(key, tuple)
        or len(key) != 4
        or not isinstance(key[0], str)
        or type(key[1]) is not int
        or key[2] != "arm"
        or key[3] != 4
    ):
        raise ValueError("TASK7A_PLAN_SOURCE_KEY")
    if plan["source_order"] != (key,) or len(plan["source_code"]) != 4:
        raise ValueError("TASK7A_PLAN_SOURCE_BYTES")
    if plan["operation"] not in PILOT_MNEMONICS:
        raise ValueError("TASK7A_PLAN_OPERATION")
    operands = plan["operands"]
    if len(operands) != 3 or any(not _S_REGISTER.fullmatch(item) for item in operands):
        raise ValueError("TASK7A_PLAN_OPERANDS")
    if plan["state_writes"] != (operands[0], "fpscr"):
        raise ValueError("TASK7A_PLAN_STATE")
    if (
        plan["initial_state_profiles"] != tuple(_FPSCR_PROFILES)
        or any(classify_initial_fpscr(value) != ADMITTED for value in _FPSCR_PROFILES.values())
        or plan["operand_value_pairs"] != _OPERAND_VALUE_PAIRS
        or plan["reset"] != "fresh_engine_and_zeroed_state_per_case"
    ):
        raise ValueError("TASK7A_PLAN_INITIAL_STATE")
    if (
        plan["entry"] != "source_instruction"
        or plan["exits"] != ("next_source_instruction",)
        or plan["memory"] != "none"
        or plan["faults"] != "none"
        or plan["runtime_calls"]
        or plan["target_mapping"] != "one_source_key_to_one_nonempty_target_range"
        or plan["verification_provider"] != "fresh_unicorn_arm_and_arm64"
        or plan["dependencies"]
    ):
        raise ValueError("TASK7A_PLAN_BOUNDARY")


def validate_dependency_closure(
    plans: Mapping[tuple[str, int, str, int], Mapping[str, Any]]
) -> None:
    labels = set(plans)
    for key, plan in plans.items():
        dependencies = plan.get("dependencies")
        if not isinstance(dependencies, tuple):
            raise ValueError("TASK7A_PLAN_DEPENDENCIES")
        if set(dependencies) - labels:
            raise ValueError("TASK7A_PLAN_DEPENDENCY_MISSING")
        if key in dependencies:
            raise ValueError("TASK7A_PLAN_DEPENDENCY_CYCLE")


def _accepted_keys(path: Path, source_identity: str) -> set[tuple[str, int, str, int]]:
    result: set[tuple[str, int, str, int]] = set()
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        for line in stream:
            record = json.loads(line)
            if record.get("source_sha256") != source_identity:
                raise ValueError("TASK7A_ACCEPTED_SOURCE_BOUNDARY")
            for instruction in record["source_instructions"]:
                guest_pc = instruction["guest_pc"]
                result.add(
                    (
                        source_identity,
                        int(guest_pc, 0) if isinstance(guest_pc, str) else int(guest_pc),
                        str(instruction["isa_state"]),
                        int(instruction["size"]),
                    )
                )
    return result


def _cohort_contract(path: Path) -> tuple[dict[str, int], int, int]:
    report = read_json(path)
    rows = [row for row in report["instruction_cohorts"] if row["cohort"] == PILOT_COHORT]
    if len(rows) != 1:
        raise ValueError("TASK7A_COHORT_MISSING")
    row = rows[0]
    counts = {
        str(item["instruction_type"]): int(item["exact_pcs"])
        for item in row["instruction_types"]
    }
    if sum(counts.values()) != int(row["exact_pcs"]):
        raise ValueError("TASK7A_COHORT_ACCOUNTING")
    return counts, int(row["exact_pcs"]), int(report["uncovered_exact_pcs"])


def _decode_matches(
    *, code: bytes, guest_pc: int, mnemonic: str, operands: tuple[str, ...]
) -> bool:
    import capstone

    decoder = capstone.Cs(
        capstone.CS_ARCH_ARM,
        capstone.CS_MODE_ARM | capstone.CS_MODE_LITTLE_ENDIAN,
    )
    decoder.detail = True
    decoded = tuple(decoder.disasm(code, guest_pc, count=1))
    if len(decoded) != 1 or decoded[0].size != 4 or decoded[0].mnemonic != mnemonic:
        return False
    names = tuple(decoded[0].reg_name(item.reg) for item in decoded[0].operands)
    return names == operands


def build_selection(
    *,
    manifest_path: Path,
    cohort_path: Path,
    reverse_packets: bool = False,
    validate_inputs: bool = True,
) -> dict[str, Any]:
    """Build and validate the exact candidate index and all static plans."""

    manifest = read_json(manifest_path)
    if manifest.get("schema_version") != 1 or manifest.get("family") != "helper-only":
        raise ValueError("TASK7A_MANIFEST_SCHEMA")
    if len(manifest.get("libraries", ())) != 1:
        raise ValueError("TASK7A_LIBRARY_COUNT")
    stamps = validate_manifest(manifest) if validate_inputs else None
    item = manifest["libraries"][0]
    artifacts = item["artifacts"]
    source_identity = str(artifacts["source"]["sha256"])
    source_path = Path(artifacts["source"]["path"])
    packet_path = Path(artifacts["packets"]["path"])
    accepted_path = Path(artifacts["accepted_units"]["path"])
    scope_path = Path(artifacts["coverage_scope"]["path"])

    scope = read_json(scope_path)
    if scope.get("source_sha256") != source_identity or scope.get("library") != item["library"]:
        raise ValueError("TASK7A_SCOPE_BOUNDARY")
    corpus = {
        (source_identity, int(pc), str(isa), int(size))
        for pc, isa, size in scope["eligible_source_instructions"]
    }
    accepted = _accepted_keys(accepted_path, source_identity)
    if not accepted <= corpus:
        raise ValueError("TASK7A_ACCEPTED_OUTSIDE_SCOPE")

    expected_types, expected_broad_marginal, remaining_denominator = _cohort_contract(
        cohort_path
    )
    packet_records = list(_json_lines(packet_path))
    if reverse_packets:
        packet_records.reverse()

    index: dict[tuple[str, int, str, int], dict[str, Any]] = {}
    with source_path.open("rb") as source_stream:
        elf = ELFFile(source_stream)
        for packet in packet_records:
            boundary = packet["extraction_evidence"]["boundary"]
            section = elf.get_section(int(boundary["section_index"]))
            if section is None:
                raise ValueError("TASK7A_PACKET_SECTION")
            section_offset = int(boundary["section_offset"])
            base = int(section["sh_addr"]) + section_offset
            source_isa = "thumb" if str(packet["source_isa"]).startswith("thumb") else "arm"
            section_data = section.data()
            for instruction in packet["instructions"]:
                mnemonic = str(instruction["mnemonic"])
                if mnemonic not in expected_types:
                    continue
                offset = int(instruction["offset"])
                size = int(instruction["size"])
                key = (source_identity, base + offset, source_isa, size)
                if key in index:
                    raise ValueError("TASK7A_DUPLICATE_INSTRUCTION_KEY")
                start = section_offset + offset
                code = section_data[start : start + size]
                if len(code) != size:
                    raise ValueError("TASK7A_SOURCE_BYTES")
                reason = classify_instruction(instruction, source_isa=source_isa)
                index[key] = {
                    "mnemonic": mnemonic,
                    "reason": reason,
                    "instruction": instruction,
                    "code": code,
                }

    broad = set(index) & corpus
    broad_marginal = broad - accepted
    observed_types = Counter(index[key]["mnemonic"] for key in broad_marginal)
    if dict(sorted(observed_types.items())) != dict(sorted(expected_types.items())):
        raise ValueError("TASK7A_COHORT_JOIN_DIFFERS")
    if len(broad_marginal) != expected_broad_marginal:
        raise ValueError("TASK7A_COHORT_MARGINAL_DIFFERS")
    if len(corpus - accepted) != remaining_denominator:
        raise ValueError("TASK7A_REMAINING_DENOMINATOR_DIFFERS")

    selected = {key for key in broad if index[key]["reason"] == ADMITTED}
    plans = {}
    for key in sorted(selected):
        row = index[key]
        plan = build_execution_plan(
            key=key, instruction=row["instruction"], code=row["code"]
        )
        validate_execution_plan(plan)
        if not _decode_matches(
            code=plan["source_code"],
            guest_pc=key[1],
            mnemonic=plan["operation"],
            operands=plan["operands"],
        ):
            raise ValueError("TASK7A_PLAN_DECODE_DIFFERS")
        plans[key] = plan
    validate_dependency_closure(plans)

    marginal = selected - accepted
    reasons = Counter(index[key]["reason"] for key in broad_marginal)
    operations = Counter(index[key]["mnemonic"] for key in marginal)
    summary = {
        "candidate": PILOT_LABEL,
        "broad_raw_exact_pcs": len(broad),
        "broad_accepted_overlap_exact_pcs": len(broad & accepted),
        "broad_marginal_exact_pcs": len(broad_marginal),
        "selected_raw_exact_pcs": len(selected),
        "selected_accepted_overlap_exact_pcs": len(selected & accepted),
        "selected_marginal_exact_pcs": len(marginal),
        "remaining_denominator_exact_pcs": len(corpus - accepted),
        "execution_plans": len(plans),
        "plan_dependencies": sum(len(plan["dependencies"]) for plan in plans.values()),
        "verification_cases": len(verification_matrix()),
        "diagnosis_complete": sum(reasons.values()) == len(broad_marginal),
        "reason_counts": dict(sorted(reasons.items())),
        "operation_marginal_counts": dict(sorted(operations.items())),
    }
    if stamps is not None:
        require_unchanged(stamps)
    return {"summary": summary, "order_key": _stable_summary(summary)}


def _json_lines(path: Path) -> Iterable[dict[str, Any]]:
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as stream:
        for line in stream:
            yield json.loads(line)


def _stable_summary(summary: Mapping[str, Any]) -> str:
    return json.dumps(summary, sort_keys=True, separators=(",", ":"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("cohorts", type=Path)
    args = parser.parse_args(argv)
    manifest = read_json(args.manifest)
    stamps = validate_manifest(manifest)
    forward = build_selection(
        manifest_path=args.manifest,
        cohort_path=args.cohorts,
        validate_inputs=False,
    )
    reverse = build_selection(
        manifest_path=args.manifest,
        cohort_path=args.cohorts,
        reverse_packets=True,
        validate_inputs=False,
    )
    require_unchanged(stamps)
    if forward["order_key"] != reverse["order_key"]:
        raise ValueError("TASK7A_ORDER_DEPENDENT")
    summary = forward["summary"]
    print(
        " ".join(
            (
                f"candidate={summary['candidate']}",
                f"broad={summary['broad_marginal_exact_pcs']}",
                f"selected={summary['selected_marginal_exact_pcs']}",
                f"remaining={summary['remaining_denominator_exact_pcs']}",
                f"plans={summary['execution_plans']}",
                f"dependencies={summary['plan_dependencies']}",
                f"verification_cases={summary['verification_cases']}",
                f"diagnosis_complete={str(summary['diagnosis_complete']).lower()}",
                "order_stable=true",
            )
        )
    )
    for reason, count in summary["reason_counts"].items():
        print(f"reason={reason} count={count}")
    for operation, count in summary["operation_marginal_counts"].items():
        print(f"operation={operation} marginal_exact_pcs={count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
