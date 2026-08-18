"""Human- and machine-readable compatibility evidence for one run."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from .contracts import COMPATIBILITY_REPORT_SCHEMA_VERSION
from .io import sha256_file

SUPPORTED_FEATURES = [
    "ELF32 little-endian ARM shared objects with exact module boundaries",
    "A32, Thumb-1, and Thumb-2 functions with exact instruction state",
    "direct branches, direct calls, and resolved symbolic imports",
    "whole-function learned translation with one bounded repair",
    "frozen native-LP64, legacy-layout, and opaque outcomes with unsafe consumers rejected",
    "relocation-free constants, numeric globals, BSS, and exact pointer tables",
    "supported init arrays, exports, SONAME, dependencies, and search policy",
    "bounded ARM EABI memory and 32-bit allocation import lowerings",
    "Android NDK assembly/link, ELF audit, and external runtime validation",
]

REJECTED_FEATURES = [
    "uncertain function boundaries or unexplained executable bytes",
    "unresolved indirect control flow, computed jumps, or jump tables",
    "variadic calls without a closed prototype and lowering contract",
    "C++ exception translation or architecture-specific unwind runtimes",
    "SIMD functions in the current scalar translation lanes",
    "unsupported TLS models or unresolved initializer targets",
    "unresolved, mixed, or architecture-dependent data relocations",
    "legacy pointer layouts without a configured low-address arena",
    "partial links as release artifacts",
]


def build_compatibility_report(
    *,
    input_path: Path,
    input_digest: str,
    output_path: Path | None,
    inventory: dict[str, Any],
    functions: list[dict[str, Any]],
    rejected_decode: list[dict[str, Any]],
    failures: list[dict[str, Any]],
    layouts: dict[str, Any],
    module_plan: dict[str, Any],
    release_gates: dict[str, bool],
    loader: dict[str, Any],
    validation: dict[str, Any],
    application: dict[str, Any],
    reproducibility: dict[str, Any],
    translation_coverage: list[dict[str, Any]] | None = None,
    engine_summary: dict[str, Any] | None = None,
    target_profile: dict[str, Any] | None = None,
) -> dict[str, Any]:
    modes = Counter(str(item.get("source_isa")) for item in functions)
    failure_kinds = Counter(str(item.get("status")) for item in failures)
    blocker_kinds = Counter(
        str(item.get("code"))
        for item in inventory.get("eligibility", {}).get("blockers", [])
    )
    layout_outcomes = Counter(
        str(item.get("outcome"))
        for item in layouts.get("object_families", [])
    )
    compatibility_evidence = _compatibility_evidence(
        inventory=inventory,
        functions=functions,
        failures=failures,
        release_gates=release_gates,
        loader=loader,
        validation=validation,
        application=application,
        reproducibility=reproducibility,
        translation_coverage=translation_coverage or [],
        engine_summary=engine_summary or {},
        target_profile=target_profile,
        output_present=bool(output_path and output_path.is_file()),
    )
    return {
        "schema_version": COMPATIBILITY_REPORT_SCHEMA_VERSION,
        "status": "published",
        "input": {
            "path": str(input_path),
            "sha256": input_digest,
            "eligibility": inventory.get("eligibility", {}).get("status"),
        },
        "output": {
            "path": str(output_path) if output_path else None,
            "sha256": (
                sha256_file(output_path)
                if output_path and output_path.is_file()
                else None
            ),
            "size_bytes": (
                output_path.stat().st_size
                if output_path and output_path.is_file()
                else None
            ),
        },
        "capability_boundary": {
            "supported": SUPPORTED_FEATURES,
            "rejected": REJECTED_FEATURES,
        },
        "observed": {
            "source_isa": dict(sorted(modes.items())),
            "functions_accepted": len(functions),
            "decode_rejections": len(rejected_decode),
            "module_sections_reconstructed": len(
                module_plan.get("sections", [])
            ),
            "layout_outcomes": dict(sorted(layout_outcomes.items())),
            "module_blockers": dict(sorted(blocker_kinds.items())),
            "failures": dict(sorted(failure_kinds.items())),
        },
        "validation_ladder": {
            "level_1_loader": loader.get("status"),
            "level_2_3_differential_exported_paths": validation.get("status"),
            "level_4_application_integration": application.get("status"),
            "reproducibility": reproducibility.get("status"),
        },
        "compatibility_evidence": compatibility_evidence,
        "release_gates": dict(sorted(release_gates.items())),
        "release_ready": all(release_gates.values()),
    }


def instruction_family(mnemonic: str) -> str:
    """Return a stable, intentionally broad ARM instruction family."""

    name = mnemonic.lower().split(".", 1)[0]
    if name.startswith("it"):
        return "conditional_execution"
    if name in {
        "b", "bl", "blx", "bx", "cbz", "cbnz", "tbb", "tbh",
        "rfe", "rfeda", "rfedb", "srs", "srsda", "srsdb",
    }:
        return "control_flow"
    if name.startswith(("ldrex", "strex", "ldaex", "stlex", "swp")):
        return "atomic"
    if name in {"push", "pop", "vpush", "vpop"}:
        return "stack"
    if name.startswith(("ldr", "str", "ldm", "stm", "ldrd", "strd")):
        return "memory"
    if name.startswith("v") or name in {"mcr", "mrc", "vmrs", "vmsr"}:
        return "simd_or_floating_point"
    if name in {
        "cmp", "cmn", "tst", "teq", "vcmp", "vcmpe",
    }:
        return "compare_and_flags"
    if name.startswith(("mov", "mvn")) or name in {"adr", "adrl"}:
        return "move_and_constant"
    if name.startswith(("add", "sub", "adc", "sbc", "rsb", "rsc")):
        return "arithmetic"
    if name.startswith(("mul", "mla", "mls", "sdiv", "udiv", "smul", "umul")):
        return "multiply_and_divide"
    if name in {
        "and", "orr", "orn", "eor", "bic", "bfc", "bfi", "ubfx",
        "sbfx", "clz", "rbit", "rev", "rev16", "revsh",
    }:
        return "bit_and_field"
    if name in {"lsl", "lsr", "asr", "ror", "rrx"}:
        return "shift_and_rotate"
    if name in {
        "svc", "hvc", "smc", "mrs", "msr", "cps", "setend", "bkpt",
    }:
        return "system"
    if name in {"nop", "yield", "wfe", "wfi", "sev", "sevl", "dmb", "dsb", "isb"}:
        return "hint_and_barrier"
    return "other"


def _compatibility_evidence(
    *,
    inventory: dict[str, Any],
    functions: list[dict[str, Any]],
    failures: list[dict[str, Any]],
    release_gates: dict[str, bool],
    loader: dict[str, Any],
    validation: dict[str, Any],
    application: dict[str, Any],
    reproducibility: dict[str, Any],
    translation_coverage: list[dict[str, Any]],
    engine_summary: dict[str, Any],
    target_profile: dict[str, Any] | None,
    output_present: bool,
) -> dict[str, Any]:
    source_counts: Counter[str] = Counter()
    for function in functions:
        for instruction in function.get("instructions", []):
            if isinstance(instruction, dict):
                source_counts[instruction_family(str(instruction.get("mnemonic", "")))] += 1

    states: dict[str, Counter[str]] = {}
    engines: dict[str, dict[str, Counter[str]]] = {}
    for record in translation_coverage:
        if not isinstance(record, dict):
            continue
        family = instruction_family(str(record.get("mnemonic", "")))
        status = str(record.get("status", "uncovered"))
        states.setdefault(family, Counter())[status] += 1
        engine = record.get("engine")
        if engine:
            engines.setdefault(family, {}).setdefault(
                str(engine), Counter()
            )[status] += 1

    family_names = sorted(set(source_counts) | set(states))
    family_evidence = {
        family: {
            "source_instructions": source_counts[family],
            "coverage_statuses": dict(sorted(states.get(family, {}).items())),
            "engines": {
                name: dict(sorted(counts.items()))
                for name, counts in sorted(engines.get(family, {}).items())
            },
        }
        for family in family_names
    }

    engine_reasons: Counter[str] = Counter()
    session = engine_summary.get("session", {})
    session_engines = session.get("engines", {}) if isinstance(session, dict) else {}
    if isinstance(session_engines, dict):
        for value in session_engines.values():
            if not isinstance(value, dict):
                continue
            reasons = value.get("reason_codes", {})
            if isinstance(reasons, dict):
                engine_reasons.update(
                    {
                        str(code): int(count)
                        for code, count in reasons.items()
                        if isinstance(count, int) and not isinstance(count, bool)
                    }
                )
    pipeline_failures = Counter(
        str(item.get("code") or item.get("status") or "unknown")
        for item in failures
        if isinstance(item, dict)
    )
    blockers = Counter(
        str(item.get("code") or "unknown")
        for item in inventory.get("eligibility", {}).get("blockers", [])
        if isinstance(item, dict)
    )
    return {
        "schema_version": 1,
        "source_abi": _source_abi(inventory),
        "target_profile": _target_profile_evidence(
            target_profile, engine_summary
        ),
        "validation_level": _validation_level(
            functions=functions,
            release_gates=release_gates,
            loader=loader,
            validation=validation,
            application=application,
            reproducibility=reproducibility,
            output_present=output_present,
        ),
        "instruction_families": family_evidence,
        "engines": engine_summary.get("engines", {}),
        "failure_reasons": {
            "module_blockers": dict(sorted(blockers.items())),
            "pipeline": dict(sorted(pipeline_failures.items())),
            "engine_declines": dict(sorted(engine_reasons.items())),
        },
    }


def _source_abi(inventory: dict[str, Any]) -> dict[str, Any]:
    elf = inventory.get("elf", {})
    return {
        "name": "armeabi-v7a",
        "elf_class": elf.get("class"),
        "machine": elf.get("machine"),
        "little_endian": elf.get("little_endian"),
        "arm_eabi_version": elf.get("arm_eabi_version"),
        "hard_float_abi": elf.get("hard_float_abi"),
        "soft_float_abi": elf.get("soft_float_abi"),
    }


def _target_profile_evidence(
    target_profile: dict[str, Any] | None,
    engine_summary: dict[str, Any],
) -> dict[str, Any]:
    target = engine_summary.get("target", {})
    if not target_profile:
        return {
            "configured": False,
            "triple": target.get("triple") if isinstance(target, dict) else None,
        }
    return {
        "configured": True,
        "name": target_profile.get("name"),
        "profile_id": target_profile.get("profile_id"),
        "profile_sha256": target_profile.get("profile_sha256"),
        "android_api_level": target_profile.get("android_api_level"),
        "target_abi": target_profile.get("target_abi"),
        "triple": target.get("triple") if isinstance(target, dict) else None,
    }


def _validation_level(
    *,
    functions: list[dict[str, Any]],
    release_gates: dict[str, bool],
    loader: dict[str, Any],
    validation: dict[str, Any],
    application: dict[str, Any],
    reproducibility: dict[str, Any],
    output_present: bool,
) -> dict[str, Any]:
    level = (1, "decoded") if functions else (0, "inventoried")
    if release_gates.get("object_verification"):
        level = (2, "object_verified")
    if output_present and release_gates.get("post_link_elf_audit"):
        level = (3, "linked_and_audited")
    if loader.get("status") == "passed" and loader.get("execution_evidence_complete"):
        level = (4, "loader_executed")
    if validation.get("status") == "passed" and validation.get("execution_evidence_complete"):
        level = (5, "behavior_compared")
    if application.get("status") == "passed" and application.get("execution_evidence_complete"):
        level = (6, "application_integrated")
    if reproducibility.get("status") == "passed":
        level = (7, "reproducible_application_result")
    return {"ordinal": level[0], "name": level[1]}
