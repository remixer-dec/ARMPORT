"""Human- and machine-readable compatibility evidence for one run."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .contracts import COMPATIBILITY_REPORT_SCHEMA_VERSION
from .io import sha256_file, stable_digest, write_json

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


def build_wide_capability_report(
    *,
    wide_plan: dict[str, Any] | None,
    layouts: dict[str, Any],
    runtime_report: dict[str, Any],
    producer: str,
    compat32_exact_pc_keys: Iterable[tuple[str, str]] | None = None,
    wide_specifications: Iterable[object] = (),
    wide_evidence: Iterable[object] = (),
    promoted_dependencies: Iterable[str] = (),
    include_labeled_union: bool = False,
) -> dict[str, Any]:
    """Build the compact, non-address-bearing W50 capability report.

    Construction and representation facts come only from the frozen W11 plan
    and version-3 layout ledger.  Behavioral promotion comes only from the
    canonical wide verification dispatch.  Missing evidence is reported as
    unavailable and never reclassified as compatibility success.
    """

    if not isinstance(producer, str) or not producer:
        raise ValueError("wide capability producer must be a nonempty label")
    if not isinstance(layouts, dict) or not isinstance(runtime_report, dict):
        raise ValueError("wide capability inputs must be mappings")

    _validate_wide_capability_bindings(
        wide_plan=wide_plan,
        layouts=layouts,
        runtime_report=runtime_report,
        specifications=tuple(wide_specifications),
    )

    closure, handoff, plan_reason = _wide_closure_report(wide_plan, layouts)
    representation = _wide_representation_report(
        wide_plan, layouts, closure["admitted_family_names"]
    )
    verification, wide_keys, executor_labels = _wide_verification_report(
        specifications=tuple(wide_specifications),
        evidence=tuple(wide_evidence),
        promoted_dependencies=tuple(promoted_dependencies),
    )
    runtime = _wide_runtime_capability_report(
        wide_plan=wide_plan,
        runtime_report=runtime_report,
        verification=verification,
    )

    from .verification_dispatch import summarize_profile_exact_pc_coverage

    coverage = summarize_profile_exact_pc_coverage(
        compat32_exact_pc_keys=compat32_exact_pc_keys,
        wide_data64_exact_pc_keys=wide_keys,
        include_labeled_union=include_labeled_union,
    )
    coverage["wide_data64"]["predeclared_exact_pcs"] = verification[
        "predeclared_exact_pcs"
    ]
    coverage["wide_data64"]["promoted_exact_pcs"] = verification[
        "promoted_exact_pcs"
    ]

    status, reason_code, short_label = _wide_report_decision(
        plan_reason=plan_reason,
        runtime=runtime,
        verification=verification,
    )
    return {
        "schema_version": 1,
        "kind": "wide_data64_capability",
        "status": status,
        "reason_code": reason_code,
        "short_label": short_label,
        "selection": {
            "address_profile": "wide_data64",
            "producer": producer,
            "source_executor": executor_labels[0],
            "target_executor": executor_labels[1],
        },
        "closure": {
            key: value
            for key, value in closure.items()
            if key != "admitted_family_names"
        },
        "representation": representation,
        "runtime": runtime,
        "verification": verification,
        "coverage": coverage,
        "handoff": handoff,
    }


def _validate_wide_capability_bindings(
    *,
    wide_plan: dict[str, Any] | None,
    layouts: dict[str, Any],
    runtime_report: dict[str, Any],
    specifications: tuple[object, ...],
) -> None:
    """Prevent evidence from one wide contract being credited to another."""

    if wide_plan is None:
        if specifications:
            raise ValueError("wide evidence cannot be combined without a wide plan")
        return
    layout_identity = "wide-layouts-" + stable_digest(layouts)
    runtime_contract = wide_plan.get("wide_runtime", {}).get("contract_id")
    if wide_plan.get("approved_layouts_identity") != layout_identity:
        raise ValueError("wide plan does not match the authoritative layout ledger")
    supplied_runtime_contract = runtime_report.get("contract_id")
    if supplied_runtime_contract is not None and supplied_runtime_contract != runtime_contract:
        raise ValueError("wide runtime report names another runtime contract")
    if specifications and runtime_report.get("status") == "passed" and not supplied_runtime_contract:
        raise ValueError("wide evidence requires the exact runtime artifact contract")
    expected_instructions = tuple(wide_plan.get("admitted_instruction_ids", ()))
    for specification in specifications:
        extension_cases = tuple(
            getattr(specification, "extension_cases", ())
        )
        if (
            getattr(specification, "wide_contract_id", None)
            != wide_plan.get("contract_id")
            or getattr(specification, "approved_layouts_identity", None)
            != layout_identity
            or getattr(specification, "runtime_contract_id", None)
            != runtime_contract
            or getattr(specification, "admitted_source_instruction_ids", None)
            != expected_instructions
            or extension_cases
            and {
                getattr(item, "runtime_identity", None)
                for item in extension_cases
            } != {runtime_report.get("object_sha256")}
        ):
            raise ValueError(
                "wide qualification evidence names another plan, layout, runtime, or cohort"
            )


def publish_wide_capability_report(
    path: Path,
    *,
    wide_plan: dict[str, Any] | None,
    layouts: dict[str, Any],
    runtime_report: dict[str, Any],
    producer: str,
    compat32_exact_pc_keys: Iterable[tuple[str, str]] | None = None,
    wide_specifications: Iterable[object] = (),
    wide_evidence: Iterable[object] = (),
    promoted_dependencies: Iterable[str] = (),
    include_labeled_union: bool = False,
) -> dict[str, Any]:
    """Validate and atomically publish one bounded wide capability report."""

    report = build_wide_capability_report(
        wide_plan=wide_plan,
        layouts=layouts,
        runtime_report=runtime_report,
        producer=producer,
        compat32_exact_pc_keys=compat32_exact_pc_keys,
        wide_specifications=wide_specifications,
        wide_evidence=wide_evidence,
        promoted_dependencies=promoted_dependencies,
        include_labeled_union=include_labeled_union,
    )
    write_json(path, report)
    return report


def _wide_closure_report(
    plan: dict[str, Any] | None,
    layouts: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], str | None]:
    if plan is None:
        return (
            {
                "status": "missing",
                "admitted_families": 0,
                "admitted_functions": 0,
                "admitted_sites": 0,
                "admitted_calls": 0,
                "unresolved_reason_counts": {},
                "supported_shape_counts": {},
                "layout_ledger_version": layouts.get("ledger_version"),
                "admitted_family_names": (),
            },
            {"task_9": [], "task_10": []},
            "WIDE_PLAN_MISSING",
        )
    if not isinstance(plan, dict) or plan.get("address_profile") != "wide_data64":
        raise ValueError("wide capability report requires a wide_data64 plan")
    functions = plan.get("functions", [])
    sites = plan.get("sites", [])
    calls = plan.get("call_edges", [])
    references = plan.get("family_references", [])
    unresolved = plan.get("unresolved", [])
    rejected_shapes = plan.get("rejected_shapes", [])
    if any(
        not isinstance(value, list)
        for value in (
            functions, sites, calls, references, unresolved, rejected_shapes,
        )
    ):
        raise ValueError("wide plan collections are malformed")

    admitted_functions = {
        str(item["function_id"])
        for item in functions
        if isinstance(item, dict)
        and item.get("status") == "admitted"
        and isinstance(item.get("function_id"), str)
    }
    admitted_sites = [
        item for item in sites
        if isinstance(item, dict) and item.get("status") == "admitted"
    ]
    family_names = tuple(sorted(
        str(item["object_family"])
        for item in references
        if isinstance(item, dict) and isinstance(item.get("object_family"), str)
    ))
    reasons = Counter(
        str(item.get("reason_code"))
        for item in unresolved
        if isinstance(item, dict) and item.get("reason_code")
    )
    recorded_reasons = plan.get("admission", {}).get("reason_counts", {})
    if isinstance(recorded_reasons, dict) and dict(sorted(reasons.items())) != {
        str(key): value for key, value in sorted(recorded_reasons.items())
    }:
        raise ValueError("wide plan unresolved reason counts disagree")
    decision = plan.get("admission", {}).get("decision")
    ledger_version = layouts.get("ledger_version")
    plan_reason: str | None = None
    if decision != "ADMIT":
        failed = plan.get("admission", {}).get("first_failed_gate", {})
        plan_reason = str(
            failed.get("reason_code") or next(iter(sorted(reasons)), "WIDE_PLAN_REJECTED")
        )
    elif ledger_version != 3 or any(
        item.get("ledger_version") != 3
        for item in references if isinstance(item, dict)
    ):
        plan_reason = "WIDE_LAYOUT_VERSION_UNSUPPORTED"

    site_by_record = {
        str(item.get("record_id")): item
        for item in sites if isinstance(item, dict) and item.get("record_id")
    }
    handoff_counts: Counter[tuple[str, str, str, str]] = Counter()
    for item in unresolved:
        if not isinstance(item, dict) or not item.get("reason_code"):
            continue
        reason = str(item["reason_code"])
        site = site_by_record.get(str(item.get("record_id")), {})
        use_kind = str(site.get("use_kind") or _wide_use_kind_for_reason(reason))
        task = _wide_handoff_task(use_kind, reason)
        label = str(item.get("label") or reason.lower().replace("_", " "))
        handoff_counts[(task, use_kind, reason, label)] += 1
    for item in rejected_shapes:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("use_kind"), str)
            or not isinstance(item.get("reason_code"), str)
            or type(item.get("count")) is not int
            or item["count"] <= 0
        ):
            raise ValueError("wide rejected-shape matrix is malformed")
        use_kind = str(item["use_kind"])
        reason = str(item["reason_code"])
        task = _wide_handoff_task(use_kind, reason)
        label = str(item.get("shape") or reason.lower().replace("_", " "))
        handoff_counts[(task, use_kind, reason, label)] += int(item["count"])
    handoff = {
        task.lower().replace(" ", "_"): [
            {
                "use_kind": use_kind,
                "reason_code": reason,
                "count": count,
                "short_label": label,
            }
            for (owner, use_kind, reason, label), count in sorted(
                handoff_counts.items(),
                key=lambda item: (item[0][0], item[0][2], item[0][1]),
            )
            if owner == task
        ]
        for task in ("Task 9", "Task 10")
    }
    closure = {
        "status": "admitted" if decision == "ADMIT" and plan_reason is None else "rejected",
        "admitted_families": len(family_names) if decision == "ADMIT" else 0,
        "admitted_functions": len(admitted_functions),
        "admitted_sites": len({str(item.get("site_id")) for item in admitted_sites}),
        "admitted_calls": sum(
            isinstance(item, dict)
            and str(item.get("function_id")) in admitted_functions
            for item in calls
        ),
        "unresolved_reason_counts": dict(sorted(reasons.items())),
        "supported_shape_counts": dict(sorted(Counter(
            str(item.get("use_kind")) for item in admitted_sites
        ).items())),
        "layout_ledger_version": ledger_version,
        "admitted_family_names": (
            family_names if decision == "ADMIT" and plan_reason is None else ()
        ),
    }
    return closure, handoff, plan_reason


def _wide_representation_report(
    plan: dict[str, Any] | None,
    layouts: dict[str, Any],
    admitted_family_names: tuple[str, ...],
) -> dict[str, int]:
    families = [
        item for item in layouts.get("object_families", [])
        if isinstance(item, dict)
        and item.get("object_family") in admitted_family_names
        and item.get("outcome") == "wide_data64"
    ]
    pointer_fields = sum(
        field.get("role") == "pointer"
        and field.get("armv7_width") == 4
        and field.get("aarch64_width") == 8
        for family in families for field in family.get("fields", [])
        if isinstance(field, dict)
    )
    scalar_fields = sum(
        field.get("role") != "pointer"
        and field.get("armv7_width") == field.get("aarch64_width")
        for family in families for field in family.get("fields", [])
        if isinstance(field, dict)
    )
    pointer_arrays = sum(
        fact.get("role") == "pointer_array"
        and fact.get("armv7_stride") == 4
        and fact.get("aarch64_stride") == 8
        for family in families for fact in family.get("stride_facts", [])
        if isinstance(fact, dict)
    )
    sites = plan.get("sites", []) if isinstance(plan, dict) else []
    relocations = sum(
        isinstance(item, dict)
        and item.get("status") == "admitted"
        and item.get("use_kind") == "relocation"
        for item in sites
    )
    return {
        "pointer_fields_widened": pointer_fields,
        "pointer_arrays_widened": pointer_arrays,
        "scalar_fields_retained": scalar_fields,
        "allocations_transformed": sum(
            len(family.get("allocation_facts", [])) for family in families
        ),
        "copies_transformed": sum(
            len(family.get("copy_facts", [])) for family in families
        ),
        "relocations_transformed": relocations,
    }


def _wide_verification_report(
    *,
    specifications: tuple[object, ...],
    evidence: tuple[object, ...],
    promoted_dependencies: tuple[str, ...],
) -> tuple[dict[str, Any], tuple[tuple[str, str], ...] | None, tuple[str, str]]:
    if evidence and not specifications:
        raise ValueError("wide evidence requires its frozen specifications")
    if not specifications:
        return (
            {
                "status": "NOT_SUPPLIED",
                "reason_code": "WIDE_QUALIFICATION_EVIDENCE_UNAVAILABLE",
                "short_label": "wide qualification evidence was not supplied",
                "common_domain": {"passed": 0, "failed": 0},
                "extension_domain": {
                    "verified": 0, "unavailable": 0, "failed": 0,
                },
                "negative_mutations": {"detected": 0, "total": 0},
                "predeclared_exact_pcs": 0,
                "promoted_exact_pcs": 0,
            },
            None,
            ("not_supplied", "not_supplied"),
        )

    from .verification_dispatch import (
        measure_verification_exact_pc_gate,
        validated_wide_exact_pc_keys,
    )
    from .wide_verification import (
        WIDE_SOURCE_EXECUTOR_VERSION,
        WIDE_TARGET_EXECUTOR_VERSION,
        wide_qualification_decision,
    )

    promoted_keys = validated_wide_exact_pc_keys(
        records=evidence,
        wide_specifications=specifications,
        promoted_dependencies=promoted_dependencies,
    )
    gate = measure_verification_exact_pc_gate(
        backend="direct_rule_wide_data64",
        records=evidence,
        wide_specifications=specifications,
        promoted_dependencies=promoted_dependencies,
    )
    decisions = [wide_qualification_decision(item) for item in evidence]
    common_passed = sum(
        case.passed for item in evidence for case in item.cases
    )
    common_total = sum(len(item.cases) for item in evidence)
    extension_counts = Counter(
        str(case.status).lower()
        for item in evidence for case in item.extension_cases
    )
    mutations_detected = sum(
        mutation.detected for item in evidence for mutation in item.mutations
    )
    mutation_total = sum(len(item.mutations) for item in evidence)
    if not evidence:
        status = "NOT_SUPPLIED"
        reason = "WIDE_QUALIFICATION_EVIDENCE_UNAVAILABLE"
        label = "wide qualification evidence was not supplied"
    elif any(item["status"] == "FAILED" for item in decisions):
        selected = next(item for item in decisions if item["status"] == "FAILED")
        status, reason, label = "FAILED", selected["reason_code"], selected["short_label"]
    elif any(item["status"] == "UNAVAILABLE" for item in decisions):
        selected = next(item for item in decisions if item["status"] == "UNAVAILABLE")
        status, reason, label = "UNAVAILABLE", selected["reason_code"], selected["short_label"]
    elif gate["promoted_artifacts"] == gate["artifacts"]:
        status, reason, label = (
            "VERIFIED", None, "wide common and extension domains verified"
        )
    else:
        status, reason, label = (
            "UNAVAILABLE",
            "WIDE_QUALIFICATION_EVIDENCE_INCOMPLETE",
            "wide qualification evidence is incomplete",
        )
    return (
        {
            "status": status,
            "reason_code": reason,
            "short_label": label,
            "common_domain": {
                "passed": common_passed,
                "failed": common_total - common_passed,
            },
            "extension_domain": {
                "verified": extension_counts["verified"],
                "unavailable": extension_counts["unavailable"],
                "failed": extension_counts["failed"],
            },
            "negative_mutations": {
                "detected": mutations_detected,
                "total": mutation_total,
            },
            "predeclared_exact_pcs": int(gate["exact_pcs"]),
            "promoted_exact_pcs": int(gate["promoted_exact_pcs"]),
            "resources": _wide_resource_counts(evidence),
        },
        promoted_keys,
        (WIDE_SOURCE_EXECUTOR_VERSION, WIDE_TARGET_EXECUTOR_VERSION),
    )


def _wide_resource_counts(evidence: tuple[object, ...]) -> dict[str, int]:
    resources = [
        case.resources
        for item in evidence for case in item.extension_cases
        if case.resources is not None
    ]
    return {
        "aggregate_logical_reservation_bytes": max(
            (item.requested_bytes for item in resources), default=0
        ),
        "aggregate_mapped_reservation_bytes": max(
            (item.reserved_bytes for item in resources), default=0
        ),
        "touched_bytes": max((item.touched_bytes for item in resources), default=0),
        "resident_bytes": max((item.resident_bytes for item in resources), default=0),
    }


def _wide_runtime_capability_report(
    *,
    wide_plan: dict[str, Any] | None,
    runtime_report: dict[str, Any],
    verification: dict[str, Any],
) -> dict[str, Any]:
    lifecycle = Counter(
        str(item.get("operation"))
        for item in (wide_plan or {}).get("sites", [])
        if isinstance(item, dict)
        and item.get("status") == "admitted"
        and item.get("use_kind") == "allocation_lifecycle"
    )
    extension = verification["extension_domain"]
    high_result = (
        "verified" if extension["verified"]
        else "failed" if extension["failed"]
        else "unavailable" if extension["unavailable"]
        else "not_supplied"
    )
    resources = verification.get("resources", {})
    return {
        "status": str(runtime_report.get("status", "not_supplied")),
        "reason_code": runtime_report.get("reason_code"),
        "cases": {
            "allocation": lifecycle["allocate"],
            "resize": lifecycle["resize"],
            "free": lifecycle["deallocate"],
        },
        "high_address_result": high_result,
        "aggregate_logical_reservation_bytes": int(
            resources.get("aggregate_logical_reservation_bytes", 0)
        ),
        "aggregate_mapped_reservation_bytes": int(
            resources.get("aggregate_mapped_reservation_bytes", 0)
        ),
        "touched_bytes": int(resources.get("touched_bytes", 0)),
        "resident_bytes": int(resources.get("resident_bytes", 0)),
    }


def _wide_report_decision(
    *,
    plan_reason: str | None,
    runtime: dict[str, Any],
    verification: dict[str, Any],
) -> tuple[str, str | None, str]:
    if plan_reason is not None:
        return "FAILED", plan_reason, "wide pointer-use closure was not admitted"
    if runtime["status"] != "passed":
        return (
            "FAILED",
            str(runtime.get("reason_code") or "WIDE_RUNTIME_UNAVAILABLE"),
            "wide runtime is unavailable or failed",
        )
    if verification["status"] == "VERIFIED":
        return "VERIFIED", None, "bounded wide_data64 capability verified"
    return (
        str(verification["status"]),
        str(verification.get("reason_code") or "WIDE_QUALIFICATION_EVIDENCE_UNAVAILABLE"),
        str(verification.get("short_label") or "wide qualification is unavailable"),
    )


def _wide_use_kind_for_reason(reason: str) -> str:
    return {
        "CALL_LAYOUT_CONTRACT_MISSING": "call_argument",
        "INDIRECT_CALL_TARGET_UNRESOLVED": "call_argument",
        "POINTER_ESCAPE_OPAQUE": "storage_escape",
        "GLOBAL_POINTER_RELOCATION_UNRESOLVED": "relocation",
        "SOURCE_STACK_SLOT_UNRESOLVED": "stack_slot",
        "LAYOUT_COPY_UNSUPPORTED": "copy_byte_use",
    }.get(reason, "use")


def _wide_handoff_task(use_kind: str, reason: str) -> str:
    task_10_reasons = {
        "CALL_LAYOUT_CONTRACT_MISSING",
        "INDIRECT_CALL_TARGET_UNRESOLVED",
        "POINTER_ESCAPE_OPAQUE",
        "MIXED_CODE_DATA_POINTER",
    }
    task_10_uses = {
        "call_argument", "call_return", "allocation_lifecycle", "storage_escape",
    }
    if reason in task_10_reasons or use_kind in task_10_uses:
        return "Task 10"
    return "Task 9"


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
