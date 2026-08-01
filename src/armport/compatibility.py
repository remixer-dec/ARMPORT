"""Human- and machine-readable compatibility evidence for one run."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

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
    return {
        "schema_version": 1,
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
        "release_gates": dict(sorted(release_gates.items())),
        "release_ready": all(release_gates.values()),
    }
