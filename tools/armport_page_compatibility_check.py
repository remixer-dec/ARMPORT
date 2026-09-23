#!/usr/bin/env python3
"""Produce a bounded Task 7D structural page-compatibility report.

This command audits declared native ELF/APK geometry and records the actual
host page size.  It intentionally does not claim device loading or 16 KiB
runtime qualification without an explicitly configured runtime runner.
"""

from __future__ import annotations

import argparse
import os
import platform
import tempfile
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any

from armport.apk import inventory_apk
from armport.elf_audit import audit_native_elf
from armport.errors import InputError
from armport.io import write_json
from armport.target_profile import load_target_profile, normalize_page_compatibility


def build_report(
    *,
    libraries: list[Path],
    apks: list[Path],
    page_compatibility: dict[str, Any],
    backend_name: str,
    backend_version: str,
    backend_mapping_granule: int,
    guest_page_size: int,
) -> dict[str, Any]:
    host_page_size = _runtime_page_size()
    _positive_power_of_two(backend_mapping_granule, "backend mapping granule")
    _positive_power_of_two(guest_page_size, "guest page size")
    elf_reason_counts: Counter[str] = Counter()
    apk_reason_counts: Counter[str] = Counter()
    checked = passed = failed = 0

    library_results = []
    for library in sorted((path.resolve() for path in libraries), key=str):
        if not library.is_file():
            raise InputError(f"native library does not exist: {library}")
        result = audit_native_elf(
            library,
            required_elf_load_alignment=int(
                page_compatibility["required_elf_load_alignment"]
            ),
        )
        checked += 1
        if result["status"] == "passed":
            passed += 1
        else:
            failed += 1
        for diagnostic in result["diagnostics"]:
            elf_reason_counts[str(diagnostic["code"])] += 1
        library_results.append(
            {
                "name": library.name,
                "status": result["status"],
                "checked_segments": result["checked_segments"],
                "reason_codes": sorted(
                    {str(item["code"]) for item in result["diagnostics"]}
                ),
            }
        )

    apk_results = []
    for apk in sorted((path.resolve() for path in apks), key=str):
        if not apk.is_file():
            raise InputError(f"APK does not exist: {apk}")
        inventory = inventory_apk(apk)
        unresolved = [
            item
            for item in inventory["native_libraries"]
            if item["role"] == "unresolved_or_ambiguous"
        ]
        if unresolved:
            reason = "APK_NATIVE_ROLE_UNRESOLVED"
            checked += len(unresolved)
            failed += len(unresolved)
            apk_reason_counts[reason] += len(unresolved)
            apk_results.extend(
                {
                    "apk": apk.name,
                    "name": str(item["soname"]),
                    "status": "failed",
                    "data_offset_alignment": "not_applicable",
                    "reason_codes": [reason],
                }
                for item in unresolved
            )
        native = [
            item
            for item in inventory["native_libraries"]
            if item["abi"] == "arm64-v8a"
        ]
        with tempfile.TemporaryDirectory(prefix="armport-7d-") as temporary:
            root = Path(temporary)
            with zipfile.ZipFile(apk) as archive:
                for item in native:
                    name = str(item["soname"])
                    temporary_library = root / name
                    temporary_library.write_bytes(archive.read(str(item["path"])))
                    result = audit_native_elf(
                        temporary_library,
                        required_elf_load_alignment=int(
                            page_compatibility["required_elf_load_alignment"]
                        ),
                    )
                    reasons = [
                        str(diagnostic["code"])
                        for diagnostic in result["diagnostics"]
                    ]
                    alignment = int(
                        page_compatibility[
                            "required_apk_native_entry_alignment"
                        ]
                    )
                    if int(item["data_offset"]) % alignment:
                        reasons.append("APK_NATIVE_ENTRY_ALIGNMENT_INVALID")
                    if (
                        page_compatibility["apk_native_libraries_uncompressed"]
                        and item["compression"] != "stored"
                    ):
                        reasons.append("APK_NATIVE_ENTRY_COMPRESSED")
                    checked += 1
                    if reasons:
                        failed += 1
                    else:
                        passed += 1
                    for reason in reasons:
                        if reason.startswith("ELF_"):
                            elf_reason_counts[reason] += 1
                        else:
                            apk_reason_counts[reason] += 1
                    apk_results.append(
                        {
                            "apk": apk.name,
                            "name": name,
                            "status": "failed" if reasons else "passed",
                            "data_offset_alignment": "passed"
                            if int(item["data_offset"]) % alignment == 0
                            else "failed",
                            "reason_codes": sorted(set(reasons)),
                        }
                    )

    structural = "passed" if failed == 0 else "failed"
    host_page_size_supported = host_page_size in page_compatibility[
        "supported_host_page_sizes"
    ]
    return {
        "schema_version": 1,
        "environment": {
            "os": platform.platform(),
            "architecture": platform.machine(),
            "actual_host_page_size": host_page_size,
            "host_page_size_supported_by_profile": host_page_size_supported,
            "backend": {"name": backend_name, "version": backend_version},
            "backend_mapping_granule": backend_mapping_granule,
            "guest_page_size": guest_page_size,
        },
        "produced_files": {
            "declared_profile": page_compatibility,
            "native_libraries_checked": checked,
            "native_libraries_passed": passed,
            "native_libraries_failed": failed,
            "elf_alignment": {
                "status": "failed" if elf_reason_counts else "passed",
                "reason_counts": dict(sorted(elf_reason_counts.items())),
            },
            "apk_entry_alignment": {
                "status": "failed" if apk_reason_counts else "passed",
                "reason_counts": dict(sorted(apk_reason_counts.items())),
            },
            "library_results": library_results,
            "apk_results": apk_results,
            "structural_status": structural,
        },
        "runtime": {
            "library_loaded": "not_configured",
            "mapping_protection_boundary_cases": "not_configured",
            "exact_guest_faults": "not_configured",
            "instruction_cache_wx": "not_applicable",
            "qualification": "UNVERIFIED",
            "reason_code": (
                "ACTUAL_HOST_PAGE_SIZE_NOT_IN_PROFILE"
                if not host_page_size_supported
                else "ACTUAL_RUNTIME_RUNNER_NOT_CONFIGURED"
            ),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", action="append", type=Path, default=[])
    parser.add_argument("--apk", action="append", type=Path, default=[])
    parser.add_argument("--profile", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--backend-name", default="unicorn")
    parser.add_argument("--backend-version", default="unknown")
    parser.add_argument("--backend-mapping-granule", type=int, default=4096)
    parser.add_argument("--guest-page-size", type=int, default=4096)
    args = parser.parse_args()
    if not args.library and not args.apk:
        parser.error("at least one --library or --apk is required")
    profile = load_target_profile(args.profile) if args.profile else None
    policy = normalize_page_compatibility(
        profile.get("page_compatibility") if profile else None
    )
    report = build_report(
        libraries=args.library,
        apks=args.apk,
        page_compatibility=policy,
        backend_name=args.backend_name,
        backend_version=args.backend_version,
        backend_mapping_granule=args.backend_mapping_granule,
        guest_page_size=args.guest_page_size,
    )
    write_json(args.output, report)
    print(
        "7D structural="
        f"{report['produced_files']['structural_status']} "
        f"runtime={report['runtime']['qualification']} "
        f"checked={report['produced_files']['native_libraries_checked']}"
    )
    return 0 if report["produced_files"]["structural_status"] == "passed" else 1


def _runtime_page_size() -> int:
    try:
        value = int(os.sysconf("SC_PAGE_SIZE"))
    except (OSError, ValueError, TypeError, AttributeError) as error:
        raise InputError("actual host page size is unavailable") from error
    _positive_power_of_two(value, "actual host page size")
    return value


def _positive_power_of_two(value: int, label: str) -> None:
    if (
        type(value) is not int
        or value <= 0
        or value & (value - 1)
        or value > 1024 * 1024
    ):
        raise InputError(f"{label} must be a positive power of two")


if __name__ == "__main__":
    raise SystemExit(main())
