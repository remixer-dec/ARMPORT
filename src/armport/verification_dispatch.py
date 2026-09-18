"""Closed dispatch for backend-specific verification evidence."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from .verification_boundary import VerificationBoundaryError
from .verification_evidence import measure_exact_source_gate


SourceInstructionKey = tuple[str, str]


def summarize_profile_exact_pc_coverage(
    *,
    compat32_exact_pc_keys: Iterable[SourceInstructionKey] | None = None,
    wide_data64_exact_pc_keys: Iterable[SourceInstructionKey] | None = None,
    include_labeled_union: bool = False,
) -> dict[str, Any]:
    """Summarize profile namespaces without adding overlapping source PCs.

    The caller supplies only canonically validated, promoted source keys.  The
    compact result deliberately reports counts rather than identities.
    """

    if type(include_labeled_union) is not bool:
        raise ValueError("include_labeled_union must be a boolean")
    compat32 = _normalize_source_keys(
        compat32_exact_pc_keys, "compat32_exact_pc_keys"
    )
    wide = _normalize_source_keys(
        wide_data64_exact_pc_keys, "wide_data64_exact_pc_keys"
    )
    result: dict[str, Any] = {
        "policy": "separate_profile_namespaces_no_summed_overlap",
        "compat32": _profile_exact_pc_count(compat32),
        "wide_data64": _profile_exact_pc_count(wide),
        "overlap": (
            {"status": "measured", "exact_pcs": len(compat32 & wide)}
            if compat32 is not None and wide is not None
            else {"status": "not_computable", "exact_pcs": 0}
        ),
        "labeled_union": {"status": "not_requested"},
    }
    if include_labeled_union:
        result["labeled_union"] = (
            {
                "status": "measured",
                "label": "compat32_or_wide_data64",
                "exact_pcs": len(compat32 | wide),
            }
            if compat32 is not None and wide is not None
            else {
                "status": "unavailable",
                "label": "compat32_or_wide_data64",
                "exact_pcs": 0,
            }
        )
    return result


def validated_wide_exact_pc_keys(
    *,
    records: Iterable[object],
    wide_specifications: Iterable[object],
    promoted_dependencies: Iterable[str] = (),
) -> tuple[SourceInstructionKey, ...]:
    """Return promoted wide source keys only after canonical validation."""

    specifications = tuple(wide_specifications)
    promoted = validate_verification_evidence(
        backend="direct_rule_wide_data64",
        records=tuple(records),
        wide_specifications=specifications,
        promoted_dependencies=tuple(promoted_dependencies),
    )
    keys = {
        key
        for specification in promoted.values()
        for key in specification.source_instruction_keys
    }
    return tuple(sorted(keys))


def _normalize_source_keys(
    values: Iterable[SourceInstructionKey] | None, name: str,
) -> set[SourceInstructionKey] | None:
    if values is None:
        return None
    if isinstance(values, (str, bytes)):
        raise ValueError(f"{name} must contain source-instruction key pairs")
    try:
        keys = tuple(values)
    except TypeError as error:
        raise ValueError(f"{name} must be iterable") from error
    if any(
        not isinstance(item, tuple)
        or len(item) != 2
        or not all(isinstance(value, str) and value for value in item)
        for item in keys
    ):
        raise ValueError(f"{name} must contain nonempty string pairs")
    return set(keys)


def _profile_exact_pc_count(
    keys: set[SourceInstructionKey] | None,
) -> dict[str, Any]:
    if keys is None:
        return {"status": "not_supplied", "exact_pcs": 0}
    return {"status": "measured", "exact_pcs": len(keys)}


def validate_verification_evidence(
    *,
    backend: str,
    records: Iterable[object],
    mproj_units: Iterable[object] = (),
    direct_specifications: Iterable[object] = (),
    wide_specifications: Iterable[object] = (),
    dynarmic_specifications: Iterable[object] = (),
    promoted_dependencies: Iterable[str] = (),
) -> dict[str, object]:
    """Validate one complete collection through its declared backend."""

    values = tuple(records)
    if backend == "mproj":
        from .mproj_verification_ir import (
            MprojVerificationUnit,
            MprojVerificationUnitEvidence,
            validate_mproj_verification_unit_evidence,
        )

        units = tuple(mproj_units)
        if (
            tuple(direct_specifications)
            or tuple(wide_specifications)
            or tuple(dynarmic_specifications)
            or tuple(promoted_dependencies)
            or any(not isinstance(item, MprojVerificationUnit) for item in units)
            or any(
                not isinstance(item, MprojVerificationUnitEvidence) for item in values
            )
        ):
            raise VerificationBoundaryError(
                "VERIFICATION_DISPATCH_TYPE", "records are in the wrong backend branch"
            )
        return validate_mproj_verification_unit_evidence(
            units=units,
            evidence=values,
        )
    if backend == "direct_rule":
        from .rule_verification_adapter import (
            DirectRuleQualificationEvidence,
            DirectRuleQualificationSpecification,
        )
        from .rule_verification_execution import validate_direct_rule_evidence

        specifications = tuple(direct_specifications)
        if (
            tuple(mproj_units)
            or tuple(wide_specifications)
            or tuple(dynarmic_specifications)
            or any(
                not isinstance(item, DirectRuleQualificationSpecification)
                for item in specifications
            )
            or any(
                not isinstance(item, DirectRuleQualificationEvidence)
                for item in values
            )
        ):
            raise VerificationBoundaryError(
                "VERIFICATION_DISPATCH_TYPE", "records are in the wrong backend branch"
            )
        return validate_direct_rule_evidence(
            specifications=specifications,
            evidence=values,
            promoted_dependencies=promoted_dependencies,
        )
    if backend == "direct_rule_wide_data64":
        from .wide_verification import (
            WideQualificationEvidence,
            WideQualificationSpecification,
            validate_wide_evidence,
        )

        specifications = tuple(wide_specifications)
        if (
            tuple(mproj_units)
            or tuple(direct_specifications)
            or tuple(dynarmic_specifications)
            or any(not isinstance(item, WideQualificationSpecification)
                   for item in specifications)
            or any(not isinstance(item, WideQualificationEvidence) for item in values)
        ):
            raise VerificationBoundaryError(
                "VERIFICATION_DISPATCH_TYPE", "records are in the wrong backend branch"
            )
        return validate_wide_evidence(
            specifications=specifications, evidence=values,
            promoted_dependencies=promoted_dependencies,
        )
    if backend == "dynarmic_a32":
        from .dynarmic_verification_adapter import (
            DynarmicQualificationEvidence,
            DynarmicQualificationSpecification,
            validate_dynarmic_evidence,
        )

        specifications = tuple(dynarmic_specifications)
        if (
            tuple(mproj_units)
            or tuple(direct_specifications)
            or tuple(wide_specifications)
            or any(not isinstance(item, DynarmicQualificationSpecification) for item in specifications)
            or any(not isinstance(item, DynarmicQualificationEvidence) for item in values)
        ):
            raise VerificationBoundaryError(
                "VERIFICATION_DISPATCH_TYPE", "records are in the wrong backend branch"
            )
        return validate_dynarmic_evidence(
            specifications=specifications,
            evidence=values,
            promoted_dependencies=tuple(promoted_dependencies),
        )
    raise VerificationBoundaryError(
        "VERIFICATION_DISPATCH_BACKEND", "verification backend label is unknown"
    )


def measure_verification_exact_pc_gate(
    *,
    backend: str,
    records: Iterable[object],
    mproj_units: Iterable[object] = (),
    direct_specifications: Iterable[object] = (),
    wide_specifications: Iterable[object] = (),
    dynarmic_specifications: Iterable[object] = (),
    promoted_dependencies: Iterable[str] = (),
) -> dict[str, Any]:
    """Measure exact source promotion after backend validation."""

    values = tuple(records)
    if backend == "mproj":
        from .mproj_verification_ir import (
            MprojVerificationUnit,
            MprojVerificationUnitEvidence,
            measure_mproj_verification_unit_exact_pc_gate,
        )

        units = tuple(mproj_units)
        if (
            tuple(direct_specifications)
            or tuple(wide_specifications)
            or tuple(dynarmic_specifications)
            or tuple(promoted_dependencies)
            or any(not isinstance(item, MprojVerificationUnit) for item in units)
            or any(
                not isinstance(item, MprojVerificationUnitEvidence) for item in values
            )
        ):
            raise VerificationBoundaryError(
                "VERIFICATION_DISPATCH_TYPE", "records are in the wrong backend branch"
            )
        return measure_mproj_verification_unit_exact_pc_gate(
            units=units,
            evidence=values,
        )
    if backend == "direct_rule":
        from .rule_verification_adapter import (
            DirectRuleQualificationEvidence,
            DirectRuleQualificationSpecification,
        )

        specifications = tuple(direct_specifications)
        if (
            tuple(mproj_units)
            or tuple(wide_specifications)
            or tuple(dynarmic_specifications)
            or not specifications
            or any(
                not isinstance(item, DirectRuleQualificationSpecification)
                for item in specifications
            )
            or any(
                not isinstance(item, DirectRuleQualificationEvidence)
                for item in values
            )
        ):
            raise VerificationBoundaryError(
                "VERIFICATION_DISPATCH_TYPE", "records are in the wrong backend branch"
            )
        promoted = validate_verification_evidence(
            backend=backend,
            records=values,
            direct_specifications=specifications,
            promoted_dependencies=promoted_dependencies,
        )
        numerator, denominator = measure_exact_source_gate(
            predeclared_source_sets=(
                item.source_instruction_keys for item in specifications
            ),
            promoted_source_sets=(
                item.source_instruction_keys for item in promoted.values()
            ),
        )
        percent = numerator * 100 / denominator if denominator else 0.0
        return {
            "artifacts": len(specifications),
            "promoted_artifacts": len(promoted),
            "exact_pcs": denominator,
            "promoted_exact_pcs": numerator,
            "forward_percent": round(percent, 6),
        }
    if backend == "direct_rule_wide_data64":
        from .wide_verification import WideQualificationEvidence, WideQualificationSpecification

        specifications = tuple(wide_specifications)
        if (
            tuple(mproj_units)
            or tuple(direct_specifications)
            or tuple(dynarmic_specifications)
            or not specifications
            or any(not isinstance(item, WideQualificationSpecification) for item in specifications)
            or any(not isinstance(item, WideQualificationEvidence) for item in values)
        ):
            raise VerificationBoundaryError(
                "VERIFICATION_DISPATCH_TYPE", "records are in the wrong backend branch"
            )
        promoted = validate_verification_evidence(
            backend=backend, records=values, wide_specifications=specifications,
            promoted_dependencies=promoted_dependencies,
        )
        numerator, denominator = measure_exact_source_gate(
            predeclared_source_sets=(
                item.admitted_source_instruction_keys for item in specifications
            ),
            promoted_source_sets=(item.source_instruction_keys for item in promoted.values()),
        )
        return {
            "artifacts": len(specifications),
            "promoted_artifacts": len(promoted),
            "exact_pcs": denominator,
            "promoted_exact_pcs": numerator,
            "forward_percent": round(numerator * 100 / denominator if denominator else 0.0, 6),
        }
    if backend == "dynarmic_a32":
        from .dynarmic_verification_adapter import (
            DynarmicQualificationEvidence,
            DynarmicQualificationSpecification,
        )

        specifications = tuple(dynarmic_specifications)
        if (
            tuple(mproj_units)
            or tuple(direct_specifications)
            or tuple(wide_specifications)
            or not specifications
            or any(not isinstance(item, DynarmicQualificationSpecification) for item in specifications)
            or any(not isinstance(item, DynarmicQualificationEvidence) for item in values)
        ):
            raise VerificationBoundaryError(
                "VERIFICATION_DISPATCH_TYPE", "records are in the wrong backend branch"
            )
        promoted = validate_verification_evidence(
            backend=backend,
            records=values,
            dynarmic_specifications=specifications,
            promoted_dependencies=promoted_dependencies,
        )
        numerator, denominator = measure_exact_source_gate(
            predeclared_source_sets=(item.source_instruction_keys for item in specifications),
            promoted_source_sets=(item.source_instruction_keys for item in promoted.values()),
        )
        return {
            "artifacts": len(specifications),
            "promoted_artifacts": len(promoted),
            "exact_pcs": denominator,
            "promoted_exact_pcs": numerator,
            "forward_percent": round(numerator * 100 / denominator if denominator else 0.0, 6),
        }
    raise VerificationBoundaryError(
        "VERIFICATION_DISPATCH_BACKEND", "verification backend label is unknown"
    )
