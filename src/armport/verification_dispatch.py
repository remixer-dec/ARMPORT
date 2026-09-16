"""Closed dispatch for backend-specific verification evidence."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from .verification_boundary import VerificationBoundaryError
from .verification_evidence import measure_exact_source_gate


def validate_verification_evidence(
    *,
    backend: str,
    records: Iterable[object],
    mproj_units: Iterable[object] = (),
    direct_specifications: Iterable[object] = (),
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
    if backend == "dynarmic_a32":
        from .dynarmic_verification_adapter import (
            DynarmicQualificationEvidence,
            DynarmicQualificationSpecification,
        )

        specifications = tuple(dynarmic_specifications)
        if (
            tuple(mproj_units)
            or tuple(direct_specifications)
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
