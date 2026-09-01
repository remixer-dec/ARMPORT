"""Frozen source/library scope for cumulative exact-PC acceptance."""

from collections.abc import Iterable, Mapping
from typing import Any

from .io import stable_digest
from .mproj_bridge import MprojCacheError
from .mproj_verification_ir import MprojSourceInstruction, require_mproj_source_boundary


def create_mproj_coverage_scope(
    *, source_sha256: str, library: str, library_key: str,
    instructions: Iterable[Mapping[str, Any]],
) -> dict[str, Any]:
    pcs = {
        MprojSourceInstruction.from_record(item).identity
        for item in instructions
    }
    if (not pcs or not library or not library_key or len(source_sha256) != 64
            or any(c not in "0123456789abcdef" for c in source_sha256)):
        raise MprojCacheError("MPROJ_COVERAGE_SCOPE: invalid source/library universe")
    body = {
        "schema_version": 1,
        "source_sha256": source_sha256,
        "library": library,
        "library_key": library_key,
        "eligible_source_instructions": [list(pc) for pc in sorted(pcs)],
    }
    return {**body, "scope_id": stable_digest(body)}


def validate_mproj_coverage_scope(
    scope: Mapping[str, Any], *, units: Iterable[Any], source_sha256: str,
    library: str, library_key: str, denominator: int,
) -> None:
    try:
        instructions = tuple(
            {"guest_pc": pc, "isa_state": isa, "size": size}
            for pc, isa, size in scope["eligible_source_instructions"]
        )
        canonical = create_mproj_coverage_scope(
            source_sha256=source_sha256, library=library,
            library_key=library_key, instructions=instructions,
        )
    except (KeyError, TypeError, ValueError) as error:
        raise MprojCacheError("MPROJ_COVERAGE_SCOPE: malformed scope") from error
    if dict(scope) != canonical or len(instructions) != denominator:
        raise MprojCacheError("MPROJ_COVERAGE_SCOPE: frozen source/library universe differs")
    unit_values = tuple(units)
    require_mproj_source_boundary(unit_values, source_sha256=source_sha256)
    eligible = {tuple(item) for item in canonical["eligible_source_instructions"]}
    if any(
        instruction.identity not in eligible
        for unit in unit_values for instruction in unit.source_instructions
    ):
        raise MprojCacheError("MPROJ_COVERAGE_SCOPE: unit PC is outside the frozen universe")
