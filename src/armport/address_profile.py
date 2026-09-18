"""Address representation selected for one translation run."""

from __future__ import annotations

from typing import Any

from .errors import InputError

ADDRESS_PROFILES = frozenset({"compat32", "wide_data64"})


def resolve_address_profile(selection: str | None) -> str:
    """Resolve an omitted selection without serializing a legacy default."""

    if selection is None:
        return "compat32"
    if not isinstance(selection, str) or selection not in ADDRESS_PROFILES:
        raise InputError("address_profile must be compat32 or wide_data64")
    return selection


def plan_address_profile(plan: dict[str, Any]) -> str:
    """Read the exact versioned plan contract; v2 has an implicit legacy role."""

    version = plan.get("schema_version")
    if version == 2 and "address_profile" not in plan:
        return "compat32"
    if version == 3 and "address_profile" in plan:
        selection = plan["address_profile"]
        if selection is None:
            raise InputError("function plan address_profile must be explicit")
        return resolve_address_profile(selection)
    raise InputError("function plan address profile or schema is invalid")
