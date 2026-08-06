"""Strict assembly composition for independently translated safe regions."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .translation_engine import TranslationRegion, composition_regions_from_plan

REGION_COMPOSER_VERSION = "strict-basic-block-v1"
_DIRECTIVE = re.compile(r"^\s*\.(?:text|section|global|globl|hidden|type|size)\b")


class CompositionError(ValueError):
    """A fragment set does not satisfy the shared region contract."""


@dataclass(frozen=True, slots=True)
class RegionFragment:
    region_id: str
    engine: str
    engine_result_id: str
    instruction_ids: tuple[str, ...]
    entry_state: str
    exit_state: str
    assembly_body: str


def compose_function(
    *,
    packet: dict[str, Any],
    function_plan: dict[str, Any],
    fragments: list[RegionFragment],
) -> tuple[str, dict[str, Any]]:
    """Join an exact planned cover; reject gaps, overlap, or state drift."""

    regions = composition_regions_from_plan(function_plan)
    if not regions:
        raise CompositionError("function plan has no proven composition regions")
    if len(fragments) != len(regions):
        raise CompositionError("fragment count does not match the composition plan")

    bodies: list[str] = []
    attribution: list[dict[str, Any]] = []
    previous_exit: str | None = None
    for region, fragment in zip(regions, fragments):
        _check_fragment(region, fragment)
        if previous_exit is not None and previous_exit != fragment.entry_state:
            raise CompositionError(
                f"boundary state mismatch before region {region.region_id}"
            )
        previous_exit = fragment.exit_state
        body = fragment.assembly_body.rstrip()
        if any(_DIRECTIVE.match(line) for line in body.splitlines()):
            raise CompositionError(
                f"region {region.region_id} contains a function-level directive"
            )
        bodies.append(body)
        attribution.append(
            {
                "region_id": region.region_id,
                "engine": fragment.engine,
                "engine_result_id": fragment.engine_result_id,
                "instruction_ids": list(fragment.instruction_ids),
            }
        )

    planned_ids = [
        instruction_id
        for region in regions
        for instruction_id in region.instruction_ids
    ]
    source_ids = [
        str(item["instruction_id"])
        for item in function_plan.get("instructions", [])
    ]
    if planned_ids != source_ids:
        raise CompositionError("composition regions are not an exact source cover")

    symbol = str(packet["symbol"])
    visibility = [] if packet.get("exported") else [f".hidden {symbol}"]
    assembly = "\n".join(
        [
            ".text",
            ".p2align 2",
            f".global {symbol}",
            *visibility,
            f".type {symbol}, %function",
            f"{symbol}:",
            *bodies,
            f".size {symbol}, .-{symbol}",
            "",
        ]
    )
    return assembly, {
        "composer": REGION_COMPOSER_VERSION,
        "function_plan_id": function_plan.get("plan_id"),
        "region_ids": [region.region_id for region in regions],
        "fragments": attribution,
    }


def _check_fragment(region: TranslationRegion, fragment: RegionFragment) -> None:
    if fragment.region_id != region.region_id:
        raise CompositionError("fragment order or region identity does not match")
    if fragment.instruction_ids != region.instruction_ids:
        raise CompositionError(
            f"region {region.region_id} fragment does not cover its exact instructions"
        )
    if fragment.entry_state != region.entry_state or fragment.exit_state != region.exit_state:
        raise CompositionError(
            f"region {region.region_id} changed its boundary-state contract"
        )
    if not fragment.engine or not fragment.engine_result_id:
        raise CompositionError(
            f"region {region.region_id} lacks engine attribution"
        )
    if not fragment.assembly_body.strip():
        raise CompositionError(f"region {region.region_id} has an empty body")
