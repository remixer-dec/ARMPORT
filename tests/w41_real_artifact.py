"""Small ordinary-pipeline artifacts used by the W41 AFTER matrix.

The helper deliberately builds the artifact through extraction, analysis,
layout admission, wide lowering, manifest construction, and boundary binding.
It is not a hand-authored FrozenTarget fixture.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from armport.analyze import analyze_functions
from armport.extract import scan_elf
from armport.layout import validate_and_freeze_layouts
from armport.rule_engine import RuleTranslationEngine
from armport.rule_verification_adapter import RuleAssemblerConfiguration
from armport.translate import translate_functions
from armport.translation_engine import (
    EngineRequest,
    build_function_plan,
    region_from_plan,
)
from armport.verify import Assembler
from armport.wide_data import build_wide_data_plan, wide_plan_for_function
from armport.wide_verification import WideRuleBoundaryAdapter


TARGET = "aarch64-linux-android21"


@dataclass(frozen=True, slots=True)
class W41RealArtifact:
    boundary: object
    target_object: Path
    runtime_source: Path
    wide_plan: dict[str, Any]
    layouts: dict[str, Any]


def _pointer_prototype() -> dict[str, Any]:
    return {
        "arguments": [{"role": "pointer"}],
        "arguments_complete": True,
        "return_role": "pointer",
        "provenance": "user_prototype",
    }


def build_w41_record_pointer_artifact(root: Path) -> W41RealArtifact:
    """Build a real wide target that reads a mapped pointer field and returns it."""

    source = root / "w41-record-pointer.S"
    source_object = root / "w41-record-pointer.o"
    source.write_text(
        ".syntax unified\n.arm\n.text\n"
        ".global read_field\n.type read_field,%function\nread_field:\n"
        "ldr r0, [r0, #4]\n"
        "bx lr\n"
        ".size read_field, .-read_field\n",
        encoding="utf-8",
    )
    subprocess.run(
        ["arm-linux-gnueabihf-as", "-o", str(source_object), str(source)],
        check=True,
        capture_output=True,
        text=True,
    )
    packets, rejected = scan_elf(source_object)
    if rejected or len(packets) != 1:
        raise AssertionError("W41 source artifact extraction failed")
    functions, context, candidates = analyze_functions(
        packets,
        prototypes={"functions": {"read_field": _pointer_prototype()}},
        address_profile="wide_data64",
    )
    by_origin = {
        item["origin"]["origin_id"]: item
        for item in candidates["object_candidates"]
    }
    base = next(
        item for origin, item in by_origin.items()
        if origin.endswith(":arg:r0")
    )
    pointee = next(
        item for origin, item in by_origin.items()
        if origin.endswith(":arg:r0:field:4")
    )
    layouts = validate_and_freeze_layouts(
        {
            "ledger_version": 3,
            "selected_families": ["record", "pointee"],
            "object_families": [
                {
                    "object_family": "record",
                    "source_candidates": [base["candidate_id"]],
                    "outcome": "wide_data64",
                    "armv7_size": 8,
                    "aarch64_size": 16,
                    "armv7_alignment": 4,
                    "aarch64_alignment": 8,
                    "fields": [{
                        "armv7_offset": 4,
                        "aarch64_offset": 8,
                        "role": "pointer",
                        "confidence": 1.0,
                    }],
                },
                {
                    "object_family": "pointee",
                    "source_candidates": [pointee["candidate_id"]],
                    "outcome": "opaque",
                    "armv7_size": 4,
                    "aarch64_size": 4,
                    "armv7_alignment": 4,
                    "aarch64_alignment": 4,
                    "fields": [],
                },
            ],
            "unresolved_candidates": [],
        },
        candidates,
    )
    module_plan = build_wide_data_plan(
        selected_families=["record", "pointee"],
        layout_candidates=candidates,
        approved_layouts=layouts,
        module_context=context,
        functions=functions,
    )
    if module_plan["admission"]["decision"] != "ADMIT":
        raise AssertionError("W41 wide artifact was not admitted")
    packet = functions[0]
    view = wide_plan_for_function(packet["function_id"], module_plan)
    if view is None:
        raise AssertionError("W41 wide function plan is missing")
    family_names = {
        item["object_family"] for item in view["family_references"]
    }
    facts = [
        item for item in layouts["object_families"]
        if item["object_family"] in family_names
    ]
    engine = RuleTranslationEngine(retain_target_maps=True)
    plan = build_function_plan(
        packet=packet,
        related_prototypes=context["known_prototypes"],
        layout_facts=facts,
        target_style="speed",
        target=TARGET,
        route=["rules"],
        address_profile="wide_data64",
        wide_contract_id=module_plan["contract_id"],
    )
    request = EngineRequest(
        packet=packet,
        function_plan=plan,
        region=region_from_plan(plan),
        module_context=context,
        layout_facts=facts,
        target_style="speed",
        target=TARGET,
        address_profile="wide_data64",
        wide_plan=view,
    )
    result = engine.translate(request)
    if result.status != "translated":
        raise AssertionError("W41 wide artifact translation declined")
    manifests, failures = translate_functions(
        functions,
        provider=None,
        module_context=context,
        layout_candidates=candidates,
        frozen_layouts=layouts,
        generated_dir=root / "generated",
        manifest_dir=root / "manifests",
        artifact_dir=root / "artifacts",
        translation_route=["rules"],
        address_profile="wide_data64",
        engines={"rules": engine},
        target_style="speed",
        target=TARGET,
    )
    if failures or len(manifests) != 1:
        raise AssertionError("W41 wide artifact manifest construction failed")
    assembler = Assembler(["aarch64-linux-gnu-as"], "gas", TARGET)
    adapter = WideRuleBoundaryAdapter(assembler)
    boundary = adapter.bind(
        source_elf=source_object,
        request=request,
        result=result,
        manifest=manifests[0],
        engine=engine,
    )
    target_source = root / "w41-record-pointer-target.S"
    target_object = root / "w41-record-pointer-target.o"
    target_source.write_text(result.assembly or "", encoding="utf-8")
    subprocess.run(
        ["aarch64-linux-gnu-as", "-o", str(target_object), str(target_source)],
        check=True,
        capture_output=True,
        text=True,
    )
    return W41RealArtifact(
        boundary, target_object, target_source, module_plan, layouts
    )
