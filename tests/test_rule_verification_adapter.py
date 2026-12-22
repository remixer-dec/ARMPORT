from __future__ import annotations

import copy
import json
import subprocess
import tempfile
import unittest
from dataclasses import dataclass
from dataclasses import replace
from pathlib import Path
from typing import Any

from elftools.elf.elffile import ELFFile

from armport.analyze import analyze_functions
from armport.extract import scan_elf
from armport.io import stable_digest
from armport.layout import validate_and_freeze_layouts
from armport.emulator_resources import ExecutionPageGeometry
from armport.object_verify import inspect_function_object
from armport.rule_engine import RuleTranslationEngine
from armport.rule_verification_adapter import (
    DirectRuleCaseSpecification,
    DirectRuleInitialState,
    DirectRuleMutationSpecification,
    DirectRuleQualificationEvidence,
    DirectRuleQualificationSpecification,
    RuleVerificationBindingRecord,
    RuleVerificationBoundary,
    RuleVerificationBoundaryAdapter,
    _resolve_target_maps,
)
from armport.rule_verification_execution import (
    DirectRuleExecutors,
    DirectRuleObservationConverter,
    direct_rule_evidence_bytes,
    execute_direct_rule_evidence_shard,
    merge_direct_rule_evidence,
    replay_direct_rule_evidence,
)
from armport.translate import translate_functions
from armport.translation_engine import (
    ENGINE_CONTRACT_VERSION,
    EngineRequest,
    EngineResult,
    build_function_plan,
    region_from_plan,
)
from armport.verification_boundary import FrozenTarget, MappedImageRegion, VerificationBoundaryError
from armport.verification_execution import BoundaryObservationValidator, execute_verification_case
from armport.verify import Assembler
from armport.wide_data import build_wide_data_plan, wide_plan_for_function
from armport.verification_dispatch import (
    measure_verification_exact_pc_gate,
    validate_verification_evidence,
)

from .test_milestone_h import (
    _direct_packet,
    _instruction,
    _register,
)
from .test_milestone_i import _fixture as _composition_fixture
from .wide_adapter_fixture import reviewed_record_adapter
from .w40_logical_fixture import W40_LOGICAL_FIXTURE, W40_OWNER_HELPER_INVENTORY
from .w41_domain_fixture import (
    W41_COMMON_DOMAIN_CASES,
    W41_EXTENSION_DOMAIN_CASES,
)


TARGET = "aarch64-linux-android21"


@dataclass(frozen=True, slots=True)
class _RuleFixture:
    source_path: Path
    packet: dict[str, Any]
    module_context: dict[str, Any]
    plan: dict[str, Any]
    request: EngineRequest
    result: EngineResult
    manifest: dict[str, Any]


class _InterruptMappedRuleEngine(RuleTranslationEngine):
    def __init__(self) -> None:
        super().__init__(retain_target_maps=True)

    def translate(self, request: EngineRequest) -> EngineResult:
        if request.region.start_offset != 0:
            raise KeyboardInterrupt("stop after the first mapped fragment")
        return super().translate(request)


class _WholeMappedRuleEngine(RuleTranslationEngine):
    def __init__(self) -> None:
        super().__init__(retain_target_maps=True)

    def translate(self, request: EngineRequest) -> EngineResult:
        if request.region.kind != "full_function":
            return EngineResult(
                status="declined",
                diagnostics=["direct fixture requires one complete rule function"],
            )
        return super().translate(request)


def _assemble_rule_fixture(
    root: Path,
    *,
    name: str,
    source_isa: str,
    body: tuple[str, ...],
    prototype: dict[str, Any],
    engine: RuleTranslationEngine | None = None,
    allow_layout_candidates: bool = False,
    address_profile: str | None = None,
) -> _RuleFixture:
    """Build and translate one real ELF32 ARM rule fixture."""

    if source_isa not in {"arm", "thumb"}:
        raise ValueError("fixture source ISA must be arm or thumb")
    source_path = root / f"{name}.o"
    assembly_path = root / f"{name}.S"
    mode_directives = (
        (".thumb", ".p2align 1", ".thumb_func")
        if source_isa == "thumb"
        else (".arm", ".p2align 2")
    )
    assembly_path.write_text(
        "\n".join(
            (
                ".syntax unified",
                *mode_directives[:2],
                ".text",
                f".global {name}",
                *mode_directives[2:],
                f".type {name}, %function",
                f"{name}:",
                *(f"    {line}" for line in body),
                f".size {name}, .-{name}",
                "",
            )
        ),
        encoding="utf-8",
    )
    command = ["arm-linux-gnueabihf-as"]
    if source_isa == "thumb":
        command.append("-mthumb")
    assembled = subprocess.run(
        [*command, "-o", str(source_path), str(assembly_path)],
        text=True,
        capture_output=True,
        check=False,
    )
    if assembled.returncode:
        raise AssertionError(assembled.stderr)

    packets, rejected = scan_elf(source_path)
    if rejected or len(packets) != 1:
        raise AssertionError(
            f"fixture extraction failed: packets={len(packets)} rejected={len(rejected)}"
        )
    analyzed, module_context, layouts = analyze_functions(
        packets,
        prototypes={"functions": {name: prototype}},
    )
    if len(analyzed) != 1 or (
        layouts.get("object_candidates") and not allow_layout_candidates
    ):
        raise AssertionError("fixture analysis did not produce one direct function")
    packet = analyzed[0]
    plan = build_function_plan(
        packet=packet,
        related_prototypes=module_context["known_prototypes"],
        layout_facts=[],
        target_style="speed",
        target=TARGET,
        route=["rules"],
        address_profile=address_profile,
    )
    request = EngineRequest(
        packet=packet,
        function_plan=plan,
        region=region_from_plan(plan),
        module_context=module_context,
        layout_facts=[],
        target_style="speed",
        target=TARGET,
        address_profile=address_profile or "compat32",
    )
    result = (engine or RuleTranslationEngine()).translate(request)
    if result.status != "translated":
        raise AssertionError("fixture rule translation declined: " + "; ".join(result.diagnostics))
    manifests, failures = translate_functions(
        [packet],
        provider=None,
        module_context=module_context,
        layout_candidates={"object_candidates": []},
        frozen_layouts={"object_families": []},
        generated_dir=root / f"{name}-generated",
        manifest_dir=root / f"{name}-manifests",
        translation_route=["rules"],
        artifact_dir=root / f"{name}-artifacts",
        engines={"rules": engine or RuleTranslationEngine()},
        target_style="speed",
        target=TARGET,
        force=True,
        address_profile=address_profile,
    )
    if failures or len(manifests) != 1:
        raise AssertionError("fixture manifest construction failed")
    manifest = manifests[0]
    if Path(manifest["output_file"]).read_text(encoding="utf-8") != result.assembly:
        raise AssertionError("fixture direct and manifested results disagree")
    return _RuleFixture(
        source_path=source_path,
        packet=packet,
        module_context=module_context,
        plan=plan,
        request=request,
        result=result,
        manifest=manifest,
    )


def _integer_prototype(argument_count: int = 2) -> dict[str, Any]:
    return {
        "arguments": [{"role": "signed_integer"} for _ in range(argument_count)],
        "return_role": "signed_integer",
        "arguments_complete": True,
        "variadic": False,
    }


def _pointer_prototype() -> dict[str, Any]:
    return {
        "arguments": [{"role": "pointer"}, {"role": "signed_integer"}],
        "return_role": "signed_integer",
        "arguments_complete": True,
        "variadic": False,
    }


def _assemble_target(root: Path, name: str, assembly: str) -> Path:
    source_path = root / f"{name}.S"
    object_path = root / f"{name}.o"
    source_path.write_text(assembly, encoding="utf-8")
    assembled = subprocess.run(
        ["aarch64-linux-gnu-as", "-o", str(object_path), str(source_path)],
        text=True,
        capture_output=True,
        check=False,
    )
    if assembled.returncode:
        raise AssertionError(assembled.stderr)
    return object_path


def _function_bytes_and_symbols(
    object_path: Path, symbol: str
) -> tuple[bytes, dict[str, int]]:
    with object_path.open("rb") as stream:
        elf = ELFFile(stream)
        symtab = elf.get_section_by_name(".symtab")
        if symtab is None:
            raise AssertionError("assembled fixture has no symbol table")
        symbols = {
            item.name: int(item["st_value"])
            for item in symtab.iter_symbols()
            if item.name
        }
        matches = symtab.get_symbol_by_name(symbol)
        if not matches or len(matches) != 1:
            raise AssertionError("assembled fixture function symbol is ambiguous")
        function = matches[0]
        section = elf.get_section(int(function["st_shndx"]))
        start = int(function["st_value"])
        size = int(function["st_size"])
        return section.data()[start : start + size], symbols


def _independently_validated_mutant_boundary(
    root: Path,
    *,
    fixture: _RuleFixture,
    boundary: RuleVerificationBoundary,
    name: str,
    assembly: str,
) -> RuleVerificationBoundary:
    mutant_object = _assemble_target(root, name, assembly)
    report, diagnostics = inspect_function_object(
        mutant_object,
        symbol=str(fixture.packet["symbol"]),
        source_calls=[],
        source_globals=[],
        prototype=fixture.module_context["known_prototypes"][fixture.packet["symbol"]],
        known_prototypes=fixture.module_context["known_prototypes"],
    )
    if report["status"] != "passed" or any(
        item.severity == "error" for item in diagnostics
    ):
        raise AssertionError("mutant object did not pass independent inspection")
    mutant_bytes, mutant_maps = _resolve_target_maps(
        mutant_object.read_bytes(),
        symbol=str(fixture.packet["symbol"]),
        declarations=fixture.result.metadata["target_maps"],
        region_id=fixture.request.region.region_id,
        source_ids=fixture.request.region.instruction_ids,
        decoded=report["instructions"],
    )
    mutant_target = FrozenTarget.create(
        source_artifact_identity=boundary.target.source_artifact_identity,
        source_region_id=boundary.target.source_region_id,
        source_instruction_ids=boundary.target.source_instruction_ids,
        backend_label=boundary.target.backend_label,
        compatibility_labels=boundary.target.compatibility_labels,
        target_bytes=mutant_bytes,
        executable_ranges=boundary.target.executable_ranges,
        region_mappings=mutant_maps,
        entries=boundary.target.entries,
        exits=boundary.target.exits,
        abi=boundary.target.abi,
        state_projection=boundary.target.state_projection,
        memory_requirements=boundary.target.memory_requirements,
        relocation_requirements=(),
        runtime_requirements=(),
        executor_identity=boundary.target.executor_identity,
        artifact_identity=stable_digest({"mutation_target": mutant_bytes.hex()}),
        validation_identity=stable_digest(
            {
                "mutation": name,
                "instructions": report["instructions"],
                "relocation_count": len(report.get("relocations", [])),
            }
        ),
    )
    return RuleVerificationBoundary(
        source_image=boundary.source_image,
        source_region=boundary.source_region,
        target=mutant_target,
        assembler_configuration=boundary.assembler_configuration,
        packet_record=boundary.packet_record,
        plan_record=boundary.plan_record,
        result_record=boundary.result_record,
        manifest_record=boundary.manifest_record,
        object_report_record=json.dumps(
            {**report, "object": "independently-validated-mutant"},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii"),
    )


def _mapped_request(
    packet: dict[str, Any],
    *,
    known_prototypes: dict[str, Any] | None = None,
    native_ownership: dict[str, Any] | None = None,
) -> tuple[EngineRequest, EngineResult]:
    module_context: dict[str, Any] = {
        "known_prototypes": known_prototypes or {},
    }
    if native_ownership is not None:
        plan_body = {
            "schema_version": 2,
            "functions": {packet["function_id"]: native_ownership},
        }
        module_context["native_ownership_plan"] = {
            **plan_body,
            "plan_id": stable_digest(plan_body),
        }
    plan = build_function_plan(
        packet=packet,
        related_prototypes=module_context["known_prototypes"],
        layout_facts=[],
        target_style="speed",
        target=TARGET,
        route=["rules"],
        native_ownership=native_ownership,
    )
    request = EngineRequest(
        packet=packet,
        function_plan=plan,
        region=region_from_plan(plan),
        module_context=module_context,
        layout_facts=[],
        target_style="speed",
        target=TARGET,
    )
    result = RuleTranslationEngine(retain_target_maps=True).translate(request)
    return request, result


def _scalar_state(label: str, *values: int) -> DirectRuleInitialState:
    registers = tuple(values) + tuple(
        (0x10203040 + index * 0x11111111) & 0xFFFFFFFF
        for index in range(len(values), 13)
    )
    return DirectRuleInitialState(
        registers=registers,
        nzcv=0b1010,
        stack_pointer=0x401000,
        stack_bytes=bytes((index * 17 + 3) & 0xFF for index in range(0x1000)),
        memory_regions=(),
        instruction_limit=64,
        recipe_label=label,
    )


def _memory_state(
    label: str,
    *,
    pointer: int,
    value: int,
    region_start: int | None,
    permissions: tuple[str, ...] = ("read", "write"),
) -> DirectRuleInitialState:
    scalar = _scalar_state(label, pointer, value)
    regions = (
        ()
        if region_start is None
        else (
            MappedImageRegion(
                "data",
                region_start,
                bytes((index * 29 + 11) & 0xFF for index in range(0x1000)),
                permissions,
                0x1000,
            ),
        )
    )
    return replace(scalar, memory_regions=regions)


class RuleVerificationAdapterTests(unittest.TestCase):
    def test_w41_fixture_inputs_are_not_raw_address_evidence(self) -> None:
        cases = (*W41_COMMON_DOMAIN_CASES, *W41_EXTENSION_DOMAIN_CASES)
        self.assertTrue(cases)
        self.assertTrue(all(item.source_object_ids for item in cases))
        self.assertTrue(all(item.expected_logical_effects for item in cases))
        self.assertFalse(
            any(
                "address" in effect
                for item in cases
                for effect in item.expected_logical_effects
            )
        )

    def test_w40_fixture_is_reusable_by_adapter_replay_cases(self) -> None:
        fixture = W40_LOGICAL_FIXTURE

        self.assertEqual(
            fixture.aliases[0].object_id, fixture.aliases[1].object_id
        )
        self.assertEqual(
            fixture.aliases[0].target_address,
            fixture.aliases[1].target_address,
        )
        self.assertNotEqual(
            fixture.aliases[0].object_id, fixture.distinct_pointer.object_id
        )
        self.assertEqual(
            fixture.record.target_base & 0xFFFFFFFF,
            fixture.distinct.target_base & 0xFFFFFFFF,
        )
        self.assertEqual(
            fixture.pointer_field.value_label, fixture.aliases[0].label
        )
        self.assertEqual(
            dict(W40_OWNER_HELPER_INVENTORY)[
                "tests.test_rule_verification_adapter"
            ][-1][0],
            "replay",
        )

    def test_w31_reviewed_external_adapter_binds_exact_frozen_call(self) -> None:
        engine = RuleTranslationEngine(retain_target_maps=True)
        binder = RuleVerificationBoundaryAdapter(
            Assembler(["aarch64-linux-gnu-as"], "gas", TARGET)
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "external.S"
            source_elf = root / "external.o"
            source.write_text(
                ".syntax unified\n.arm\n.text\n"
                ".global external\n.type external,%function\n"
                "external:\nmov r2,r1\nstr r2,[r1,#4]\n"
                "mov r0,r1\nbl consume\nbx lr\n"
                ".size external,.-external\n", encoding="utf-8",
            )
            subprocess.run(
                ["arm-linux-gnueabihf-as", "-o", str(source_elf), str(source)],
                check=True, capture_output=True,
            )
            packets, rejected = scan_elf(source_elf)
            self.assertFalse(rejected)
            prototypes = {"functions": {
                "external": {
                    "arguments": [{"role": "signed_integer"}, {"role": "pointer"}],
                    "arguments_complete": True, "return_role": "signed_integer",
                    "provenance": "user_prototype",
                },
                "consume": {
                    "arguments": [{"role": "pointer"}],
                    "arguments_complete": True, "return_role": "signed_integer",
                    "provenance": "user_prototype",
                },
            }}
            functions, context, candidates = analyze_functions(
                packets, prototypes=prototypes, address_profile="wide_data64",
            )
            adapter = reviewed_record_adapter()
            context["dependency_resolution"] = {"symbols": [{
                "status": "adapter", "wide_call": adapter,
            }]}
            layouts = validate_and_freeze_layouts({
                "ledger_version": 3,
                "selected_families": ["record"],
                "object_families": [{
                    "object_family": "record",
                    "source_candidates": [item["candidate_id"] for item in
                                          candidates["object_candidates"]],
                    "outcome": "wide_data64",
                    "fields": [{"armv7_offset": 4, "aarch64_offset": 8,
                                "role": "pointer", "confidence": 1.0}],
                    "armv7_size": 8, "aarch64_size": 16,
                    "armv7_alignment": 4, "aarch64_alignment": 8,
                }],
                "unresolved_candidates": [],
            }, candidates)
            module_plan = build_wide_data_plan(
                selected_families=["record"], layout_candidates=candidates,
                approved_layouts=layouts, module_context=context,
                functions=functions, call_adapters=[adapter],
            )
            self.assertEqual(module_plan["admission"]["decision"], "ADMIT")
            packet = functions[0]
            view = wide_plan_for_function(packet["function_id"], module_plan)
            facts = layouts["object_families"]
            plan = build_function_plan(
                packet=packet, related_prototypes=context["known_prototypes"],
                layout_facts=facts, target_style="speed", target=TARGET,
                route=["rules"], address_profile="wide_data64",
                wide_contract_id=module_plan["contract_id"],
            )
            request = EngineRequest(
                packet=packet, function_plan=plan, region=region_from_plan(plan),
                module_context=context, layout_facts=facts,
                target_style="speed", target=TARGET,
                address_profile="wide_data64", wide_plan=view,
            )
            result = engine.translate(request)
            self.assertEqual(result.status, "translated", result.diagnostics)
            manifests, failures = translate_functions(
                functions, provider=None, module_context=context,
                layout_candidates=candidates, frozen_layouts=layouts,
                generated_dir=root / "generated", manifest_dir=root / "manifests",
                artifact_dir=root / "artifacts", translation_route=["rules"],
                address_profile="wide_data64", engines={"rules": engine},
                target_style="speed", target=TARGET,
            )
            self.assertFalse(failures)
            boundary = binder.bind(
                source_elf=source_elf, request=request, result=result,
                manifest=manifests[0], engine=engine,
            )
            self.assertEqual(
                [(item.kind, item.symbol) for item in
                 boundary.target.relocation_requirements],
                [("R_AARCH64_CALL26", "adapter_roundtrip_record")],
            )
            self.assertEqual(boundary.target.runtime_requirements, ())
            changed_view = copy.deepcopy(view)
            changed_view["call_edges"][0]["target_symbol"] = "consume"
            with self.assertRaises(VerificationBoundaryError) as failure:
                binder.bind(
                    source_elf=source_elf,
                    request=replace(request, wide_plan=changed_view),
                    result=result, manifest=manifests[0], engine=engine,
                )
            self.assertEqual(failure.exception.code, "DIRECT_RESULT_MISMATCH")

    def test_w22_wide_allocator_freezes_call_relocation_and_runtime(self) -> None:
        engine = RuleTranslationEngine(retain_target_maps=True)
        adapter = RuleVerificationBoundaryAdapter(
            Assembler(["aarch64-linux-gnu-as"], "gas", TARGET)
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "wide_module.S"
            source_elf = root / "wide_module.o"
            source.write_text(
                ".syntax unified\n.arm\n.text\n"
                ".global make_record\n.type make_record,%function\n"
                "make_record:\nmov r0,#8\nbl malloc\nbx lr\n"
                ".size make_record,.-make_record\n"
                ".global read_field\n.type read_field,%function\n"
                "read_field:\nbl make_record\nldr r0,[r0,#4]\nbx lr\n"
                ".size read_field,.-read_field\n", encoding="utf-8",
            )
            subprocess.run(
                ["arm-linux-gnueabihf-as", "-o", str(source_elf), str(source)],
                check=True, capture_output=True,
            )
            packets, rejected = scan_elf(source_elf)
            self.assertFalse(rejected)
            prototypes = {"functions": {
                "make_record": {"arguments": [], "arguments_complete": True,
                                "return_role": "pointer", "provenance": "user_prototype"},
                "read_field": {"arguments": [], "arguments_complete": True,
                               "return_role": "pointer", "provenance": "user_prototype"},
                "malloc": {"arguments": [{"role": "size"}], "arguments_complete": True,
                           "return_role": "pointer", "provenance": "user_prototype"},
            }}
            functions, context, candidates = analyze_functions(
                packets, prototypes=prototypes, address_profile="wide_data64",
            )
            sources = candidates["object_candidates"]
            allocation = next(item for item in sources
                              if item["allocation_sites"])
            record_sources = [item["candidate_id"] for item in sources
                              if item["cluster_id"] == allocation["cluster_id"]]
            payload_sources = [item["candidate_id"] for item in sources
                               if item["cluster_id"] != allocation["cluster_id"]]
            layouts = validate_and_freeze_layouts({
                "ledger_version": 3,
                "selected_families": ["record", "payload"],
                "object_families": [
                    {"object_family": "record", "source_candidates": record_sources,
                     "outcome": "wide_data64", "armv7_size": 8, "aarch64_size": 16,
                     "armv7_alignment": 4, "aarch64_alignment": 8,
                     "fields": [{"armv7_offset": 4, "aarch64_offset": 8,
                                 "role": "pointer", "confidence": 1.0}],
                     "allocation_facts": [{
                         "site_id": allocation["allocation_sites"][0]["site_id"],
                         "aarch64_size": 16,
                     }]},
                    {"object_family": "payload", "source_candidates": payload_sources,
                     "outcome": "opaque", "armv7_size": 4, "aarch64_size": 4,
                     "armv7_alignment": 4, "aarch64_alignment": 4, "fields": []},
                ], "unresolved_candidates": [],
            }, candidates)
            module_plan = build_wide_data_plan(
                selected_families=["record", "payload"],
                layout_candidates=candidates, approved_layouts=layouts,
                module_context=context, functions=functions,
            )
            self.assertEqual(module_plan["admission"]["decision"], "ADMIT")
            packet = next(item for item in functions
                          if item["symbol"] == "make_record")
            view = wide_plan_for_function(packet["function_id"], module_plan)
            self.assertIsNotNone(view)
            names = {item["object_family"] for item in view["family_references"]}
            facts = [item for item in layouts["object_families"]
                     if item["object_family"] in names]
            plan = build_function_plan(
                packet=packet, related_prototypes=context["known_prototypes"],
                layout_facts=facts, target_style="speed", target=TARGET,
                route=["rules"], address_profile="wide_data64",
                wide_contract_id=module_plan["contract_id"],
            )
            request = EngineRequest(
                packet=packet, function_plan=plan, region=region_from_plan(plan),
                module_context=context, layout_facts=facts,
                target_style="speed", target=TARGET,
                address_profile="wide_data64", wide_plan=view,
            )
            result = engine.translate(request)
            self.assertEqual(result.status, "translated", result.diagnostics)
            self.assertIn("strb wzr, [x15], #1", result.assembly)
            self.assertTrue(any("padding_contract" in item
                                for item in result.metadata["wide_site_maps"]))
            manifests, failures = translate_functions(
                functions, provider=None, module_context=context,
                layout_candidates=candidates, frozen_layouts=layouts,
                generated_dir=root / "generated", manifest_dir=root / "manifests",
                artifact_dir=root / "artifacts", translation_route=["rules"],
                address_profile="wide_data64", engines={"rules": engine},
                target_style="speed", target=TARGET,
            )
            self.assertFalse(failures)
            manifest = next(item for item in manifests
                            if item["function_id"] == packet["function_id"])
            self.assertEqual(manifest["function_plan_id"], plan["plan_id"])
            boundary = adapter.bind(
                source_elf=source_elf, request=request, result=result,
                manifest=manifest, engine=engine,
            )
            self.assertEqual(
                [(item.kind, item.symbol)
                 for item in boundary.target.relocation_requirements],
                [("R_AARCH64_CALL26", "__armport_wide_malloc")],
            )
            self.assertEqual(
                [item.name for item in boundary.target.runtime_requirements],
                ["__armport_wide_malloc"],
            )
            runtime_call = next(
                item["call_contract"]
                for item in result.metadata["wide_site_maps"]
                if "call_contract" in item
            )
            self.assertEqual(
                (runtime_call["original_symbol"], runtime_call["runtime_symbol"],
                 runtime_call["object_family"], runtime_call["family_tag"]),
                ("malloc", "__armport_wide_malloc", "record", 2),
            )
            self.assertEqual(
                [item.requirement_id.split(":", 1)[0]
                 for item in boundary.target.memory_requirements],
                ["padding"],
            )
            mutated_source = root / "padding_mutation.S"
            mutated_object = root / "padding_mutation.o"
            mutated_source.write_text(
                result.assembly.replace("strb wzr, [x15], #1",
                                        "strb w1, [x15], #1"),
                encoding="utf-8",
            )
            subprocess.run(
                ["aarch64-linux-gnu-as", "-o", str(mutated_object),
                 str(mutated_source)], check=True, capture_output=True,
            )
            _, diagnostics = inspect_function_object(
                mutated_object, symbol="make_record", source_calls=packet["calls"],
                wide_contract={
                    "site_maps": result.metadata["wide_site_maps"],
                    "frame_contract": result.metadata["wide_frame_contract"],
                    "packet": packet, "layouts": layouts,
                },
            )
            self.assertIn("object_wide_padding_program",
                          {item.code for item in diagnostics})
            family_source = root / "runtime_family_mutation.S"
            family_object = root / "runtime_family_mutation.o"
            changed_family = result.assembly.replace(
                "movz x1, #2", "movz x1, #1", 1
            )
            self.assertNotEqual(changed_family, result.assembly)
            family_source.write_text(changed_family, encoding="utf-8")
            subprocess.run(
                ["aarch64-linux-gnu-as", "-o", str(family_object),
                 str(family_source)], check=True, capture_output=True,
            )
            _, family_diagnostics = inspect_function_object(
                family_object, symbol="make_record", source_calls=packet["calls"],
                wide_contract={
                    "site_maps": result.metadata["wide_site_maps"],
                    "frame_contract": result.metadata["wide_frame_contract"],
                    "packet": packet, "layouts": layouts,
                },
            )
            self.assertIn(
                "object_wide_runtime_arguments",
                {item.code for item in family_diagnostics},
            )
            persisted = adapter.persist(root, boundary)
            self.assertEqual(adapter.load(
                persisted, source_elf=source_elf, request=request,
                result=result, manifest=manifest, engine=engine,
                reproduce=True,
            ), boundary)

    def test_w22_real_wide_object_binds_layout_frame_and_memory(self) -> None:
        engine = RuleTranslationEngine(retain_target_maps=True)
        adapter = RuleVerificationBoundaryAdapter(
            Assembler(["aarch64-linux-gnu-as"], "gas", TARGET)
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "wide_record.S"
            source_elf = root / "wide_record.o"
            source.write_text(
                ".syntax unified\n.arm\n.text\n.global read_field\n"
                ".type read_field,%function\nread_field:\n"
                "ldr r0, [r0, #4]\nbx lr\n"
                ".size read_field,.-read_field\n", encoding="utf-8",
            )
            subprocess.run(
                ["arm-linux-gnueabihf-as", "-o", str(source_elf), str(source)],
                check=True, capture_output=True,
            )
            packets, rejected = scan_elf(source_elf)
            self.assertFalse(rejected)
            functions, context, candidates = analyze_functions(
                packets,
                prototypes={"functions": {"read_field": {
                    "arguments": [{"role": "pointer"}],
                    "arguments_complete": True,
                    "return_role": "pointer",
                    "provenance": "user_prototype",
                }}}, address_profile="wide_data64",
            )
            by_origin = {item["origin"]["origin_id"]: item
                         for item in candidates["object_candidates"]}
            base = next(item for origin, item in by_origin.items()
                        if origin.endswith(":arg:r0"))
            pointee = next(item for origin, item in by_origin.items()
                           if origin.endswith(":arg:r0:field:4"))
            layouts = validate_and_freeze_layouts({
                "ledger_version": 3,
                "selected_families": ["record", "pointee"],
                "object_families": [
                    {"object_family": "record", "source_candidates": [base["candidate_id"]],
                     "outcome": "wide_data64", "armv7_size": 8, "aarch64_size": 16,
                     "armv7_alignment": 4, "aarch64_alignment": 8,
                     "fields": [{"armv7_offset": 4, "aarch64_offset": 8,
                                 "role": "pointer", "confidence": 1.0}]},
                    {"object_family": "pointee", "source_candidates": [pointee["candidate_id"]],
                     "outcome": "opaque", "armv7_size": 4, "aarch64_size": 4,
                     "armv7_alignment": 4, "aarch64_alignment": 4, "fields": []},
                ], "unresolved_candidates": [],
            }, candidates)
            module_plan = build_wide_data_plan(
                selected_families=["record", "pointee"],
                layout_candidates=candidates, approved_layouts=layouts,
                module_context=context, functions=functions,
            )
            self.assertEqual(module_plan["admission"]["decision"], "ADMIT")
            packet = functions[0]
            view = wide_plan_for_function(packet["function_id"], module_plan)
            self.assertIsNotNone(view)
            names = {item["object_family"] for item in view["family_references"]}
            facts = [item for item in layouts["object_families"]
                     if item["object_family"] in names]
            plan = build_function_plan(
                packet=packet, related_prototypes=context["known_prototypes"],
                layout_facts=facts, target_style="speed", target=TARGET,
                route=["rules"], address_profile="wide_data64",
                wide_contract_id=module_plan["contract_id"],
            )
            request = EngineRequest(
                packet=packet, function_plan=plan, region=region_from_plan(plan),
                module_context=context, layout_facts=facts,
                target_style="speed", target=TARGET,
                address_profile="wide_data64", wide_plan=view,
            )
            result = engine.translate(request)
            self.assertEqual(result.status, "translated", result.diagnostics)
            manifests, failures = translate_functions(
                functions, provider=None, module_context=context,
                layout_candidates=candidates, frozen_layouts=layouts,
                generated_dir=root / "generated", manifest_dir=root / "manifests",
                artifact_dir=root / "artifacts", translation_route=["rules"],
                address_profile="wide_data64", engines={"rules": engine},
                target_style="speed", target=TARGET,
            )
            self.assertFalse(failures)
            self.assertEqual(manifests[0]["function_plan_id"], plan["plan_id"])
            boundary = adapter.bind(
                source_elf=source_elf, request=request, result=result,
                manifest=manifests[0], engine=engine,
            )
            self.assertIn("wide_data64", boundary.target.compatibility_labels)
            self.assertEqual(len(boundary.target.memory_requirements), 1)
            self.assertEqual(len(boundary.target.region_mappings), 2)
            self.assertEqual(len(boundary.target.relocation_requirements), 0)
            validation = json.loads(boundary.target.validation_identity)
            self.assertEqual(validation["wide_contract_id"], module_plan["contract_id"])
            self.assertEqual(validation["frame_contract"]["compiler_spills"], [])
            self.assertEqual(manifests[0]["address_profile"], "wide_data64")
            self.assertEqual(manifests[0]["wide_contract_id"], module_plan["contract_id"])
            self.assertEqual(json.loads(boundary.object_report_record)["wide_contract_id"],
                             module_plan["contract_id"])
            with self.assertRaisesRegex(VerificationBoundaryError,
                                        "BOUNDARY_TARGET_IDENTITY_MISMATCH"):
                replace(boundary.target,
                        validation_identity=boundary.target.validation_identity
                        .replace('"record"', '"changed_record"', 1))
            with self.assertRaisesRegex(VerificationBoundaryError,
                                        "DIRECT_WIDE_EXECUTION_UNAVAILABLE"):
                adapter.execution_request(boundary, _scalar_state("wide-static-only"))
            persisted = adapter.persist(root, boundary)
            self.assertEqual(adapter.load(
                persisted, source_elf=source_elf, request=request,
                result=result, manifest=manifests[0], engine=engine,
                reproduce=True,
            ), boundary)
            changed_view = copy.deepcopy(view)
            changed_view["sites"] = []
            with self.assertRaisesRegex(VerificationBoundaryError,
                                        "DIRECT_BINDING_EXPECTATION_MISMATCH"):
                adapter.load(
                    persisted, source_elf=source_elf,
                    request=replace(request, wide_plan=changed_view),
                    result=result, manifest=manifests[0], engine=engine,
                )

    def test_explicit_compat32_profile_is_bound_to_target_and_replay(self) -> None:
        engine = RuleTranslationEngine(retain_target_maps=True)
        adapter = RuleVerificationBoundaryAdapter(
            Assembler(["aarch64-linux-gnu-as"], "gas", TARGET)
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            legacy = _assemble_rule_fixture(
                root,
                name="legacy_profile_arm",
                source_isa="arm",
                body=("add r0, r0, r1", "bx lr"),
                prototype=_integer_prototype(),
                engine=engine,
            )
            explicit = _assemble_rule_fixture(
                root,
                name="explicit_profile_arm",
                source_isa="arm",
                body=("add r0, r0, r1", "bx lr"),
                prototype=_integer_prototype(),
                engine=engine,
                address_profile="compat32",
            )
            legacy_boundary = adapter.bind(
                source_elf=legacy.source_path,
                request=legacy.request,
                result=legacy.result,
                manifest=legacy.manifest,
                engine=engine,
            )
            explicit_boundary = adapter.bind(
                source_elf=explicit.source_path,
                request=explicit.request,
                result=explicit.result,
                manifest=explicit.manifest,
                engine=engine,
            )
            self.assertNotIn("compat32", legacy_boundary.target.compatibility_labels)
            self.assertIn("compat32", explicit_boundary.target.compatibility_labels)
            persisted = adapter.persist(root, explicit_boundary)
            self.assertEqual(
                adapter.load(
                    persisted,
                    source_elf=explicit.source_path,
                    request=explicit.request,
                    result=explicit.result,
                    manifest=explicit.manifest,
                    engine=engine,
                    reproduce=True,
                ),
                explicit_boundary,
            )
            target = explicit_boundary.target
            relabeled = FrozenTarget.create(
                source_artifact_identity=target.source_artifact_identity,
                source_region_id=target.source_region_id,
                source_instruction_ids=target.source_instruction_ids,
                backend_label=target.backend_label,
                compatibility_labels=tuple(
                    label for label in target.compatibility_labels if label != "compat32"
                ),
                target_bytes=target.target_bytes,
                executable_ranges=target.executable_ranges,
                region_mappings=target.region_mappings,
                entries=target.entries,
                exits=target.exits,
                abi=target.abi,
                state_projection=target.state_projection,
                memory_requirements=target.memory_requirements,
                relocation_requirements=target.relocation_requirements,
                runtime_requirements=target.runtime_requirements,
                executor_identity=target.executor_identity,
                artifact_identity=target.artifact_identity,
                validation_identity=target.validation_identity,
            )
            with self.assertRaisesRegex(
                VerificationBoundaryError, "DIRECT_ADDRESS_PROFILE_MISMATCH"
            ):
                replace(explicit_boundary, target=relabeled)

    def test_real_arm_and_thumb_scalar_fixtures_expose_the_rule_contract(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            arm = _assemble_rule_fixture(
                root,
                name="rule_scalar_arm",
                source_isa="arm",
                body=(
                    "mov r2, r4",
                    "add r0, r0, r1",
                    "add r0, r0, r2",
                    "mov ip, r0",
                    "bx lr",
                ),
                prototype=_integer_prototype(),
            )
            thumb = _assemble_rule_fixture(
                root,
                name="rule_scalar_thumb",
                source_isa="thumb",
                body=(
                    "mov r2, r4",
                    "adds r0, r0, r1",
                    "adds r0, r0, r2",
                    "bx lr",
                ),
                prototype=_integer_prototype(),
            )

        self.assertEqual(arm.packet["source_isa"], "arm")
        self.assertEqual(thumb.packet["source_isa"], "thumb1")
        self.assertEqual(arm.packet["classification"]["lane"], "direct")
        self.assertEqual(thumb.packet["classification"]["lane"], "direct")
        self.assertIn("mov w2, w19", arm.result.assembly)
        self.assertIn("mov w16, w0", arm.result.assembly)
        self.assertIn("add w0, w0, w1", thumb.result.assembly)
        self.assertNotIn("adds w0", thumb.result.assembly)
        self.assertEqual(
            len(arm.result.metadata["matched_rules"]),
            len(arm.packet["instructions"]),
        )
        self.assertEqual(
            len(thumb.result.metadata["matched_rules"]),
            len(thumb.packet["instructions"]),
        )

    def test_retained_maps_preserve_default_identity_and_function_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = _assemble_rule_fixture(
                root,
                name="mapped_scalar_arm",
                source_isa="arm",
                body=(
                    "mov r2, r4",
                    "add r0, r0, r1",
                    "add r0, r0, r2",
                    "bx lr",
                ),
                prototype=_integer_prototype(),
            )
            mapped_engine = RuleTranslationEngine(retain_target_maps=True)
            mapped = mapped_engine.translate(fixture.request)
            default_object = _assemble_target(
                root, "default-target", fixture.result.assembly or ""
            )
            mapped_object = _assemble_target(
                root, "mapped-target", mapped.assembly or ""
            )
            default_bytes, _ = _function_bytes_and_symbols(
                default_object, "mapped_scalar_arm"
            )
            mapped_bytes, symbols = _function_bytes_and_symbols(
                mapped_object, "mapped_scalar_arm"
            )

        self.assertEqual(
            RuleTranslationEngine().identity(),
            {
                "contract_version": ENGINE_CONTRACT_VERSION,
                "name": "rules",
                "version": RuleTranslationEngine.version,
                "capabilities": list(RuleTranslationEngine.capabilities),
            },
        )
        self.assertEqual(
            mapped_engine.identity().get("configuration"),
            {"retain_target_maps": True},
        )
        self.assertEqual(default_bytes, mapped_bytes)
        maps = mapped.metadata["target_maps"]
        self.assertEqual(
            [item for mapping in maps for item in mapping["source_instruction_ids"]],
            list(fixture.request.region.instruction_ids),
        )
        self.assertTrue(
            all(
                set(mapping)
                == {
                    "mapping_id",
                    "region_id",
                    "source_instruction_ids",
                    "start_label",
                    "end_label",
                    "includes_synthesized_tail",
                }
                for mapping in maps
            )
        )
        self.assertTrue(
            all(
                mapping["start_label"] in symbols
                and mapping["end_label"] in symbols
                for mapping in maps
            )
        )

    def test_retained_maps_cover_consumed_empty_and_synthesized_rules(self) -> None:
        producer = _instruction(
            0,
            "movw",
            _register("r2"),
            {"type": "immediate", "value": 1},
        )
        producer["relocation"] = "global_object"
        consumer = _instruction(
            4,
            "movt",
            _register("r2"),
            {"type": "immediate", "value": 0},
        )
        consumer["relocation"] = "global_object"
        consumed_packet = _direct_packet(
            [producer, consumer, _instruction(8, "bx", _register("lr"))]
        )
        consumed_packet["global_references"] = ["global_object"]
        consumed_request, consumed = _mapped_request(consumed_packet)

        with tempfile.TemporaryDirectory() as temporary:
            empty = _assemble_rule_fixture(
                Path(temporary),
                name="mapped_empty_rule",
                source_isa="arm",
                body=(
                    "push {r4, r7, lr}",
                    "mov r7, sp",
                    "mov r0, r4",
                    "pop {r4, r7, pc}",
                ),
                prototype=_integer_prototype(1),
                engine=RuleTranslationEngine(retain_target_maps=True),
            )

        tail_packet = _direct_packet(
            [
                _instruction(
                    0,
                    "add",
                    _register("r0"),
                    _register("r0"),
                    {"type": "immediate", "value": 1},
                )
            ]
        )
        tail_packet["function_id"] = "sample.so:tail_wrapper"
        tail_packet["symbol"] = "tail_wrapper"
        tail_packet["code_size"] = 4
        tail_contract = {
            "shared_tail_transfer": {
                "transfer_kind": "fallthrough",
                "proof": "contiguous_exact_shared_suffix_v1",
                "target_symbol": "shared_suffix",
                "shared_start_offset": 4,
                "transfer_instruction_offset": None,
            }
        }
        _, tail = _mapped_request(
            tail_packet,
            native_ownership=tail_contract,
        )

        self.assertEqual(consumed.status, "translated", consumed.diagnostics)
        self.assertEqual(
            consumed.metadata["target_maps"][0]["source_instruction_ids"],
            list(consumed_request.region.instruction_ids[:2]),
        )
        empty_rules = empty.result.metadata["matched_rules"]
        empty_id = next(
            item["instruction_id"]
            for item in empty_rules
            if item["rule_id"] == "stack.frame_pointer.unused"
        )
        self.assertTrue(
            any(
                empty_id in mapping["source_instruction_ids"]
                and len(mapping["source_instruction_ids"]) == 2
                for mapping in empty.result.metadata["target_maps"]
            )
        )
        self.assertEqual(tail.status, "translated", tail.diagnostics)
        self.assertTrue(
            tail.metadata["target_maps"][-1]["includes_synthesized_tail"]
        )
        self.assertLess(
            (tail.assembly or "").index("b shared_suffix"),
            (tail.assembly or "").index(
                tail.metadata["target_maps"][-1]["end_label"]
            ),
        )

    def test_mapped_composition_and_fragment_cache_round_trip(self) -> None:
        source, _ = _composition_fixture()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            arguments = {
                "packets": [source],
                "provider": None,
                "module_context": {"known_prototypes": {}},
                "layout_candidates": {"object_candidates": []},
                "frozen_layouts": {"object_families": []},
                "generated_dir": root / "generated",
                "manifest_dir": root / "manifests",
                "translation_route": ["rules"],
                "artifact_dir": root,
                "engines": {
                    "rules": RuleTranslationEngine(retain_target_maps=True)
                },
            }
            interrupted_arguments = {
                **arguments,
                "engines": {"rules": _InterruptMappedRuleEngine()},
            }
            with self.assertRaises(KeyboardInterrupt):
                translate_functions(**interrupted_arguments)
            first, first_failures = translate_functions(**arguments)
            second = first
            second_failures = first_failures

        self.assertEqual(first_failures, [])
        self.assertEqual(second_failures, [])
        self.assertEqual(first[0]["engine"]["name"], "composed")
        self.assertEqual(
            first[0]["model_metadata"]["target_maps"],
            second[0]["model_metadata"]["target_maps"],
        )
        self.assertEqual(
            sum(bool(item.get("cached")) for item in second[0]["engine_attempts"]),
            1,
        )
        self.assertEqual(
            [
                item
                for mapping in first[0]["model_metadata"]["target_maps"]
                for item in mapping["source_instruction_ids"]
            ],
            [item["instruction_id"] for item in first[0]["function_plan"]["instructions"]]
            if "function_plan" in first[0]
            else [
                item["instruction_id"]
                for item in _composition_fixture()[1]["instructions"]
            ],
        )

    def test_adapter_owns_deterministic_object_and_persisted_binding(self) -> None:
        engine = RuleTranslationEngine(retain_target_maps=True)
        adapter = RuleVerificationBoundaryAdapter(
            Assembler(["aarch64-linux-gnu-as"], "gas", TARGET)
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixtures = [
                _assemble_rule_fixture(
                    root,
                    name="bound_scalar_arm",
                    source_isa="arm",
                    body=(
                        "mov r2, r4",
                        "add r0, r0, r1",
                        "add r0, r0, r2",
                        "bx lr",
                    ),
                    prototype=_integer_prototype(),
                    engine=engine,
                ),
                _assemble_rule_fixture(
                    root,
                    name="bound_scalar_thumb",
                    source_isa="thumb",
                    body=(
                        "mov r2, r4",
                        "adds r0, r0, r1",
                        "adds r0, r0, r2",
                        "bx lr",
                    ),
                    prototype=_integer_prototype(),
                    engine=engine,
                ),
            ]
            boundaries = [
                adapter.bind(
                    source_elf=fixture.source_path,
                    request=fixture.request,
                    result=fixture.result,
                    manifest=fixture.manifest,
                    engine=engine,
                )
                for fixture in fixtures
            ]
            path = adapter.persist(root, boundaries[0])
            loaded = adapter.load(
                path,
                source_elf=fixtures[0].source_path,
                request=fixtures[0].request,
                result=fixtures[0].result,
                manifest=fixtures[0].manifest,
                engine=engine,
                reproduce=True,
            )

        self.assertEqual(loaded, boundaries[0])
        self.assertEqual(
            [item.source_region.translation_region.kind for item in boundaries],
            ["full_function", "full_function"],
        )
        self.assertTrue(
            all(item.target.entries[0].offset == 0 for item in boundaries)
        )
        self.assertTrue(
            all(
                [
                    source_id
                    for mapping in item.target.region_mappings
                    for source_id in mapping.source_instruction_ids
                ]
                == list(item.source_region.translation_region.instruction_ids)
                for item in boundaries
            )
        )

    def test_adapter_rejects_source_plan_and_map_structural_mutations(self) -> None:
        engine = RuleTranslationEngine(retain_target_maps=True)
        adapter = RuleVerificationBoundaryAdapter(
            Assembler(["aarch64-linux-gnu-as"], "gas", TARGET)
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = _assemble_rule_fixture(
                root,
                name="mutated_scalar_arm",
                source_isa="arm",
                body=("add r0, r0, r1", "bx lr"),
                prototype=_integer_prototype(),
                engine=engine,
            )
            changed_source = root / "changed-source.o"
            source_bytes = bytearray(fixture.source_path.read_bytes())
            with fixture.source_path.open("rb") as stream:
                elf = ELFFile(stream)
                section = elf.get_section_by_name(".text")
                section_offset = int(section["sh_offset"])
            source_bytes[section_offset] ^= 1
            changed_source.write_bytes(source_bytes)
            with self.assertRaisesRegex(
                VerificationBoundaryError, "DIRECT_SOURCE_RECONSTRUCTION"
            ):
                adapter.bind(
                    source_elf=changed_source,
                    request=fixture.request,
                    result=fixture.result,
                    manifest=fixture.manifest,
                    engine=engine,
                )

            changed_plan = copy.deepcopy(fixture.plan)
            changed_plan["instructions"] = list(
                reversed(changed_plan["instructions"])
            )
            changed_request = replace(
                fixture.request,
                function_plan=changed_plan,
            )
            with self.assertRaisesRegex(
                VerificationBoundaryError, "DIRECT_PLAN_MISMATCH"
            ):
                adapter.bind(
                    source_elf=fixture.source_path,
                    request=changed_request,
                    result=fixture.result,
                    manifest=fixture.manifest,
                    engine=engine,
                )

            target_object = _assemble_target(
                root, "map-mutations", fixture.result.assembly or ""
            )
            report_bytes = target_object.read_bytes()
            _, symbols = _function_bytes_and_symbols(
                target_object, "mutated_scalar_arm"
            )
            del symbols
            declarations = copy.deepcopy(
                fixture.result.metadata["target_maps"]
            )
            missing = copy.deepcopy(declarations)
            missing[0]["start_label"] = "removed_map_label"
            with self.assertRaisesRegex(
                VerificationBoundaryError, "DIRECT_TARGET_MAP_SYMBOL"
            ):
                _resolve_target_maps(
                    report_bytes,
                    symbol="mutated_scalar_arm",
                    declarations=missing,
                    region_id=fixture.request.region.region_id,
                    source_ids=fixture.request.region.instruction_ids,
                    decoded=[
                        {"offset": offset}
                        for offset in range(
                            0,
                            len(_function_bytes_and_symbols(
                                target_object, "mutated_scalar_arm"
                            )[0]),
                            4,
                        )
                    ],
                )
            swapped = copy.deepcopy(declarations)
            swapped[0]["start_label"], swapped[0]["end_label"] = (
                swapped[0]["end_label"],
                swapped[0]["start_label"],
            )
            with self.assertRaisesRegex(
                VerificationBoundaryError, "DIRECT_TARGET_MAP_RANGE"
            ):
                _resolve_target_maps(
                    report_bytes,
                    symbol="mutated_scalar_arm",
                    declarations=swapped,
                    region_id=fixture.request.region.region_id,
                    source_ids=fixture.request.region.instruction_ids,
                    decoded=[
                        {"offset": offset}
                        for offset in range(
                            0,
                            len(_function_bytes_and_symbols(
                                target_object, "mutated_scalar_arm"
                            )[0]),
                            4,
                        )
                    ],
                )

    def test_persisted_binding_rejects_stale_target_config_and_report(self) -> None:
        engine = RuleTranslationEngine(retain_target_maps=True)
        adapter = RuleVerificationBoundaryAdapter(
            Assembler(["aarch64-linux-gnu-as"], "gas", TARGET)
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = _assemble_rule_fixture(
                root,
                name="stale_binding_arm",
                source_isa="arm",
                body=("add r0, r0, r1", "bx lr"),
                prototype=_integer_prototype(),
                engine=engine,
            )
            boundary = adapter.bind(
                source_elf=fixture.source_path,
                request=fixture.request,
                result=fixture.result,
                manifest=fixture.manifest,
                engine=engine,
            )
            original = RuleVerificationBindingRecord(boundary).as_record()
            stale_target = copy.deepcopy(original)
            target_bytes = stale_target["target"]["target_bytes"]
            replacement = "ff" if target_bytes[:2] != "ff" else "00"
            stale_target["target"]["target_bytes"] = replacement + target_bytes[2:]
            with self.assertRaisesRegex(
                VerificationBoundaryError, "BOUNDARY_TARGET_IDENTITY_MISMATCH"
            ):
                RuleVerificationBindingRecord.from_record(stale_target)

            stale_report = copy.deepcopy(original)
            stale_report["object_report"]["status"] = "failed"
            with self.assertRaisesRegex(
                VerificationBoundaryError, "DIRECT_OBJECT_RECORD_INVALID"
            ):
                RuleVerificationBindingRecord.from_record(stale_report)

            path = adapter.persist(root, boundary)
            record = json.loads(path.read_text(encoding="utf-8"))
            record["assembler_configuration"]["kind"] = "clang"
            path.write_text(json.dumps(record), encoding="utf-8")
            with self.assertRaisesRegex(
                VerificationBoundaryError, "DIRECT_BINDING_EXPECTATION_MISMATCH"
            ):
                adapter.load(
                    path,
                    source_elf=fixture.source_path,
                    request=fixture.request,
                    result=fixture.result,
                    manifest=fixture.manifest,
                    engine=engine,
                )

    def test_scalar_arm_and_thumb_execute_through_the_shared_checker(self) -> None:
        engine = RuleTranslationEngine(retain_target_maps=True)
        adapter = RuleVerificationBoundaryAdapter(
            Assembler(["aarch64-linux-gnu-as"], "gas", TARGET)
        )
        recipes = (
            _scalar_state("zero", 0, 0, 0, 0, 7),
            _scalar_state("one", 1, 1, 0, 0, 7),
            _scalar_state("all-ones", 0xFFFFFFFF, 1, 0, 0, 7),
            _scalar_state("signed-boundary", 0x7FFFFFFF, 1, 0, 0, 7),
            _scalar_state("carry-boundary", 0xFFFFFFFE, 2, 0, 0, 7),
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixtures = tuple(
                _assemble_rule_fixture(
                    root,
                    name=f"executed_scalar_{source_isa}",
                    source_isa=source_isa,
                    body=(
                        "mov r2, r4",
                        (
                            "adds r0, r0, r1"
                            if source_isa == "thumb"
                            else "add r0, r0, r1"
                        ),
                        (
                            "adds r0, r0, r2"
                            if source_isa == "thumb"
                            else "add r0, r0, r2"
                        ),
                        "bx lr",
                    ),
                    prototype=_integer_prototype(),
                    engine=engine,
                )
                for source_isa in ("arm", "thumb")
            )
            boundaries = tuple(
                adapter.bind(
                    source_elf=fixture.source_path,
                    request=fixture.request,
                    result=fixture.result,
                    manifest=fixture.manifest,
                    engine=engine,
                )
                for fixture in fixtures
            )
            comparisons = []
            for boundary in boundaries:
                for recipe in recipes:
                    request = adapter.execution_request(boundary, recipe)
                    executors = DirectRuleExecutors(boundary)
                    comparison = execute_verification_case(
                        request,
                        source_executor=executors,
                        target_executor=executors,
                        observation_converter=DirectRuleObservationConverter(
                            boundary
                        ),
                        observation_validator=BoundaryObservationValidator(),
                    )
                    comparisons.append(comparison)
                    self.assertEqual(
                        comparison.source_observation.exit_id, "return"
                    )
                    self.assertEqual(
                        comparison.target_observation.exit_id, "return"
                    )
                    self.assertGreater(
                        executors.execute_target(request).instruction_count, 0
                    )

        self.assertEqual(len(comparisons), 10)
        self.assertTrue(all(item.passed for item in comparisons))

    def test_scalar_execution_rejects_entry_return_executor_and_abi_mutations(self) -> None:
        engine = RuleTranslationEngine(retain_target_maps=True)
        adapter = RuleVerificationBoundaryAdapter(
            Assembler(["aarch64-linux-gnu-as"], "gas", TARGET)
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = _assemble_rule_fixture(
                root,
                name="executed_scalar_negatives",
                source_isa="arm",
                body=("mov r2, r4", "add r0, r0, r1", "bx lr"),
                prototype=_integer_prototype(),
                engine=engine,
            )
            boundary = adapter.bind(
                source_elf=fixture.source_path,
                request=fixture.request,
                result=fixture.result,
                manifest=fixture.manifest,
                engine=engine,
            )
            request = adapter.execution_request(
                boundary, _scalar_state("negative", 4, 5, 0, 0, 9)
            )
            raw = DirectRuleExecutors(boundary).execute_target(request)
            converter = DirectRuleObservationConverter(boundary)

        with self.assertRaisesRegex(
            VerificationBoundaryError, "DIRECT_RETURN_CONTRACT"
        ):
            converter.convert_observation(
                replace(raw, exit_address=raw.exit_address + 4),
                request=request,
                side="target",
            )
        with self.assertRaisesRegex(
            VerificationBoundaryError, "DIRECT_RETURN_CONTRACT"
        ):
            converter.convert_observation(
                replace(raw, entry_address=raw.entry_address + 4),
                request=request,
                side="target",
            )
        with self.assertRaisesRegex(
            VerificationBoundaryError, "DIRECT_EXECUTOR_SUBSTITUTION"
        ):
            converter.convert_observation(
                replace(raw, executor_identity="foreign-executor"),
                request=request,
                side="target",
            )
        with self.assertRaisesRegex(
            VerificationBoundaryError, "DIRECT_CALLEE_SAVED_CORRUPTION"
        ):
            converter.convert_observation(
                replace(
                    raw,
                    callee_saved=(raw.callee_saved[0] ^ 1, *raw.callee_saved[1:]),
                ),
                request=request,
                side="target",
            )

    def test_compare_predicate_and_local_branch_execute_all_paths(self) -> None:
        engine = _WholeMappedRuleEngine()
        adapter = RuleVerificationBoundaryAdapter(
            Assembler(["aarch64-linux-gnu-as"], "gas", TARGET)
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = _assemble_rule_fixture(
                root,
                name="executed_control_arm",
                source_isa="arm",
                body=(
                    "cmp r0, #0",
                    "moveq r1, #10",
                    "movne r1, #20",
                    "cmp r0, #1",
                    "beq .Lone",
                    "add r1, r1, #3",
                    "b .Lreturn",
                    ".Lone:",
                    "add r1, r1, #7",
                    ".Lreturn:",
                    "mov r0, r1",
                    "bx lr",
                ),
                prototype=_integer_prototype(1),
                engine=engine,
            )
            boundary = adapter.bind(
                source_elf=fixture.source_path,
                request=fixture.request,
                result=fixture.result,
                manifest=fixture.manifest,
                engine=engine,
            )
            recipes = (
                _scalar_state("zero-suppressed", 0),
                _scalar_state("negative-not-taken", 0xFFFFFFFF),
                _scalar_state("positive-taken", 1),
                _scalar_state("positive-not-taken", 2),
            )
            results = []
            for recipe in recipes:
                request = adapter.execution_request(boundary, recipe)
                executors = DirectRuleExecutors(boundary)
                results.append(
                    execute_verification_case(
                        request,
                        source_executor=executors,
                        target_executor=executors,
                        observation_converter=DirectRuleObservationConverter(
                            boundary
                        ),
                        observation_validator=BoundaryObservationValidator(),
                    )
                )

            mutant_assembly = (fixture.result.assembly or "").replace(
                "b.eq .Lsrc_001c", "b.ne .Lsrc_001c", 1
            )
            self.assertNotEqual(mutant_assembly, fixture.result.assembly)
            mutant_object = _assemble_target(
                root, "control-inverted-branch", mutant_assembly
            )
            report, diagnostics = inspect_function_object(
                mutant_object,
                symbol="executed_control_arm",
                source_calls=[],
                source_globals=[],
                prototype=fixture.module_context["known_prototypes"][
                    "executed_control_arm"
                ],
                known_prototypes=fixture.module_context["known_prototypes"],
            )
            self.assertEqual(report["status"], "passed")
            self.assertFalse(any(item.severity == "error" for item in diagnostics))
            mutant_bytes, mutant_maps = _resolve_target_maps(
                mutant_object.read_bytes(),
                symbol="executed_control_arm",
                declarations=fixture.result.metadata["target_maps"],
                region_id=fixture.request.region.region_id,
                source_ids=fixture.request.region.instruction_ids,
                decoded=report["instructions"],
            )
            mutant_target = FrozenTarget.create(
                source_artifact_identity=boundary.target.source_artifact_identity,
                source_region_id=boundary.target.source_region_id,
                source_instruction_ids=boundary.target.source_instruction_ids,
                backend_label=boundary.target.backend_label,
                compatibility_labels=boundary.target.compatibility_labels,
                target_bytes=mutant_bytes,
                executable_ranges=boundary.target.executable_ranges,
                region_mappings=mutant_maps,
                entries=boundary.target.entries,
                exits=boundary.target.exits,
                abi=boundary.target.abi,
                state_projection=boundary.target.state_projection,
                memory_requirements=boundary.target.memory_requirements,
                relocation_requirements=(),
                runtime_requirements=(),
                executor_identity=boundary.target.executor_identity,
                artifact_identity="structurally-admissible-control-mutant",
                validation_identity="independently-inspected-control-mutant",
            )
            mutant_boundary = RuleVerificationBoundary(
                source_image=boundary.source_image,
                source_region=boundary.source_region,
                target=mutant_target,
                assembler_configuration=boundary.assembler_configuration,
                packet_record=boundary.packet_record,
                plan_record=boundary.plan_record,
                result_record=boundary.result_record,
                manifest_record=boundary.manifest_record,
                object_report_record=boundary.object_report_record,
            )
            mutant_request = adapter.execution_request(
                mutant_boundary, recipes[2]
            )
            mutant_executors = DirectRuleExecutors(mutant_boundary)
            mutant_result = execute_verification_case(
                mutant_request,
                source_executor=mutant_executors,
                target_executor=mutant_executors,
                observation_converter=DirectRuleObservationConverter(
                    mutant_boundary
                ),
                observation_validator=BoundaryObservationValidator(),
            )

        self.assertEqual(len(results), 4)
        self.assertTrue(all(item.passed for item in results))
        self.assertEqual(
            [
                item.source_observation.projected_state.components[0].value
                for item in results
            ],
            [13, 23, 27, 23],
        )
        self.assertEqual(
            [
                item.source_observation.projected_state.components[13].value
                for item in results
            ],
            [8, 10, 6, 2],
        )
        self.assertTrue(
            all(
                item.source_observation.projected_state.components[13].value
                is not None
                for item in results
            )
        )
        self.assertFalse(mutant_result.passed)
        self.assertTrue(
            any(item.path == "state.guest_r0" for item in mutant_result.mismatches)
        )

    def test_proven_load_store_effects_and_faults_execute_through_shared_checker(
        self,
    ) -> None:
        engine = _WholeMappedRuleEngine()
        adapter = RuleVerificationBoundaryAdapter(
            Assembler(["aarch64-linux-gnu-as"], "gas", TARGET)
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixtures = {
                "load": _assemble_rule_fixture(
                    root,
                    name="executed_load_arm",
                    source_isa="arm",
                    body=("ldr r1, [r0, #4]", "mov r0, r1", "bx lr"),
                    prototype=_pointer_prototype(),
                    engine=engine,
                    allow_layout_candidates=True,
                ),
                "store": _assemble_rule_fixture(
                    root,
                    name="executed_store_thumb",
                    source_isa="thumb",
                    body=("str r1, [r0, #4]", "mov r0, r1", "bx lr"),
                    prototype=_pointer_prototype(),
                    engine=engine,
                    allow_layout_candidates=True,
                ),
            }
            boundaries = {
                name: adapter.bind(
                    source_elf=fixture.source_path,
                    request=fixture.request,
                    result=fixture.result,
                    manifest=fixture.manifest,
                    engine=engine,
                )
                for name, fixture in fixtures.items()
            }
            recipes = {
                "load": (
                    _memory_state(
                        "load-base-a",
                        pointer=0x500000,
                        value=0,
                        region_start=0x500000,
                        permissions=("read",),
                    ),
                    _memory_state(
                        "load-base-b",
                        pointer=0x510040,
                        value=0,
                        region_start=0x510000,
                    ),
                    _memory_state(
                        "load-page-edge",
                        pointer=0x520FF8,
                        value=0,
                        region_start=0x520000,
                    ),
                    _memory_state(
                        "load-unreadable",
                        pointer=0x530000,
                        value=0,
                        region_start=0x530000,
                        permissions=("write",),
                    ),
                    _memory_state(
                        "load-unmapped",
                        pointer=0x540000,
                        value=0,
                        region_start=None,
                    ),
                ),
                "store": (
                    _memory_state(
                        "store-base-a",
                        pointer=0x550000,
                        value=0x12345678,
                        region_start=0x550000,
                    ),
                    _memory_state(
                        "store-page-edge",
                        pointer=0x560FF8,
                        value=0x89ABCDEF,
                        region_start=0x560000,
                    ),
                    _memory_state(
                        "store-read-only",
                        pointer=0x570000,
                        value=0xA5A55A5A,
                        region_start=0x570000,
                        permissions=("read",),
                    ),
                ),
            }
            results: dict[str, list[Any]] = {"load": [], "store": []}
            for name, cases in recipes.items():
                boundary = boundaries[name]
                for state in cases:
                    request = adapter.execution_request(boundary, state)
                    executors = DirectRuleExecutors(boundary)
                    results[name].append(
                        execute_verification_case(
                            request,
                            source_executor=executors,
                            target_executor=executors,
                            observation_converter=DirectRuleObservationConverter(
                                boundary
                            ),
                            observation_validator=BoundaryObservationValidator(),
                        )
                    )

        flattened = [item for values in results.values() for item in values]
        self.assertEqual(len(flattened), 8)
        self.assertTrue(all(item.passed for item in flattened))
        load_source_id = boundaries["load"].source_region.instructions[0].instruction_id
        store_source_id = boundaries["store"].source_region.instructions[0].instruction_id
        self.assertEqual(
            [item.source_observation.exit_id for item in results["load"]],
            ["return", "return", "return", *([f"fault:{load_source_id}"] * 2)],
        )
        self.assertEqual(
            results["store"][2].source_observation.exit_id,
            f"fault:{store_source_id}",
        )
        for item in (*results["load"][:3], *results["store"][:2]):
            effects = item.source_observation.projected_state.components[17].value
            self.assertEqual(len(effects), 1)
            self.assertEqual(len(item.source_observation.memory_effects), 1)
            self.assertEqual(effects[0][2], 4)
            self.assertEqual(effects[0][3] & 0xFFFFFFFF, effects[0][3])
        self.assertEqual(
            [
                item.source_observation.projected_state.components[17].value[0][3]
                for item in results["load"][:3]
            ],
            [0x500004, 0x510044, 0x520FFC],
        )
        self.assertEqual(
            [
                item.source_observation.projected_state.components[17].value[0][4]
                for item in results["store"][:2]
            ],
            [0x12345678, 0x89ABCDEF],
        )
        for item, expected in zip(
            results["store"][:2], (0x12345678, 0x89ABCDEF), strict=True
        ):
            memory = item.source_observation.projected_state.components[16].value
            effect = item.source_observation.projected_state.components[17].value[0]
            offset = effect[3] - memory[0][1]
            self.assertEqual(
                int.from_bytes(memory[0][2][offset : offset + 4], "little"),
                expected,
            )
        for item in (*results["load"][3:], results["store"][2]):
            outcome = item.source_observation.projected_state.components[18].value
            self.assertEqual(outcome[1][-1], outcome[1][0])
            self.assertEqual(outcome[1][5], ())
        self.assertEqual(
            [
                item.source_observation.projected_state.components[18].value[1][3:5]
                for item in (*results["load"][3:], results["store"][2])
            ],
            [
                (0x530004, "permission"),
                (0x540004, "unmapped"),
                (0x570004, "permission"),
            ],
        )

    def test_memory_semantic_mutants_and_fault_observation_mutations_are_detected(
        self,
    ) -> None:
        engine = _WholeMappedRuleEngine()
        adapter = RuleVerificationBoundaryAdapter(
            Assembler(["aarch64-linux-gnu-as"], "gas", TARGET)
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = _assemble_rule_fixture(
                root,
                name="executed_load_mutations",
                source_isa="arm",
                body=("ldr r1, [r0, #4]", "mov r0, r1", "bx lr"),
                prototype=_pointer_prototype(),
                engine=engine,
                allow_layout_candidates=True,
            )
            boundary = adapter.bind(
                source_elf=fixture.source_path,
                request=fixture.request,
                result=fixture.result,
                manifest=fixture.manifest,
                engine=engine,
            )
            valid_state = _memory_state(
                "valid-mutation-base",
                pointer=0x580000,
                value=0x13579BDF,
                region_start=0x580000,
            )
            original_assembly = fixture.result.assembly or ""
            mutations = {
                "width": ("ldr w1, [x0, #4]", "ldrb w1, [x0, #4]"),
                "displacement": ("ldr w1, [x0, #4]", "ldr w1, [x0, #8]"),
                "destination": ("ldr w1, [x0, #4]", "ldr w2, [x0, #4]"),
                "direction": ("ldr w1, [x0, #4]", "str w1, [x0, #4]"),
            }
            detections: list[str] = []
            for name, (old, new) in mutations.items():
                assembly = original_assembly.replace(old, new, 1)
                self.assertNotEqual(assembly, original_assembly)
                mutant = _independently_validated_mutant_boundary(
                    root,
                    fixture=fixture,
                    boundary=boundary,
                    name=f"load-{name}-mutant",
                    assembly=assembly,
                )
                request = adapter.execution_request(mutant, valid_state)
                executors = DirectRuleExecutors(mutant)
                if name == "destination":
                    result = execute_verification_case(
                        request,
                        source_executor=executors,
                        target_executor=executors,
                        observation_converter=DirectRuleObservationConverter(mutant),
                        observation_validator=BoundaryObservationValidator(),
                    )
                    self.assertFalse(result.passed)
                    self.assertTrue(
                        any(item.path == "state.guest_r0" for item in result.mismatches)
                    )
                    detections.append(name)
                else:
                    with self.assertRaisesRegex(
                        VerificationBoundaryError, "DIRECT_MEMORY_EFFECT"
                    ):
                        execute_verification_case(
                            request,
                            source_executor=executors,
                            target_executor=executors,
                            observation_converter=DirectRuleObservationConverter(
                                mutant
                            ),
                            observation_validator=BoundaryObservationValidator(),
                        )
                    detections.append(name)

            fault_state = _memory_state(
                "fault-observation",
                pointer=0x590000,
                value=0,
                region_start=0x590000,
                permissions=("write",),
            )
            fault_request = adapter.execution_request(boundary, fault_state)
            raw_fault = DirectRuleExecutors(boundary).execute_target(fault_request)
            self.assertIsNotNone(raw_fault.fault)
            converter = DirectRuleObservationConverter(boundary)
            source_id, direction, width, address, fault_class, restart = raw_fault.fault
            with self.assertRaises(VerificationBoundaryError):
                converter.convert_observation(
                    replace(
                        raw_fault,
                        exit_address=restart + 4,
                        fault=(
                            source_id,
                            direction,
                            width,
                            address,
                            fault_class,
                            restart + 4,
                        ),
                    ),
                    request=fault_request,
                    side="target",
                )
            with self.assertRaisesRegex(
                VerificationBoundaryError, "DIRECT_MEMORY_FAULT"
            ):
                converter.convert_observation(
                    replace(
                        raw_fault,
                        completed_effects=(
                            (source_id, direction, width, address, 0),
                        ),
                    ),
                    request=fault_request,
                    side="target",
                )
            with self.assertRaisesRegex(
                VerificationBoundaryError, "DIRECT_MEMORY_FAULT"
            ):
                converter.convert_observation(
                    replace(
                        raw_fault,
                        fault=(
                            source_id,
                            direction,
                            width,
                            address,
                            "unmapped",
                            restart,
                        ),
                    ),
                    request=fault_request,
                    side="target",
                )

        self.assertEqual(detections, ["width", "displacement", "destination", "direction"])

    def test_memory_index_writeback_and_cross_page_near_misses_fail_closed(
        self,
    ) -> None:
        engine = _WholeMappedRuleEngine()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(
                AssertionError, "RULE_MEMORY_INDEX_UNSUPPORTED"
            ):
                _assemble_rule_fixture(
                    root,
                    name="unsupported_indexed_load",
                    source_isa="arm",
                    body=("ldr r1, [r0, r2]", "mov r0, r1", "bx lr"),
                    prototype=_pointer_prototype(),
                    engine=engine,
                    allow_layout_candidates=True,
                )
            with self.assertRaisesRegex(AssertionError, "RULE_LANE_UNSUPPORTED"):
                _assemble_rule_fixture(
                    root,
                    name="unsupported_writeback_load",
                    source_isa="arm",
                    body=("ldr r1, [r0, #4]!", "mov r0, r1", "bx lr"),
                    prototype=_pointer_prototype(),
                    engine=engine,
                    allow_layout_candidates=True,
                )

            fixture = _assemble_rule_fixture(
                root,
                name="cross_page_load_boundary",
                source_isa="arm",
                body=("ldr r1, [r0, #4]", "mov r0, r1", "bx lr"),
                prototype=_pointer_prototype(),
                engine=engine,
                allow_layout_candidates=True,
            )
            adapter = RuleVerificationBoundaryAdapter(
                Assembler(["aarch64-linux-gnu-as"], "gas", TARGET)
            )
            boundary = adapter.bind(
                source_elf=fixture.source_path,
                request=fixture.request,
                result=fixture.result,
                manifest=fixture.manifest,
                engine=engine,
            )
            cross_page = replace(
                _scalar_state("cross-page", 0x5A0FFA, 0),
                memory_regions=(
                    MappedImageRegion(
                        "two-pages",
                        0x5A0000,
                        bytes(0x2000),
                        ("read", "write"),
                        0x2000,
                    ),
                ),
            )
            safe = replace(
                _scalar_state("same-page", 0x5A0FF8, 0),
                memory_regions=cross_page.memory_regions,
            )
            request = adapter.execution_request(boundary, safe)
            for host_page_size in (4096, 16384):
                with self.subTest(host_page_size=host_page_size):
                    executors = DirectRuleExecutors(
                        boundary,
                        page_geometry=ExecutionPageGeometry(
                            host_page_size=host_page_size
                        ),
                    )
                    comparison = execute_verification_case(
                        request,
                        source_executor=executors,
                        target_executor=executors,
                        observation_converter=DirectRuleObservationConverter(boundary),
                        observation_validator=BoundaryObservationValidator(),
                    )
                    self.assertTrue(comparison.passed)
                    with self.assertRaisesRegex(
                        VerificationBoundaryError, "DIRECT_MEMORY_RECIPE_UNSUPPORTED"
                    ):
                        adapter.execution_request(boundary, cross_page)
            with self.assertRaisesRegex(
                VerificationBoundaryError, "DIRECT_PAGE_GEOMETRY_UNSUPPORTED"
            ):
                DirectRuleExecutors(
                    boundary,
                    page_geometry=ExecutionPageGeometry(
                        host_page_size=16384, mapping_granule=16384
                    ),
                )

    def test_direct_evidence_shards_replay_and_exact_pc_gate(self) -> None:
        engine = _WholeMappedRuleEngine()
        adapter = RuleVerificationBoundaryAdapter(
            Assembler(["aarch64-linux-gnu-as"], "gas", TARGET)
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixtures = {
                "scalar-arm": _assemble_rule_fixture(
                    root,
                    name="qualified_scalar_arm",
                    source_isa="arm",
                    body=("mov r2, r4", "add r0, r0, r1", "add r0, r0, r2", "bx lr"),
                    prototype=_integer_prototype(),
                    engine=engine,
                ),
                "scalar-thumb": _assemble_rule_fixture(
                    root,
                    name="qualified_scalar_thumb",
                    source_isa="thumb",
                    body=("mov r2, r4", "adds r0, r0, r1", "adds r0, r0, r2", "bx lr"),
                    prototype=_integer_prototype(),
                    engine=engine,
                ),
                "control": _assemble_rule_fixture(
                    root,
                    name="qualified_control_arm",
                    source_isa="arm",
                    body=(
                        "cmp r0, #0", "moveq r1, #10", "movne r1, #20",
                        "cmp r0, #1", "beq .Lone", "add r1, r1, #3",
                        "b .Lreturn", ".Lone:", "add r1, r1, #7",
                        ".Lreturn:", "mov r0, r1", "bx lr",
                    ),
                    prototype=_integer_prototype(1),
                    engine=engine,
                ),
                "load": _assemble_rule_fixture(
                    root,
                    name="qualified_load_arm",
                    source_isa="arm",
                    body=("ldr r1, [r0, #4]", "mov r0, r1", "bx lr"),
                    prototype=_pointer_prototype(),
                    engine=engine,
                    allow_layout_candidates=True,
                ),
                "store": _assemble_rule_fixture(
                    root,
                    name="qualified_store_thumb",
                    source_isa="thumb",
                    body=("str r1, [r0, #4]", "mov r0, r1", "bx lr"),
                    prototype=_pointer_prototype(),
                    engine=engine,
                    allow_layout_candidates=True,
                ),
            }
            boundaries = {
                name: adapter.bind(
                    source_elf=fixture.source_path,
                    request=fixture.request,
                    result=fixture.result,
                    manifest=fixture.manifest,
                    engine=engine,
                )
                for name, fixture in fixtures.items()
            }
            recipes = {
                "scalar-arm": (
                    _scalar_state("scalar-arm-zero", 0, 0, 0, 0, 7),
                    _scalar_state("scalar-arm-carry", 0xFFFFFFFE, 2, 0, 0, 7),
                ),
                "scalar-thumb": (
                    _scalar_state("scalar-thumb-one", 1, 1, 0, 0, 7),
                    _scalar_state("scalar-thumb-signed", 0x7FFFFFFF, 1, 0, 0, 7),
                ),
                "control": (
                    _scalar_state("control-zero", 0),
                    _scalar_state("control-negative", 0xFFFFFFFF),
                    _scalar_state("control-taken", 1),
                    _scalar_state("control-not-taken", 2),
                ),
                "load": (
                    _memory_state(
                        "load-valid", pointer=0x600000, value=0,
                        region_start=0x600000,
                    ),
                    _memory_state(
                        "load-unreadable", pointer=0x610000, value=0,
                        region_start=0x610000, permissions=("write",),
                    ),
                    _memory_state(
                        "load-unmapped", pointer=0x620000, value=0,
                        region_start=None,
                    ),
                ),
                "store": (
                    _memory_state(
                        "store-valid", pointer=0x630000, value=0x12345678,
                        region_start=0x630000,
                    ),
                    _memory_state(
                        "store-read-only", pointer=0x640000, value=0x89ABCDEF,
                        region_start=0x640000, permissions=("read",),
                    ),
                ),
            }
            mutation_details = {
                "scalar-arm": ("executor-substitution", "executor", "scalar-arm-zero"),
                "scalar-thumb": ("executor-substitution", "executor", "scalar-thumb-one"),
                "control": ("inverted-branch", "branch", "control-taken"),
                "load": ("wrong-displacement", "memory_address", "load-valid"),
                "store": ("wrong-restart", "fault_restart", "store-read-only"),
            }
            scalar_arm_target = boundaries["scalar-arm"].target.target_identity
            specifications = {}
            for name, boundary in boundaries.items():
                mutation_name, mutation_class, recipe_name = mutation_details[name]
                specifications[name] = DirectRuleQualificationSpecification.create(
                    boundary,
                    cases=tuple(
                        DirectRuleCaseSpecification(
                            state.recipe_label,
                            state,
                            (
                                "abi", "exit", "state",
                                *(("memory", "effects") if name in {"load", "store"} else ()),
                            ),
                        )
                        for state in recipes[name]
                    ),
                    mutations=(
                        DirectRuleMutationSpecification(
                            mutation_name, mutation_class, recipe_name
                        ),
                    ),
                    dependencies=(scalar_arm_target,) if name == "control" else (),
                )

            control_assembly = fixtures["control"].result.assembly or ""
            load_assembly = fixtures["load"].result.assembly or ""
            mutant_boundaries = {
                boundaries["control"].target.target_identity:
                    _independently_validated_mutant_boundary(
                        root,
                        fixture=fixtures["control"],
                        boundary=boundaries["control"],
                        name="qualified-control-mutant",
                        assembly=control_assembly.replace(
                            "b.eq .Lsrc_001c", "b.ne .Lsrc_001c", 1
                        ),
                    ),
                boundaries["load"].target.target_identity:
                    _independently_validated_mutant_boundary(
                        root,
                        fixture=fixtures["load"],
                        boundary=boundaries["load"],
                        name="qualified-load-mutant",
                        assembly=load_assembly.replace(
                            "ldr w1, [x0, #4]", "ldr w1, [x0, #8]", 1
                        ),
                    ),
            }

            def mutation_runner(
                boundary: RuleVerificationBoundary,
                state: DirectRuleInitialState,
                mutation: DirectRuleMutationSpecification,
            ) -> bool:
                request = adapter.execution_request(boundary, state)
                if mutation.mutation_class == "executor":
                    raw = DirectRuleExecutors(boundary).execute_target(request)
                    try:
                        DirectRuleObservationConverter(boundary).convert_observation(
                            replace(raw, executor_identity="foreign-executor"),
                            request=request,
                            side="target",
                        )
                    except VerificationBoundaryError:
                        return True
                    return False
                if mutation.mutation_class == "fault_restart":
                    raw = DirectRuleExecutors(boundary).execute_target(request)
                    if raw.fault is None:
                        return False
                    fault = (*raw.fault[:-1], raw.fault[-1] + 4)
                    try:
                        DirectRuleObservationConverter(boundary).convert_observation(
                            replace(
                                raw,
                                exit_address=raw.exit_address + 4,
                                fault=fault,
                            ),
                            request=request,
                            side="target",
                        )
                    except VerificationBoundaryError:
                        return True
                    return False
                mutant = mutant_boundaries[boundary.target.target_identity]
                mutant_request = adapter.execution_request(mutant, state)
                executors = DirectRuleExecutors(mutant)
                try:
                    result = execute_verification_case(
                        mutant_request,
                        source_executor=executors,
                        target_executor=executors,
                        observation_converter=DirectRuleObservationConverter(mutant),
                        observation_validator=BoundaryObservationValidator(),
                    )
                except VerificationBoundaryError:
                    return True
                return not result.passed

            final_evidence = {}
            for name, specification in specifications.items():
                case_names = [item.case_name for item in specification.cases]
                first = execute_direct_rule_evidence_shard(
                    boundary=boundaries[name],
                    adapter=adapter,
                    specification=specification,
                    case_names=case_names[::2],
                    mutation_names=(),
                    mutation_runner=mutation_runner,
                )
                second = execute_direct_rule_evidence_shard(
                    boundary=boundaries[name],
                    adapter=adapter,
                    specification=specification,
                    case_names=case_names[1::2],
                    mutation_names=(specification.mutations[0].mutation_name,),
                    mutation_runner=mutation_runner,
                )
                promoted_dependencies = (
                    specification.dependencies if specification.dependencies else ()
                )
                merged = merge_direct_rule_evidence(
                    specification=specification,
                    shards=(second, first),
                    promoted_dependencies=promoted_dependencies,
                )
                with self.assertRaisesRegex(
                    VerificationBoundaryError, "DIRECT_MERGE_CONFLICT"
                ):
                    merge_direct_rule_evidence(
                        specification=specification,
                        shards=(first, first, second),
                        promoted_dependencies=promoted_dependencies,
                    )
                with self.assertRaisesRegex(
                    VerificationBoundaryError, "DIRECT_MERGE_INCOMPLETE"
                ):
                    merge_direct_rule_evidence(
                        specification=specification,
                        shards=(first,),
                        promoted_dependencies=promoted_dependencies,
                    )
                forward = replay_direct_rule_evidence(
                    boundary=boundaries[name],
                    adapter=adapter,
                    specification=specification,
                    evidence=merged,
                    mutation_runner=mutation_runner,
                    reverse=False,
                )
                final_evidence[name] = replay_direct_rule_evidence(
                    boundary=boundaries[name],
                    adapter=adapter,
                    specification=specification,
                    evidence=forward,
                    mutation_runner=mutation_runner,
                    reverse=True,
                )
                reverse = replay_direct_rule_evidence(
                    boundary=boundaries[name],
                    adapter=adapter,
                    specification=specification,
                    evidence=merged,
                    mutation_runner=mutation_runner,
                    reverse=True,
                )
                reverse_then_forward = replay_direct_rule_evidence(
                    boundary=boundaries[name],
                    adapter=adapter,
                    specification=specification,
                    evidence=reverse,
                    mutation_runner=mutation_runner,
                    reverse=False,
                )
                self.assertEqual(
                    direct_rule_evidence_bytes(reverse_then_forward),
                    direct_rule_evidence_bytes(final_evidence[name]),
                )
                self.assertEqual(
                    DirectRuleQualificationEvidence.from_record(
                        final_evidence[name].as_record(),
                        expected_specification=specification,
                    ),
                    final_evidence[name],
                )

            specification_values = tuple(specifications.values())
            evidence_values = tuple(final_evidence.values())
            promoted = validate_verification_evidence(
                backend="direct_rule",
                records=evidence_values,
                direct_specifications=specification_values,
            )
            gate = measure_verification_exact_pc_gate(
                backend="direct_rule",
                records=evidence_values,
                direct_specifications=specification_values,
            )
            incomplete_case = replace(
                final_evidence["load"].cases[0], passed=False
            )
            incomplete_evidence = replace(
                final_evidence["load"],
                cases=(incomplete_case, *final_evidence["load"].cases[1:]),
            )
            with self.assertRaisesRegex(
                VerificationBoundaryError, "DIRECT_PROMOTION_INCOMPLETE"
            ):
                validate_verification_evidence(
                    backend="direct_rule",
                    records=(incomplete_evidence,),
                    direct_specifications=(specifications["load"],),
                )
            unknown_dependency = replace(
                specifications["load"], dependencies=("unknown-dependency",)
            )
            with self.assertRaisesRegex(
                VerificationBoundaryError, "DIRECT_DEPENDENCY_UNSUPPORTED"
            ):
                validate_verification_evidence(
                    backend="direct_rule",
                    records=(
                        replace(
                            final_evidence["load"],
                            specification=unknown_dependency,
                        ),
                    ),
                    direct_specifications=(unknown_dependency,),
                )
            cycle_arm = replace(
                specifications["scalar-arm"],
                dependencies=(specifications["scalar-thumb"].target_identity,),
            )
            cycle_thumb = replace(
                specifications["scalar-thumb"],
                dependencies=(specifications["scalar-arm"].target_identity,),
            )
            with self.assertRaisesRegex(
                VerificationBoundaryError, "DIRECT_DEPENDENCY_CYCLE"
            ):
                validate_verification_evidence(
                    backend="direct_rule",
                    records=(
                        replace(
                            final_evidence["scalar-arm"], specification=cycle_arm
                        ),
                        replace(
                            final_evidence["scalar-thumb"], specification=cycle_thumb
                        ),
                    ),
                    direct_specifications=(cycle_arm, cycle_thumb),
                )
            for specification, evidence in zip(
                specification_values, evidence_values, strict=True
            ):
                fixture_gate = measure_verification_exact_pc_gate(
                    backend="direct_rule",
                    records=(evidence,),
                    direct_specifications=(specification,),
                    promoted_dependencies=specification.dependencies,
                )
                self.assertEqual(
                    fixture_gate["promoted_exact_pcs"], fixture_gate["exact_pcs"]
                )

            changed_recipe = copy.deepcopy(final_evidence["load"].as_record())
            changed_recipe["cases"][0]["initial_state"]["registers"][0] += 4
            with self.assertRaisesRegex(
                VerificationBoundaryError, "case recipe changed"
            ):
                DirectRuleQualificationEvidence.from_record(
                    changed_recipe,
                    expected_specification=specifications["load"],
                )
            coerced_boolean = copy.deepcopy(final_evidence["load"].as_record())
            coerced_boolean["claimed_promoted"] = "true"
            with self.assertRaisesRegex(
                VerificationBoundaryError, "QUALIFICATION_EVIDENCE_INVALID"
            ):
                DirectRuleQualificationEvidence.from_record(
                    coerced_boolean,
                    expected_specification=specifications["load"],
                )
            for field, replacement in (
                ("source_artifact_identity", "foreign-source"),
                ("plan_id", "foreign-plan"),
                ("result_id", "foreign-result"),
                ("route", ["foreign-route"]),
                ("target_identity", "foreign-target"),
            ):
                foreign = copy.deepcopy(final_evidence["load"].as_record())
                foreign["specification"][field] = replacement
                with self.assertRaisesRegex(
                    VerificationBoundaryError, "expected specification"
                ):
                    DirectRuleQualificationEvidence.from_record(
                        foreign,
                        expected_specification=specifications["load"],
                    )
            changed_requirements = copy.deepcopy(
                final_evidence["load"].as_record()
            )
            changed_requirements["specification"]["cases"][0][
                "required_obligations"
            ].append("foreign-obligation")
            with self.assertRaisesRegex(
                VerificationBoundaryError, "expected specification"
            ):
                DirectRuleQualificationEvidence.from_record(
                    changed_requirements,
                    expected_specification=specifications["load"],
                )

        self.assertEqual(len(promoted), 5)
        self.assertEqual(gate["artifacts"], 5)
        self.assertEqual(gate["promoted_artifacts"], 5)
        self.assertEqual(gate["promoted_exact_pcs"], gate["exact_pcs"])
        self.assertEqual(gate["exact_pcs"], 24)
        self.assertEqual(gate["forward_percent"], 100.0)
        self.assertTrue(
            all(
                item.replay_orders == ("forward", "reverse")
                and direct_rule_evidence_bytes(item)
                for item in final_evidence.values()
            )
        )


if __name__ == "__main__":
    unittest.main()
