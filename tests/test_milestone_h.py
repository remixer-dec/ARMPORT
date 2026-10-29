from __future__ import annotations

import copy
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from armport.analyze import analyze_functions
from armport.errors import ProviderError
from armport.extract import scan_elf
from armport.object_verify import inspect_function_object
from armport.ownership import (
    build_executable_ownership,
    ownership_blockers,
    plan_native_ownership_lowering,
)
from armport.pipeline import RunOptions, run_pipeline
from armport.provider import ModelProvider
from armport.translate import translate_functions
from armport.layout import layouts_for_function
from armport.rule_engine import RuleTranslationEngine
from armport.rule_operands import _RuleDecline
from armport.rule_wide import _role_states
from armport.translation_engine import EngineRequest, build_function_plan, region_from_plan
from armport.wide_data import build_wide_data_plan, wide_plan_for_function
from armport.verify import Assembler, verify_translations

from .helpers import packet, write_arm_elf
from .test_wide_data import _external_call_contract
from .wide_adapter_fixture import reviewed_byte_adapter, reviewed_record_adapter
from .wide_pilot_fixture import (
    PILOT_DECLARATION, pilot_artifacts, pilot_packets, pilot_packets_with_entry_use,
    pilot_packets_with_byte_observe, pilot_byte_prototypes,
    pilot_pointer_difference_packets, pilot_record_array_packets, pilot_prototypes,
)


def _register(name: str, **extra: Any) -> dict[str, Any]:
    return {"type": "register", "name": name, **extra}


def _immediate(value: int) -> dict[str, Any]:
    return {"type": "immediate", "value": value}


def _instruction(
    offset: int, mnemonic: str, *operands: dict[str, Any]
) -> dict[str, Any]:
    return {
        "offset": offset,
        "size": 4,
        "mnemonic": mnemonic,
        "operands": list(operands),
        "registers_read": [],
        "registers_written": [],
        "writeback": False,
    }


def _direct_packet(
    instructions: list[dict[str, Any]],
    *,
    basic_blocks: int = 1,
    memory_accesses: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    value = packet(
        function_id="sample.so:rule_fixture",
        symbol="rule_fixture",
        instructions=instructions,
        basic_blocks=basic_blocks,
        memory_accesses=memory_accesses,
    )
    value["code_size"] = sum(int(item["size"]) for item in instructions)
    value["classification"] = {
        "lane": "direct",
        "reasons": ["no deterministic pointer-layout risk found"],
        "layout_sensitive": False,
    }
    return value


class _FallbackProvider(ModelProvider):
    def __init__(self) -> None:
        self.calls = 0

    def invoke(self, request: dict[str, Any]) -> dict[str, Any]:
        self.calls += 1
        symbol = request["function"]["symbol"]
        return {
            "status": "translated",
            "analysis": {"layout_facts_used": [], "assumptions": []},
            "assembly": (
                ".text\n"
                f".global {symbol}\n"
                f".type {symbol}, %function\n"
                f"{symbol}:\n"
                "    adds w0, w0, #1\n"
                "    ret\n"
                f".size {symbol}, .-{symbol}\n"
            ),
            "model_metadata": {"fixture": True},
        }


class MilestoneHTests(unittest.TestCase):
    def test_w31_opaque_byte_call_emits_native_size_and_checks_prior_move(self) -> None:
        assembler = shutil.which("aarch64-linux-gnu-as")
        if assembler is None:
            self.skipTest("AArch64 assembler is unavailable")
        adapter = reviewed_byte_adapter()
        functions, context, candidates, layouts = pilot_artifacts(
            packets=pilot_packets_with_byte_observe(),
            prototypes=pilot_byte_prototypes(),
        )
        context["dependency_resolution"] = {"symbols": [{
            "status": "adapter", "wide_call": adapter,
        }]}
        plan = build_wide_data_plan(
            selected_families=PILOT_DECLARATION["families"],
            layout_candidates=candidates, approved_layouts=layouts,
            module_context=context, functions=functions, call_adapters=[adapter],
        )
        self.assertEqual(plan["admission"]["decision"], "ADMIT")
        entry = next(item for item in functions if item["symbol"] == "entry")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                functions, provider=None, module_context=context,
                layout_candidates=candidates, frozen_layouts=layouts,
                generated_dir=root / "generated", manifest_dir=root / "manifests",
                translation_route=["rules"], address_profile="wide_data64",
            )
            self.assertEqual(failures, [])
            manifest = next(item for item in manifests if item["function_id"] == "pilot:entry")
            emitted = Path(manifest["output_file"]).read_text(encoding="utf-8")
            self.assertIn("uxtw x1, w1\n    bl adapter_read_bytes", emitted)
            self.assertIn("mov x0, x21", emitted)
            contract = {
                "site_maps": manifest["model_metadata"]["wide_site_maps"],
                "frame_contract": manifest["model_metadata"]["wide_frame_contract"],
                "packet": entry, "layouts": layouts, "call_edges": plan["call_edges"],
            }

            def checked(source: str, name: str, current: dict[str, Any]) -> set[str]:
                assembly = root / f"{name}.S"
                obj = root / f"{name}.o"
                assembly.write_text(source, encoding="utf-8")
                assembled = subprocess.run(
                    [assembler, "-o", str(obj), str(assembly)],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(assembled.returncode, 0, assembled.stderr)
                _, diagnostics = inspect_function_object(
                    obj, symbol="entry", source_calls=entry["calls"],
                    source_globals=[], wide_contract=current,
                )
                return {item.code for item in diagnostics}

            self.assertEqual(checked(emitted, "good", contract), set())
            self.assertIn("object_wide_move_width", checked(
                emitted.replace("mov x0, x21", "mov w0, w21", 1),
                "truncated", contract,
            ))
            self.assertIn("object_wide_size_extension", checked(
                emitted.replace("uxtw x1, w1", "nop", 1),
                "size", contract,
            ))
            self.assertIn("object_wide_scalar_constant", checked(
                emitted.replace("movz w1, #16", "movz w1, #24", 1),
                "count", contract,
            ))
            self.assertGreaterEqual(emitted.count("movz w1, #16"), 2)
            prefix, suffix = emitted.rsplit("movz w1, #16", 1)
            self.assertIn("object_wide_byte_count", checked(
                prefix + "movz w1, #24" + suffix,
                "call-count", contract,
            ))
            self.assertIn("object_wide_call_relocation", checked(
                emitted.replace("bl adapter_read_bytes", "bl byte_observe", 1),
                "symbol", contract,
            ))

    def test_w31_named_layout_adapter_emits_exact_call_and_object_boundary(self) -> None:
        assembler = shutil.which("aarch64-linux-gnu-as")
        if assembler is None:
            self.skipTest("AArch64 assembler is unavailable")
        functions, context, candidates, layouts = _external_call_contract()
        adapter = reviewed_record_adapter()
        context["dependency_resolution"] = {"symbols": [{
            "status": "adapter", "wide_call": adapter,
        }]}
        plan = build_wide_data_plan(
            selected_families=["record"], layout_candidates=candidates,
            approved_layouts=layouts, module_context=context,
            functions=functions, call_adapters=[adapter],
        )
        self.assertEqual(plan["admission"]["decision"], "ADMIT")
        self.assertEqual(len(plan["call_edges"]), 1)
        self.assertEqual(plan["call_edges"][0]["boundary_class"], "native_layout_adapter")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                functions, provider=None, module_context=context,
                layout_candidates=candidates, frozen_layouts=layouts,
                generated_dir=root / "generated", manifest_dir=root / "manifests",
                translation_route=["rules"], address_profile="wide_data64",
            )
            self.assertEqual(failures, [])
            assembly = Path(manifests[0]["output_file"])
            emitted = assembly.read_text(encoding="utf-8")
            self.assertIn("bl adapter_roundtrip_record", emitted)
            obj = root / "external.o"
            assembled = subprocess.run(
                [assembler, "-o", str(obj), str(assembly)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(assembled.returncode, 0, assembled.stderr)
            metadata = manifests[0]["model_metadata"]
            contract = {
                "site_maps": metadata["wide_site_maps"],
                "frame_contract": metadata["wide_frame_contract"],
                "packet": functions[0], "layouts": layouts,
                "call_edges": plan["call_edges"],
            }
            report, diagnostics = inspect_function_object(
                obj, symbol="external", source_calls=["consume"],
                source_globals=[], wide_contract=contract,
            )
            self.assertEqual(diagnostics, [])
            self.assertEqual(report["status"], "passed")
            self.assertEqual(report["calls"], ["adapter_roundtrip_record"])

            changed_contract = copy.deepcopy(contract)
            next(item for item in changed_contract["site_maps"]
                 if item["source_offset"] == 12)["boundary_contract"][
                     "conversion_direction"] = "source_to_native"
            _, changed_diagnostics = inspect_function_object(
                obj, symbol="external", source_calls=["consume"],
                source_globals=[], wide_contract=changed_contract,
            )
            self.assertIn("object_wide_call_boundary",
                          {item.code for item in changed_diagnostics})

            low_source = root / "external-low.S"
            low_source.write_text(emitted.replace(
                "bl adapter_roundtrip_record",
                "mov w0, w0\n    bl adapter_roundtrip_record",
            ), encoding="utf-8")
            low_obj = root / "external-low.o"
            assembled = subprocess.run(
                [assembler, "-o", str(low_obj), str(low_source)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(assembled.returncode, 0, assembled.stderr)
            low_contract = copy.deepcopy(contract)
            for site in low_contract["site_maps"]:
                if site["source_offset"] == 12:
                    site["end_offset"] += 4
                elif site["source_offset"] > 12:
                    site["start_offset"] += 4
                    site["end_offset"] += 4
            _, low_diagnostics = inspect_function_object(
                low_obj, symbol="external", source_calls=["consume"],
                source_globals=[], wide_contract=low_contract,
            )
            self.assertIn("object_wide_call_argument_width",
                          {item.code for item in low_diagnostics})

            wrong_source = root / "external-wrong.S"
            wrong_source.write_text(
                emitted.replace("bl adapter_roundtrip_record", "bl consume"),
                encoding="utf-8",
            )
            wrong_obj = root / "external-wrong.o"
            assembled = subprocess.run(
                [assembler, "-o", str(wrong_obj), str(wrong_source)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(assembled.returncode, 0, assembled.stderr)
            _, wrong_diagnostics = inspect_function_object(
                wrong_obj, symbol="external", source_calls=["consume"],
                source_globals=[], wide_contract=contract,
            )
            self.assertIn("object_wide_call_relocation",
                          {item.code for item in wrong_diagnostics})

    def test_w21_control_flow_join_requires_identical_pointer_roles(self) -> None:
        instructions = [
            _instruction(0, "cmp", _register("r2"), _immediate(0)),
            _instruction(4, "beq", {"type": "target", "label": ".Lsrc_0010"}),
            _instruction(8, "mov", _register("r9"), _register("r0")),
            _instruction(12, "b", {"type": "target", "label": ".Lsrc_0014"}),
            _instruction(16, "mov", _register("r9"), _register("r1")),
            _instruction(20, "bx", _register("lr")),
        ]
        instructions[2].update(registers_read=["r0"], registers_written=["r9"])
        instructions[4].update(registers_read=["r1"], registers_written=["r9"])
        sites = {
            8: [{"role": "pointer", "source_record": {"register": "r0"}}],
            16: [{"role": "pointer", "source_record": {"register": "r1"}}],
        }
        own = {"arguments": [{"role": "pointer"}, {"role": "pointer"},
                             {"role": "signed_integer"}],
               "return_role": "pointer"}
        states = _role_states(instructions, sites, {}, {}, own)
        self.assertEqual(states[20]["r9"], "pointer")
        changed = copy.deepcopy(instructions)
        changed[4] = _instruction(16, "mov", _register("r9"), _immediate(1))
        changed[4]["registers_written"] = ["r9"]
        with self.assertRaises(_RuleDecline) as error:
            _role_states(changed, {8: sites[8]}, {}, {}, own)
        self.assertEqual(error.exception.code, "WIDE_ROLE_JOIN_CONFLICT")

    def test_w21_high_pointer_alias_uses_x16_for_arm_ip(self) -> None:
        packets = pilot_packets()
        entry = next(item for item in packets if item["symbol"] == "entry")
        for instruction in entry["instructions"][10:]:
            instruction["offset"] += 8
        entry["instructions"][10:10] = [
            {"offset": 40, "mnemonic": "mov", "operands": [
                _register("r12"), _register("r5"),
            ], "registers_read": ["r5"], "registers_written": ["r12"]},
            {"offset": 44, "mnemonic": "mov", "operands": [
                _register("r9"), _register("r12"),
            ], "registers_read": ["r12"], "registers_written": ["r9"]},
        ]
        functions, context, candidates, layouts = pilot_artifacts(packets=packets)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                functions, provider=None, module_context=context,
                layout_candidates=candidates, frozen_layouts=layouts,
                generated_dir=root / "generated", manifest_dir=root / "manifests",
                translation_route=["rules"], address_profile="wide_data64",
            )
            self.assertEqual(failures, [])
            entry_manifest = next(item for item in manifests
                                  if item["function_id"] == "pilot:entry")
            assembly = Path(entry_manifest["output_file"]).read_text(encoding="utf-8")
            self.assertIn("mov x16, x20", assembly)
            self.assertIn("mov x24, x16", assembly)
            self.assertNotIn("mov w16, w20", assembly)

    def test_w21_pointer_difference_uses_x_subtraction_and_exact_element_division(self) -> None:
        assembler = shutil.which("aarch64-linux-gnu-as")
        if assembler is None:
            self.skipTest("AArch64 assembler is unavailable")
        functions, context, candidates, layouts = pilot_artifacts(
            packets=pilot_pointer_difference_packets()
        )
        plan = build_wide_data_plan(
            selected_families=PILOT_DECLARATION["families"],
            layout_candidates=candidates, approved_layouts=layouts,
            module_context=context, functions=functions,
        )
        self.assertEqual(plan["admission"]["decision"], "ADMIT")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                functions, provider=None, module_context=context,
                layout_candidates=candidates, frozen_layouts=layouts,
                generated_dir=root / "generated", manifest_dir=root / "manifests",
                translation_route=["rules"], address_profile="wide_data64",
            )
            self.assertEqual(failures, [])
            manifest = next(item for item in manifests
                            if item["function_id"] == "pilot:forward_table")
            obj = root / "forward_table.o"
            result = subprocess.run(
                [assembler, "-o", str(obj), manifest["output_file"]],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            report, diagnostics = inspect_function_object(
                obj, symbol="forward_table", source_calls=["helper"],
                source_globals=[],
            )
            self.assertEqual(diagnostics, [])
            operations = [(item["mnemonic"], item["operands"])
                          for item in report["instructions"]]
            self.assertIn(("sub", "x17, x24, x0"), operations)
            self.assertIn(("sdiv", "x17, x17, x15"), operations)
            self.assertIn(("msub", "x14, x17, x15, x14"), operations)
            self.assertIn(("mul", "x17, x17, x15"), operations)
            self.assertIn(("mov", "w25, w17"), operations)

    def test_w21_pointer_difference_rejects_other_object_and_partial_element(self) -> None:
        other = pilot_pointer_difference_packets()
        forward = next(item for item in other if item["symbol"] == "forward_table")
        forward["instructions"][1]["operands"][2]["name"] = "r1"
        forward["instructions"][1]["registers_read"] = ["r9", "r1"]
        cases = [("distinct_object", other, "UNRESOLVED_POINTER_USE")]
        partial = pilot_packets()
        forward_record = next(item for item in partial if item["symbol"] == "forward_record")
        for instruction in forward_record["instructions"]:
            instruction["offset"] += 8
        forward_record["instructions"][0:0] = [
            {"offset": 0, "mnemonic": "add", "operands": [
                _register("r9"), _register("r0"), _immediate(4),
            ], "registers_read": ["r0"], "registers_written": ["r9"]},
            {"offset": 4, "mnemonic": "sub", "operands": [
                _register("r10"), _register("r9"), _register("r0"),
            ], "registers_read": ["r9", "r0"], "registers_written": ["r10"]},
        ]
        cases.append(("partial_element", partial, "POINTER_TRUNCATION_OBSERVABLE"))
        intervening_call = pilot_packets()
        entry = next(item for item in intervening_call if item["symbol"] == "entry")
        for instruction in entry["instructions"][10:]:
            instruction["offset"] += 4
        entry["instructions"].insert(10, {
            "offset": 40, "mnemonic": "sub", "operands": [
                _register("r9"), _register("r6"), _register("r6"),
            ], "registers_read": ["r6"], "registers_written": ["r9"],
        })
        cases.append(("intervening_call", intervening_call, "UNRESOLVED_POINTER_USE"))
        for label, packets, expected_reason in cases:
            with self.subTest(shape=label):
                functions, context, candidates, layouts = pilot_artifacts(packets=packets)
                plan = build_wide_data_plan(
                    selected_families=PILOT_DECLARATION["families"],
                    layout_candidates=candidates, approved_layouts=layouts,
                    module_context=context, functions=functions,
                )
                self.assertEqual(plan["admission"]["decision"], "REJECT")
                self.assertIn(expected_reason, plan["admission"]["reason_counts"])

    def test_w21_record_array_uses_padded_stride_and_field_role(self) -> None:
        assembler = shutil.which("aarch64-linux-gnu-as")
        if assembler is None:
            self.skipTest("AArch64 assembler is unavailable")
        packets, prototypes = pilot_record_array_packets()
        functions, context, candidates, layouts = pilot_artifacts(
            packets=packets, prototypes=prototypes
        )
        plan = build_wide_data_plan(
            selected_families=PILOT_DECLARATION["families"],
            layout_candidates=candidates, approved_layouts=layouts,
            module_context=context, functions=functions,
        )
        self.assertEqual(plan["admission"]["decision"], "ADMIT")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                functions, provider=None, module_context=context,
                layout_candidates=candidates, frozen_layouts=layouts,
                generated_dir=root / "generated", manifest_dir=root / "manifests",
                translation_route=["rules"], address_profile="wide_data64",
            )
            self.assertEqual(failures, [])
            manifest = next(item for item in manifests
                            if item["function_id"] == "pilot:forward_record")
            assembly = Path(manifest["output_file"]).read_text(encoding="utf-8")
            self.assertIn("movz w15, #2", assembly)
            obj = root / "forward_record.o"
            result = subprocess.run(
                [assembler, "-o", str(obj), manifest["output_file"]],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            report, diagnostics = inspect_function_object(
                obj, symbol="forward_record", source_calls=["helper"],
                source_globals=[],
            )
            self.assertEqual(diagnostics, [])
            operations = [(item["mnemonic"], item["operands"])
                          for item in report["instructions"]]
            self.assertEqual(operations.count(("adds", "x17, x24, w2, uxtw #4")), 2)
            self.assertEqual(sum(item[0] == "b.lo" for item in operations), 4)
            self.assertEqual(sum(item[0] == "brk" for item in operations), 4)
            self.assertIn(("str", "x1, [x17]"), operations)
            self.assertIn(("ldr", "x0, [x17]"), operations)
            self.assertIn(("ldr", "w3, [x0]"), operations)
            forward = next(item for item in functions
                           if item["function_id"] == "pilot:forward_record")
            changed = copy.deepcopy(forward)
            changed["instructions"][1]["operands"][1]["shift_value"] = 2
            view = wide_plan_for_function(forward["function_id"], plan)
            referenced = {item["object_family"] for item in view["family_references"]}
            facts = [item for item in layouts["object_families"]
                     if item["object_family"] in referenced]
            function_plan = build_function_plan(
                packet=forward, related_prototypes=context["known_prototypes"],
                layout_facts=facts, target_style="test",
                target="aarch64-linux-android21", route=["rules"],
                address_profile="wide_data64",
                wide_contract_id=plan["contract_id"],
            )
            changed_result = RuleTranslationEngine().translate(EngineRequest(
                packet=changed, function_plan=function_plan,
                region=region_from_plan(function_plan), module_context=context,
                layout_facts=facts, target_style="test",
                target="aarch64-linux-android21", address_profile="wide_data64",
                wide_plan=view,
            ))
            self.assertEqual(changed_result.status, "declined")

    def test_w21_record_array_non_power_two_target_stride(self) -> None:
        assembler = shutil.which("aarch64-linux-gnu-as")
        if assembler is None:
            self.skipTest("AArch64 assembler is unavailable")
        packets, prototypes = pilot_record_array_packets(padded=True)
        functions, context, candidates, layouts = pilot_artifacts(
            packets=packets, prototypes=prototypes,
            mixed_record_shape="padded",
        )
        plan = build_wide_data_plan(
            selected_families=PILOT_DECLARATION["families"],
            layout_candidates=candidates, approved_layouts=layouts,
            module_context=context, functions=functions,
        )
        self.assertEqual(plan["admission"]["decision"], "ADMIT")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                functions, provider=None, module_context=context,
                layout_candidates=candidates, frozen_layouts=layouts,
                generated_dir=root / "generated", manifest_dir=root / "manifests",
                translation_route=["rules"], address_profile="wide_data64",
            )
            self.assertEqual(failures, [])
            manifest = next(item for item in manifests
                            if item["function_id"] == "pilot:forward_record")
            assembly = Path(manifest["output_file"]).read_text(encoding="utf-8")
            self.assertIn("movz x15, #24", assembly)
            obj = root / "forward_record.o"
            assembled = subprocess.run(
                [assembler, "-o", str(obj), manifest["output_file"]],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(assembled.returncode, 0, assembled.stderr)
            report, diagnostics = inspect_function_object(
                obj, symbol="forward_record", source_calls=["helper"],
                source_globals=[],
            )
            self.assertEqual(diagnostics, [])
            operations = [(item["mnemonic"], item["operands"])
                          for item in report["instructions"]]
            self.assertEqual(operations.count(("madd", "x17, x17, x15, x24")), 2)
            self.assertIn(("ldr", "w3, [x0, #0x14]"), operations)

    def test_w21_biased_pointer_array_uses_remaining_element_count(self) -> None:
        packets = pilot_packets()
        forward = next(item for item in packets if item["symbol"] == "forward_table")
        for instruction in forward["instructions"]:
            instruction["offset"] += 4
        forward["instructions"].insert(0, {
            "offset": 0, "mnemonic": "add", "operands": [
                _register("r9"), _register("r0"), _immediate(4),
            ], "registers_read": ["r0"], "registers_written": ["r9"],
        })
        for instruction in forward["instructions"][1:3]:
            instruction["operands"][1]["base"] = "r9"
            instruction["registers_read"] = [
                "r9" if name == "r0" else name
                for name in instruction["registers_read"]
            ]
        entry = next(item for item in packets if item["symbol"] == "entry")
        next(item for item in entry["instructions"]
             if item["offset"] == 96)["operands"][1]["value"] = 1
        functions, context, candidates, layouts = pilot_artifacts(packets=packets)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                functions, provider=None, module_context=context,
                layout_candidates=candidates, frozen_layouts=layouts,
                generated_dir=root / "generated", manifest_dir=root / "manifests",
                translation_route=["rules"], address_profile="wide_data64",
            )
            self.assertEqual(failures, [])
            manifest = next(item for item in manifests
                            if item["function_id"] == "pilot:forward_table")
            assembly = Path(manifest["output_file"]).read_text(encoding="utf-8")
            self.assertEqual(assembly.count("movz w15, #2"), 2)
            self.assertIn("str x1, [x24, w2, uxtw #3]", assembly)
            self.assertIn("ldr x0, [x24, w2, uxtw #3]", assembly)

    def test_w21_interior_pointer_dereference_uses_relative_target_offset(self) -> None:
        packets = pilot_packets()
        entry = next(item for item in packets if item["symbol"] == "entry")
        for instruction in entry["instructions"][10:]:
            instruction["offset"] += 8
        entry["instructions"][10:10] = [
            {"offset": 40, "mnemonic": "add", "operands": [
                {"type": "register", "name": "r9"},
                {"type": "register", "name": "r4"},
                {"type": "immediate", "value": 4},
            ], "registers_read": ["r4"], "registers_written": ["r9"]},
            {"offset": 44, "mnemonic": "ldr", "operands": [
                {"type": "register", "name": "r10"},
                {"type": "memory", "base": "r9", "index": None,
                 "displacement": 0, "shift_value": 0},
            ], "registers_read": ["r9"], "registers_written": ["r10"]},
        ]
        functions, context, candidates, layouts = pilot_artifacts(packets=packets)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                functions, provider=None, module_context=context,
                layout_candidates=candidates, frozen_layouts=layouts,
                generated_dir=root / "generated", manifest_dir=root / "manifests",
                translation_route=["rules"], address_profile="wide_data64",
            )
            self.assertEqual(failures, [])
            manifest = next(item for item in manifests if item["function_id"] == "pilot:entry")
            assembly = Path(manifest["output_file"]).read_text(encoding="utf-8")
            self.assertIn("add x24, x19, #8", assembly)
            self.assertIn("ldr x25, [x24, #0]", assembly)
            self.assertNotIn("ldr x25, [x24, #8]", assembly)

    def test_w21_scalar_overflow_keeps_w_register_semantics(self) -> None:
        packets = pilot_packets()
        entry = next(item for item in packets if item["symbol"] == "entry")
        for instruction in entry["instructions"][10:]:
            instruction["offset"] += 8
        entry["instructions"][10:10] = [
            {"offset": 40, "mnemonic": "mov", "operands": [
                {"type": "register", "name": "r9"},
                {"type": "immediate", "value": 0xffffffff},
            ], "registers_read": [], "registers_written": ["r9"]},
            {"offset": 44, "mnemonic": "add", "operands": [
                {"type": "register", "name": "r9"},
                {"type": "register", "name": "r9"},
                {"type": "immediate", "value": 1},
            ], "registers_read": ["r9"], "registers_written": ["r9"]},
        ]
        functions, context, candidates, layouts = pilot_artifacts(packets=packets)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                functions, provider=None, module_context=context,
                layout_candidates=candidates, frozen_layouts=layouts,
                generated_dir=root / "generated", manifest_dir=root / "manifests",
                translation_route=["rules"], address_profile="wide_data64",
            )
            self.assertEqual(failures, [])
            entry_manifest = next(item for item in manifests
                                  if item["function_id"] == "pilot:entry")
            assembly = Path(entry_manifest["output_file"]).read_text(encoding="utf-8")
            self.assertIn("add w24, w24, #1", assembly)
            self.assertNotIn("add x24, x24, #1", assembly)

    def test_w21_pointer_array_bias_uses_frozen_target_stride(self) -> None:
        for bias, admitted in ((4, True), (5, False)):
            with self.subTest(source_bias=bias):
                instruction = {
                    "offset": 40, "mnemonic": "add",
                    "operands": [
                        {"type": "register", "name": "r9"},
                        {"type": "register", "name": "r5"},
                        {"type": "immediate", "value": bias},
                    ],
                    "registers_read": ["r5"], "registers_written": ["r9"],
                }
                functions, context, candidates, layouts = pilot_artifacts(
                    packets=pilot_packets_with_entry_use(instruction)
                )
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    manifests, _ = translate_functions(
                        functions, provider=None, module_context=context,
                        layout_candidates=candidates, frozen_layouts=layouts,
                        generated_dir=root / "generated",
                        manifest_dir=root / "manifests", artifact_dir=root,
                        translation_route=["rules"], address_profile="wide_data64",
                    )
                    entry = next(item for item in manifests
                                 if item["function_id"] == "pilot:entry")
                    if admitted:
                        self.assertEqual(entry["status"], "translated")
                        emitted = Path(entry["output_file"]).read_text(encoding="utf-8")
                        self.assertIn("add x24, x20, #8", emitted)
                        packet = next(item for item in functions
                                      if item["function_id"] == "pilot:entry")
                        contract = {
                            "site_maps": entry["model_metadata"]["wide_site_maps"],
                            "frame_contract": entry["model_metadata"]["wide_frame_contract"],
                            "packet": packet, "layouts": layouts,
                        }
                        for name, assembly, expected in (
                            ("good", emitted, None),
                            ("truncated", emitted.replace(
                                "add x24, x20, #8", "add w24, w20, #8", 1,
                            ), "object_wide_pointer_bias"),
                        ):
                            source = root / f"{name}.S"
                            obj = root / f"{name}.o"
                            source.write_text(assembly, encoding="utf-8")
                            subprocess.run(
                                ["aarch64-linux-gnu-as", "-o", str(obj), str(source)],
                                check=True, capture_output=True,
                            )
                            _, diagnostics = inspect_function_object(
                                obj, symbol="entry", source_calls=packet["calls"],
                                source_globals=[], wide_contract=contract,
                            )
                            codes = {item.code for item in diagnostics}
                            if expected is None:
                                self.assertEqual(codes, set())
                            else:
                                self.assertIn(expected, codes)
                    else:
                        self.assertNotEqual(entry["status"], "translated")
                        self.assertFalse(list((root / "generated").glob("*.S")))

    def test_w21_pilot_emits_checked_x_pointer_and_w_scalar_objects(self) -> None:
        assembler = shutil.which("aarch64-linux-gnu-as")
        if assembler is None:
            self.skipTest("AArch64 assembler is unavailable")
        functions, context, candidates, layouts = pilot_artifacts()
        wide_plan = build_wide_data_plan(
            selected_families=PILOT_DECLARATION["families"],
            layout_candidates=candidates, approved_layouts=layouts,
            module_context=context, functions=functions,
        )
        reports = {}
        with tempfile.TemporaryDirectory() as temporary:
            for function in functions:
                view = wide_plan_for_function(function["function_id"], wide_plan)
                referenced = {item["object_family"] for item in view["family_references"]}
                facts = [item for item in layouts["object_families"]
                         if item["object_family"] in referenced]
                plan = build_function_plan(
                    packet=function, related_prototypes=context["known_prototypes"],
                    layout_facts=facts, target_style="test",
                    target="aarch64-linux-android21", route=["rules"],
                    address_profile="wide_data64",
                    wide_contract_id=wide_plan["contract_id"],
                )
                request = EngineRequest(
                    packet=function, function_plan=plan,
                    region=region_from_plan(plan), module_context=context,
                    layout_facts=facts, target_style="test",
                    target="aarch64-linux-android21", address_profile="wide_data64",
                    wide_plan=view,
                )
                result = RuleTranslationEngine().translate(request)
                self.assertEqual(result.status, "translated", result.diagnostics)
                source = Path(temporary) / f"{function['symbol']}.S"
                obj = source.with_suffix(".o")
                source.write_text(result.assembly, encoding="utf-8")
                assembled = subprocess.run(
                    [assembler, "-o", str(obj), str(source)],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(assembled.returncode, 0, assembled.stderr)
                report, diagnostics = inspect_function_object(
                    obj, symbol=function["symbol"],
                    source_calls=function.get("calls", []), source_globals=[],
                    wide_contract={
                        "site_maps": result.metadata["wide_site_maps"],
                        "frame_contract": result.metadata["wide_frame_contract"],
                        "packet": function, "layouts": layouts,
                    },
                )
                self.assertEqual(diagnostics, [])
                self.assertEqual(report["status"], "passed")
                reports[function["symbol"]] = [
                    (item["mnemonic"], item["operands"])
                    for item in report["instructions"]
                ]
        self.assertIn(("str", "x1, [x0, #8]"), reports["forward_record"])
        self.assertIn(("ldr", "w2, [x0]"), reports["forward_record"])
        self.assertIn(("ldr", "x0, [x0, #8]"), reports["forward_record"])
        self.assertTrue(any(
            operation == "ldr" and "uxtw #3" in operands
            for operation, operands in reports["forward_table"]
        ))
        self.assertTrue(any(
            operation == "cmp" and operands == "x0, x1"
            for operation, operands in reports["helper"]
        ))
        self.assertIn(("cmp", "x0, xzr"), reports["helper"])
        self.assertIn(("mov", "w0, #8"), reports["make_record"])
        self.assertIn(("mov", "x0, #0x10"), reports["make_record"])
        self.assertIn(("mov", "w0, #0xc"), reports["make_table"])
        self.assertIn(("mov", "x0, #0x18"), reports["make_table"])

    def test_w22_overlapping_whole_record_move_rewrites_only_the_copy_count(self) -> None:
        packets = pilot_packets()
        entry = next(item for item in packets if item["symbol"] == "entry")
        for instruction in entry["instructions"][2:]:
            instruction["offset"] += 16
        entry["instructions"][2:2] = [
            _instruction(8, "mov", _register("r0"), _register("r4")),
            _instruction(12, "mov", _register("r1"), _register("r4")),
            _instruction(16, "mov", _register("r2"), _immediate(8)),
            _instruction(20, "bl", {"type": "target", "label": "memmove"}),
        ]
        entry["instructions"][2]["registers_read"] = ["r4"]
        entry["instructions"][2]["registers_written"] = ["r0"]
        entry["instructions"][3]["registers_read"] = ["r4"]
        entry["instructions"][3]["registers_written"] = ["r1"]
        entry["instructions"][4]["registers_written"] = ["r2"]
        entry["instructions"][5]["registers_read"] = ["r0", "r1", "r2", "r3"]
        entry["instructions"][5]["registers_written"] = ["r0", "r1", "r2", "r3", "r12", "lr"]
        entry["calls"].append("memmove")
        prototypes = copy.deepcopy(pilot_prototypes())
        prototypes["functions"]["memmove"] = {
            "arguments": [{"role": "pointer"}, {"role": "pointer"}, {"role": "size"}],
            "arguments_complete": True, "return_role": "pointer",
            "provenance": "user_prototype",
        }
        functions, context, candidates, layouts = pilot_artifacts(
            packets=packets, prototypes=prototypes, include_copies=True,
        )
        wide_plan = build_wide_data_plan(
            selected_families=PILOT_DECLARATION["families"],
            layout_candidates=candidates, approved_layouts=layouts,
            module_context=context, functions=functions,
        )
        self.assertEqual(wide_plan["admission"]["decision"], "ADMIT",
                         wide_plan["admission"]["reason_counts"])
        record = next(item for item in layouts["object_families"]
                      if item["object_family"] == "mixed_record")
        self.assertEqual(record["copy_facts"][0]["aarch64_size"], 16)
        with tempfile.TemporaryDirectory() as temporary:
            manifests, _ = translate_functions(
                functions, provider=None, module_context=context,
                layout_candidates=candidates, frozen_layouts=layouts,
                generated_dir=Path(temporary) / "generated",
                manifest_dir=Path(temporary) / "manifests",
                translation_route=["rules"], address_profile="wide_data64",
            )
            manifest = next(item for item in manifests if item["function_id"] == "pilot:entry")
            self.assertEqual(manifest["status"], "translated", manifest.get("diagnostics"))
            assembly = Path(manifest["output_file"]).read_text(encoding="utf-8")
            self.assertIn("movz x2, #16\n    bl memmove", assembly)
            self.assertIn("movz w2, #8", assembly)
            assembler = shutil.which("aarch64-linux-gnu-as")
            if assembler is not None:
                source = Path(temporary) / "entry.S"
                obj = source.with_suffix(".o")
                source.write_text(assembly, encoding="utf-8")
                subprocess.run([assembler, "-o", str(obj), str(source)], check=True,
                               capture_output=True)
                contract = {
                    "site_maps": manifest["model_metadata"]["wide_site_maps"],
                    "packet": entry, "layouts": layouts,
                }
                report, diagnostics = inspect_function_object(
                    obj, symbol="entry", source_calls=entry["calls"],
                    wide_contract=contract,
                )
                self.assertEqual(report["status"], "passed", diagnostics)
                source.write_text(assembly.replace("movz x2, #16\n    bl memmove",
                                                  "movz x2, #8\n    bl memmove"),
                                  encoding="utf-8")
                subprocess.run([assembler, "-o", str(obj), str(source)], check=True,
                               capture_output=True)
                _, diagnostics = inspect_function_object(
                    obj, symbol="entry", source_calls=entry["calls"],
                    wide_contract=contract,
                )
                self.assertIn("object_wide_copy_size", {item.code for item in diagnostics})

    def test_w22_pointer_array_and_opaque_copy_sizes_follow_family(self) -> None:
        prototypes = copy.deepcopy(pilot_prototypes())
        prototypes["functions"]["memmove"] = {
            "arguments": [{"role": "pointer"}, {"role": "pointer"},
                          {"role": "size"}],
            "arguments_complete": True, "return_role": "pointer",
            "provenance": "user_prototype",
        }

        def packets_with_copy(after: int, source: str, destination: str,
                              count: int) -> list[dict[str, Any]]:
            packets = pilot_packets()
            entry = next(item for item in packets if item["symbol"] == "entry")
            insert_at = after + 1
            start = entry["instructions"][insert_at]["offset"]
            for instruction in entry["instructions"][insert_at:]:
                instruction["offset"] += 16
            copies = [
                _instruction(start, "mov", _register("r0"), _register(destination)),
                _instruction(start + 4, "mov", _register("r1"), _register(source)),
                _instruction(start + 8, "mov", _register("r2"), _immediate(count)),
                _instruction(start + 12, "bl", {"type": "target", "label": "memmove"}),
            ]
            copies[0]["registers_read"] = [destination]
            copies[0]["registers_written"] = ["r0"]
            copies[1]["registers_read"] = [source]
            copies[1]["registers_written"] = ["r1"]
            copies[2]["registers_written"] = ["r2"]
            copies[3]["registers_read"] = ["r0", "r1", "r2", "r3"]
            copies[3]["registers_written"] = ["r0", "r1", "r2", "r3", "r12", "lr"]
            entry["instructions"][insert_at:insert_at] = copies
            entry["calls"].append("memmove")
            return packets

        for label, after, register, source_count, target_count in (
            ("pointer_array", 3, "r5", 12, 24),
            ("opaque", 5, "r6", 0x70000000, 0x70000000),
        ):
            with self.subTest(label=label):
                functions, context, candidates, layouts = pilot_artifacts(
                    packets=packets_with_copy(after, register, register, source_count),
                    prototypes=prototypes, include_copies=True,
                )
                plan = build_wide_data_plan(
                    selected_families=PILOT_DECLARATION["families"],
                    layout_candidates=candidates, approved_layouts=layouts,
                    module_context=context, functions=functions,
                )
                self.assertEqual(plan["admission"]["decision"], "ADMIT",
                                 plan["admission"]["reason_counts"])
                family = next(item for item in layouts["object_families"]
                              if item["object_family"] ==
                              ("pointer_table" if label == "pointer_array"
                               else "opaque_payload"))
                self.assertEqual(family["copy_facts"][0]["aarch64_size"], target_count)
                with tempfile.TemporaryDirectory() as temporary:
                    manifests, failures = translate_functions(
                        functions, provider=None, module_context=context,
                        layout_candidates=candidates, frozen_layouts=layouts,
                        generated_dir=Path(temporary) / "generated",
                        manifest_dir=Path(temporary) / "manifests",
                        translation_route=["rules"], address_profile="wide_data64",
                    )
                    self.assertFalse(failures)
                    entry = next(item for item in manifests
                                 if item["function_id"] == "pilot:entry")
                    assembly = Path(entry["output_file"]).read_text()
                    self.assertIn("bl memmove", assembly)
                    if shutil.which("aarch64-linux-gnu-as"):
                        source = Path(temporary) / "entry.S"
                        target_object = Path(temporary) / "entry.o"
                        source.write_text(assembly, encoding="utf-8")
                        subprocess.run(
                            ["aarch64-linux-gnu-as", "-o", str(target_object),
                             str(source)], check=True, capture_output=True,
                        )
                        entry_packet = next(item for item in functions
                                            if item["symbol"] == "entry")
                        report, diagnostics = inspect_function_object(
                            target_object, symbol="entry",
                            source_calls=entry_packet["calls"],
                            wide_contract={
                                "site_maps": entry["model_metadata"]["wide_site_maps"],
                                "frame_contract": entry["model_metadata"]["wide_frame_contract"],
                                "packet": entry_packet, "layouts": layouts,
                            },
                        )
                        self.assertEqual(report["status"], "passed", diagnostics)

        with self.assertRaisesRegex(ProviderError, "partial object"):
            pilot_artifacts(
                packets=packets_with_copy(1, "r4", "r4", 4),
                prototypes=prototypes, include_copies=True,
            )
        with self.assertRaisesRegex(ProviderError, "matching families"):
            pilot_artifacts(
                packets=packets_with_copy(3, "r4", "r5", 24),
                prototypes=prototypes, include_copies=True,
            )

    def test_w21_mutated_pointer_site_declines_before_assembly(self) -> None:
        functions, context, candidates, layouts = pilot_artifacts()
        wide_plan = build_wide_data_plan(
            selected_families=PILOT_DECLARATION["families"],
            layout_candidates=candidates, approved_layouts=layouts,
            module_context=context, functions=functions,
        )
        cases = (
            ("forward_record", 0, lambda item: item["operands"][1].__setitem__("displacement", 0)),
            ("forward_table", 0, lambda item: item["operands"][1].__setitem__("shift_value", 0)),
            ("entry", 4, lambda item: item["operands"][1].__setitem__("name", "r1")),
            ("helper", 8, lambda item: item["operands"][1].__setitem__("name", "r0")),
            ("entry", 64, lambda item: item["operands"][1].__setitem__("value", 2)),
        )
        for symbol, offset, mutate in cases:
            with self.subTest(symbol=symbol, offset=offset):
                original = next(item for item in functions if item["symbol"] == symbol)
                function = copy.deepcopy(original)
                instruction = next(item for item in function["instructions"]
                                   if item["offset"] == offset)
                mutate(instruction)
                view = wide_plan_for_function(function["function_id"], wide_plan)
                referenced = {item["object_family"] for item in view["family_references"]}
                facts = [item for item in layouts["object_families"]
                         if item["object_family"] in referenced]
                plan = build_function_plan(
                    packet=original, related_prototypes=context["known_prototypes"],
                    layout_facts=facts, target_style="test",
                    target="aarch64-linux-android21", route=["rules"],
                    address_profile="wide_data64",
                    wide_contract_id=wide_plan["contract_id"],
                )
                result = RuleTranslationEngine().translate(EngineRequest(
                    packet=function, function_plan=plan,
                    region=region_from_plan(plan), module_context=context,
                    layout_facts=facts, target_style="test",
                    target="aarch64-linux-android21", address_profile="wide_data64",
                    wide_plan=view,
                ))
                self.assertEqual(result.status, "declined")

    def test_multi_entry_group_emits_one_body_and_verifies_every_entry(self) -> None:
        instructions = [
            _instruction(0, "b", {"type": "target", "label": ".Lsrc_0008"}),
            _instruction(4, "add", _register("r0"), _register("r0"), _immediate(1)),
            _instruction(8, "bx", _register("lr")),
        ]
        source = _direct_packet(instructions, basic_blocks=3)
        source["function_id"] = "sample.so:multi"
        source["symbol"] = "multi"
        source["code_size"] = 12
        source["extraction_evidence"] = {
            "boundary": {"section_index": 1, "section_offset": 0, "size": 12},
            "regions": [
                {"offset": 0, "size": 12, "kind": "code", "evidence": "fixture"}
            ],
            "ownership": {
                "contract": "multi_entry_group",
                "group_id": "group-multi",
                "translated_once": True,
                "entries": [
                    {
                        "name": "multi",
                        "offset": 0,
                        "mode": "arm",
                        "kind": "primary_function_entry",
                        "exported": True,
                    },
                    {
                        "name": "multi_internal",
                        "offset": 4,
                        "mode": "arm",
                        "kind": "relocated_multi_entry",
                        "exported": False,
                    },
                ],
            },
        }
        inventory = {
            "sections": [
                {
                    "index": 1,
                    "name": ".text",
                    "size": 12,
                    "role": "code",
                    "flags": {"executable": True},
                }
            ]
        }
        ledger = build_executable_ownership(inventory, [source], [])
        native_plan = plan_native_ownership_lowering(ledger, [source])
        context = {
            "known_prototypes": {},
            "native_ownership_plan": native_plan,
        }

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                [source],
                provider=None,
                module_context=context,
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
                artifact_dir=root,
                force=True,
            )
            emitted = Path(manifests[0]["output_file"]).read_text(encoding="utf-8")
            verified, verification_failures = verify_translations(
                [source],
                copy.deepcopy(manifests),
                assembler=Assembler(["aarch64-linux-gnu-as"], "gas"),
                object_dir=root / "objects",
                manifest_dir=root / "verified-manifests",
                module_context=context,
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
            )
            tampered_context = copy.deepcopy(context)
            tampered_context["native_ownership_plan"]["functions"][
                "sample.so:multi"
            ]["native_entries"][1]["offset"] = 8
            rejected, rejected_failures = verify_translations(
                [source],
                copy.deepcopy(manifests),
                assembler=Assembler(["aarch64-linux-gnu-as"], "gas"),
                object_dir=root / "objects-tampered",
                manifest_dir=root / "manifests-tampered",
                module_context=tampered_context,
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
            )

        self.assertEqual(failures, [])
        self.assertEqual(verification_failures, [])
        self.assertEqual(verified[0]["status"], "verified")
        self.assertEqual(emitted.count("multi_internal:"), 1)
        self.assertIn(".hidden multi_internal", emitted)
        self.assertEqual(ownership_blockers(ledger, native_plan), [])
        self.assertEqual(rejected[0]["status"], "translation_failed")
        self.assertTrue(rejected_failures)

    def test_shared_suffix_redirects_wrapper_and_credits_each_instruction_once(self) -> None:
        wrapper = _direct_packet(
            [
                _instruction(0, "add", _register("r0"), _register("r0"), _immediate(2)),
                _instruction(4, "b", {"type": "target", "label": ".Lsrc_0008"}),
                _instruction(8, "add", _register("r0"), _register("r0"), _immediate(1)),
                _instruction(12, "bx", _register("lr")),
            ],
            basic_blocks=3,
        )
        wrapper.update(
            {
                "function_id": "sample.so:wrapper",
                "symbol": "wrapper",
                "code_size": 16,
            }
        )
        tail = _direct_packet(
            [
                _instruction(0, "add", _register("r0"), _register("r0"), _immediate(1)),
                _instruction(4, "bx", _register("lr")),
            ]
        )
        tail.update(
            {"function_id": "sample.so:tail", "symbol": "tail", "code_size": 8}
        )
        for value, start, size, group_id in (
            (wrapper, 0, 16, "group-wrapper"),
            (tail, 8, 8, "group-tail"),
        ):
            value["extraction_evidence"] = {
                "boundary": {
                    "section_index": 1,
                    "section_offset": start,
                    "size": size,
                },
                "regions": [
                    {"offset": 0, "size": size, "kind": "code", "evidence": "fixture"}
                ],
                "ownership": {
                    "contract": "exclusive_function",
                    "group_id": group_id,
                    "translated_once": True,
                    "entries": [
                        {
                            "name": value["symbol"],
                            "offset": 0,
                            "mode": "arm",
                            "kind": "primary_function_entry",
                            "exported": True,
                        }
                    ],
                },
            }
        inventory = {
            "sections": [
                {
                    "index": 1,
                    "name": ".text",
                    "size": 16,
                    "role": "code",
                    "flags": {"executable": True},
                }
            ]
        }
        packets = [wrapper, tail]
        ledger = build_executable_ownership(inventory, packets, [])
        native_plan = plan_native_ownership_lowering(ledger, packets)
        context = {
            "known_prototypes": {},
            "native_ownership_plan": native_plan,
        }

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                packets,
                provider=None,
                module_context=context,
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
                artifact_dir=root,
                force=True,
            )
            wrapper_manifest = next(
                item for item in manifests if item["function_id"] == "sample.so:wrapper"
            )
            emitted = Path(wrapper_manifest["output_file"]).read_text(encoding="utf-8")
            verified, verification_failures = verify_translations(
                packets,
                manifests,
                assembler=Assembler(["aarch64-linux-gnu-as"], "gas"),
                object_dir=root / "objects",
                manifest_dir=root / "verified-manifests",
                module_context=context,
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
            )
            coverage = [
                json.loads(line)
                for line in (root / "translation-coverage.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
            ]

        self.assertEqual(failures, [])
        self.assertEqual(verification_failures, [])
        self.assertTrue(all(item["status"] == "verified" for item in verified))
        self.assertIn("b tail", emitted)
        self.assertNotIn(".Lsrc_0008:", emitted)
        self.assertEqual(len(coverage), 4)
        self.assertEqual(ownership_blockers(ledger, native_plan), [])

    def test_stateful_shared_join_and_same_address_aliases_verify_exactly(self) -> None:
        wrapper = _direct_packet(
            [
                _instruction(0, "mov", _register("r3"), _immediate(0)),
                _instruction(4, "b", {"type": "target", "label": ".Lsrc_000c"}),
                _instruction(8, "mov", _register("r2"), _register("r0")),
                _instruction(
                    12, "add", _register("r0"), _register("r0"), _register("r3")
                ),
                _instruction(16, "bx", _register("lr")),
            ],
            basic_blocks=3,
        )
        wrapper.update(
            {
                "function_id": "sample.so:stateful_wrapper",
                "symbol": "stateful_wrapper",
                "code_size": 20,
            }
        )
        canonical = _direct_packet(
            [
                _instruction(0, "mov", _register("r2"), _register("r0")),
                _instruction(
                    4, "add", _register("r0"), _register("r0"), _register("r3")
                ),
                _instruction(8, "bx", _register("lr")),
            ],
            basic_blocks=1,
        )
        canonical.update(
            {
                "function_id": "sample.so:stateful_canonical",
                "symbol": "stateful_canonical",
                "code_size": 12,
            }
        )
        for value, start, size, group_id in (
            (wrapper, 0, 20, "group-stateful-wrapper"),
            (canonical, 8, 12, "group-stateful-canonical"),
        ):
            value["extraction_evidence"] = {
                "boundary": {
                    "section_index": 1,
                    "section_offset": start,
                    "size": size,
                },
                "regions": [
                    {"offset": 0, "size": size, "kind": "code", "evidence": "fixture"}
                ],
                "ownership": {
                    "contract": "exclusive_function",
                    "group_id": group_id,
                    "translated_once": True,
                    "entries": [
                        {
                            "name": value["symbol"],
                            "offset": 0,
                            "mode": "arm",
                            "kind": "primary_function_entry",
                            "exported": True,
                        }
                    ],
                },
            }
        wrapper["extraction_evidence"]["ownership"].update(
            {
                "contract": "multi_entry_group",
                "entry_count": 2,
                "entries": [
                    *wrapper["extraction_evidence"]["ownership"]["entries"],
                    {
                        "name": "hidden_shared_tail_entry",
                        "offset": 16,
                        "mode": "arm",
                        "kind": "direct_tail_entry",
                        "exported": False,
                        "seed_sources": ["abi_transparent_direct_tail"],
                    },
                ],
            }
        )
        inventory = {
            "sections": [
                {
                    "index": 1,
                    "name": ".text",
                    "address": 0,
                    "size": 20,
                    "role": "code",
                    "flags": {"executable": True},
                }
            ],
            "symbols": {
                "exports": [
                    {
                        "name": name,
                        "type": "STT_FUNC",
                        "binding": "STB_GLOBAL",
                        "visibility": "STV_DEFAULT",
                        "section_index": 1,
                    }
                    for name in (
                        "stateful_wrapper",
                        "stateful_wrapper_alias",
                        "stateful_canonical",
                        "stateful_canonical_alias",
                    )
                ],
                "aliases": [
                    {
                        "section": ".text",
                        "value": 0,
                        "type": "STT_FUNC",
                        "symbols": ["stateful_wrapper", "stateful_wrapper_alias"],
                    },
                    {
                        "section": ".text",
                        "value": 8,
                        "type": "STT_FUNC",
                        "symbols": [
                            "stateful_canonical",
                            "stateful_canonical_alias",
                        ],
                    },
                ],
            },
        }
        packets = [wrapper, canonical]
        ledger = build_executable_ownership(inventory, packets, [])
        native_plan = plan_native_ownership_lowering(
            ledger, packets, inventory
        )
        stateful_group = next(
            item
            for item in native_plan["groups"]
            if item.get("contract") == "shared_tail"
        )
        wrapper_contract = native_plan["functions"][wrapper["function_id"]]
        canonical_contract = native_plan["functions"][canonical["function_id"]]
        context = {"known_prototypes": {}, "native_ownership_plan": native_plan}

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                packets,
                provider=None,
                module_context=context,
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
                artifact_dir=root,
                force=True,
            )
            emitted = {
                item["function_id"]: Path(item["output_file"]).read_text(
                    encoding="utf-8"
                )
                for item in manifests
            }
            verified, verification_failures = verify_translations(
                packets,
                copy.deepcopy(manifests),
                assembler=Assembler(["aarch64-linux-gnu-as"], "gas"),
                object_dir=root / "objects",
                manifest_dir=root / "verified-manifests",
                module_context=context,
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
            )
            tampered = copy.deepcopy(context)
            tampered["native_ownership_plan"]["functions"][
                canonical["function_id"]
            ]["stateful_entries"][0]["flags_live"] = True
            _, tampered_failures = verify_translations(
                packets,
                copy.deepcopy(manifests),
                assembler=Assembler(["aarch64-linux-gnu-as"], "gas"),
                object_dir=root / "objects-tampered",
                manifest_dir=root / "verified-manifests-tampered",
                module_context=tampered,
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
            )

        self.assertEqual(stateful_group["status"], "planned_exact")
        self.assertEqual(
            wrapper_contract["shared_tail_transfer"]["transfer_kind"],
            "stateful_direct_branch",
        )
        self.assertEqual(
            canonical_contract["stateful_entries"][0]["live_in_registers"],
            ["lr", "r0", "r3"],
        )
        self.assertTrue(
            any(
                item.get("name") == "hidden_shared_tail_entry"
                and item.get("offset") == 8
                and item.get("kind") == "shared_suffix_mapped_entry"
                for item in canonical_contract["native_entries"]
            )
        )
        self.assertEqual(failures, [])
        self.assertEqual(verification_failures, [])
        self.assertTrue(all(item["status"] == "verified" for item in verified))
        self.assertIn("stateful_wrapper_alias:", emitted[wrapper["function_id"]])
        self.assertIn(
            "stateful_canonical_alias:", emitted[canonical["function_id"]]
        )
        join_name = canonical_contract["stateful_entries"][0]["name"]
        self.assertIn(f"b {join_name}", emitted[wrapper["function_id"]])
        self.assertIn(f".type {join_name}, %notype", emitted[canonical["function_id"]])
        self.assertIn(
            "hidden_shared_tail_entry:", emitted[canonical["function_id"]]
        )
        self.assertTrue(tampered_failures)

    def test_observed_logical_flags_and_register_shift_preserve_carry(self) -> None:
        source = _direct_packet(
            [
                _instruction(
                    0,
                    "orrs",
                    _register("r0"),
                    _register("r0"),
                    _register("ip", shift_type=2, shift_value=1),
                ),
                _instruction(
                    4,
                    "adc",
                    _register("r0"),
                    _register("r3"),
                    _register("r1", shift_type=8, shift_register="r2"),
                ),
                _instruction(
                    8,
                    "biceq",
                    _register("r0"),
                    _register("r0"),
                    _register("ip", shift_type=3, shift_value=31),
                ),
                _instruction(12, "bx", _register("lr")),
            ],
            basic_blocks=2,
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                [source],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
                artifact_dir=root,
                force=True,
            )
            emitted = Path(manifests[0]["output_file"]).read_text(encoding="utf-8")
            verified, verification_failures = verify_translations(
                [source],
                manifests,
                assembler=Assembler(["aarch64-linux-gnu-as"], "gas"),
                object_dir=root / "objects",
                manifest_dir=root / "verified-manifests",
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
            )

        self.assertEqual(failures, [])
        self.assertEqual(verification_failures, [])
        self.assertEqual(verified[0]["status"], "verified")
        self.assertIn("and w17, w17, #1", emitted)
        self.assertIn("lsrv w14, w1, w2", emitted)
        self.assertIn("and w12, w2, #0xe0", emitted)
        self.assertIn("add w0, w0, w17", emitted)
        self.assertNotIn("w18", emitted)

    def test_bounded_a32_table_lowers_and_verifier_binds_its_proof(self) -> None:
        source = bytes.fromhex(
            "010050e3"  # cmp r0, #1
            "00f18f90"  # addls pc, pc, r0, lsl #2
            "030000ea"  # default veneer
            "000000ea"  # case 0 veneer
            "000000ea"  # case 1 veneer
            "1eff2fe1"  # case 0
            "1eff2fe1"  # case 1
            "1eff2fe1"  # default
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            elf = root / "a32-table.o"
            write_arm_elf(elf, text=source)
            packets, rejected = scan_elf(elf)
            analyzed, context, layouts = analyze_functions(packets)
            manifests, failures = translate_functions(
                analyzed,
                provider=None,
                module_context=context,
                layout_candidates=layouts,
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
                artifact_dir=root,
                force=True,
            )
            emitted = Path(manifests[0]["output_file"]).read_text()
            positive, positive_failures = verify_translations(
                analyzed,
                copy.deepcopy(manifests),
                assembler=Assembler(["aarch64-linux-gnu-as"], "gas"),
                object_dir=root / "objects-positive",
                manifest_dir=root / "manifests-positive",
                module_context=context,
                layout_candidates=layouts,
                frozen_layouts={"object_families": []},
            )
            changed = copy.deepcopy(analyzed)
            changed[0]["extraction_evidence"]["jump_tables"][0][
                "maximum_index"
            ] = 2
            negative, negative_failures = verify_translations(
                changed,
                copy.deepcopy(manifests),
                assembler=Assembler(["aarch64-linux-gnu-as"], "gas"),
                object_dir=root / "objects-negative",
                manifest_dir=root / "manifests-negative",
                module_context=context,
                layout_candidates=layouts,
                frozen_layouts={"object_families": []},
            )

        self.assertEqual(rejected, [])
        self.assertEqual(failures, [])
        self.assertEqual(positive_failures, [])
        self.assertEqual(positive[0]["status"], "verified")
        self.assertIn("br x17", emitted)
        self.assertEqual(negative[0]["status"], "translation_failed")
        self.assertTrue(negative_failures)

    def test_scalar_rule_families_are_deterministic_and_form_a_valid_object(
        self,
    ) -> None:
        instructions = [
            _instruction(0, "mov", _register("r2"), _immediate(0x12345678)),
            _instruction(4, "movw", _register("r3"), _immediate(0xCDEF)),
            _instruction(8, "movt", _register("r3"), _immediate(0x89AB)),
            _instruction(12, "mov", _register("r3"), _register("r0")),
            _instruction(16, "mvn", _register("r12"), _register("r1")),
            _instruction(20, "add", _register("r3"), _register("r3"), _immediate(7)),
            _instruction(24, "sub", _register("r3"), _register("r3"), _register("r1")),
            _instruction(28, "and", _register("r3"), _register("r3"), _register("r2")),
            _instruction(32, "orr", _register("r3"), _register("r3"), _register("r1")),
            _instruction(36, "eor", _register("r3"), _register("r3"), _register("r12")),
            _instruction(40, "bic", _register("r3"), _register("r3"), _register("r2")),
            _instruction(44, "lsl", _register("r3"), _register("r3"), _immediate(3)),
            _instruction(48, "lsr", _register("r3"), _register("r3"), _immediate(1)),
            _instruction(52, "asr", _register("r3"), _register("r3"), _immediate(1)),
            _instruction(56, "ror", _register("r3"), _register("r3"), _immediate(7)),
            _instruction(60, "rsb", _register("r3"), _register("r3"), _immediate(100)),
            _instruction(64, "and", _register("r3"), _register("r3"), _immediate(0x12345678)),
            _instruction(68, "mul", _register("r3"), _register("r3"), _register("r1")),
            _instruction(72, "sdiv", _register("r3"), _register("r3"), _register("r1")),
            _instruction(76, "udiv", _register("r3"), _register("r3"), _register("r1")),
            _instruction(80, "mla", _register("r3"), _register("r0"), _register("r1"), _register("r2")),
            _instruction(84, "mls", _register("r3"), _register("r0"), _register("r1"), _register("r2")),
            _instruction(88, "clz", _register("r3"), _register("r3")),
            _instruction(92, "rbit", _register("r3"), _register("r3")),
            _instruction(96, "rev", _register("r3"), _register("r3")),
            _instruction(100, "rev16", _register("r3"), _register("r3")),
            _instruction(104, "revsh", _register("r3"), _register("r3")),
            _instruction(108, "uxtb", _register("r3"), _register("r3")),
            _instruction(112, "uxth", _register("r3"), _register("r3")),
            _instruction(116, "sxtb", _register("r3"), _register("r3")),
            _instruction(120, "sxth", _register("r3"), _register("r3")),
            _instruction(124, "neg", _register("r3"), _register("r3")),
            _instruction(128, "ubfx", _register("r3"), _register("r3"), _immediate(2), _immediate(5)),
            _instruction(132, "sbfx", _register("r3"), _register("r3"), _immediate(2), _immediate(5)),
            _instruction(136, "bfi", _register("r3"), _register("r2"), _immediate(3), _immediate(4)),
            _instruction(140, "bfc", _register("r3"), _immediate(3), _immediate(4)),
            _instruction(144, "cmp", _register("r3"), _immediate(0x12345678)),
            _instruction(148, "cmn", _register("r3"), _register("r2")),
            _instruction(152, "tst", _register("r3"), _immediate(0x80000001)),
            _instruction(156, "mov", _register("r0"), _register("r3")),
            _instruction(160, "nop"),
            _instruction(164, "bx", _register("lr")),
        ]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            arguments = {
                "packets": [_direct_packet(instructions)],
                "provider": None,
                "module_context": {"known_prototypes": {}},
                "layout_candidates": {"object_candidates": []},
                "frozen_layouts": {"object_families": []},
                "generated_dir": root / "generated",
                "manifest_dir": root / "manifests",
                "translation_route": ["rules"],
                "artifact_dir": root,
                "force": True,
            }
            first, failures = translate_functions(**arguments)
            first_bytes = Path(first[0]["output_file"]).read_bytes()
            second, second_failures = translate_functions(**arguments)
            second_bytes = Path(second[0]["output_file"]).read_bytes()

            self.assertEqual(failures, [])
            self.assertEqual(second_failures, [])
            self.assertEqual(first_bytes, second_bytes)
            self.assertEqual(first[0]["engine"]["name"], "rules")
            self.assertEqual(
                len(first[0]["model_metadata"]["matched_rules"]),
                len(instructions),
            )
            coverage = [
                json.loads(line)
                for line in (root / "translation-coverage.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
            ]
            self.assertTrue(all(item["rule_id"] for item in coverage))

            object_path = root / "rule_fixture.o"
            completed = subprocess.run(
                [
                    "aarch64-linux-gnu-as",
                    "-o",
                    str(object_path),
                    first[0]["output_file"],
                ],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            report, diagnostics = inspect_function_object(
                object_path,
                symbol="rule_fixture",
                source_calls=[],
                source_globals=[],
            )
            self.assertEqual(diagnostics, [])
            self.assertEqual(report["status"], "passed")

    def test_compare_and_local_branches_preserve_behavior(self) -> None:
        target_negative = {"type": "target", "label": ".Lsrc_001c"}
        target_zero = {"type": "target", "label": ".Lsrc_0014"}
        target_end = {"type": "target", "label": ".Lsrc_0020"}
        instructions = [
            _instruction(0, "cmp", _register("r0"), _immediate(0)),
            _instruction(4, "blt", target_negative),
            _instruction(8, "cbz", _register("r0"), target_zero),
            _instruction(12, "mov", _register("r0"), _immediate(1)),
            _instruction(16, "b", target_end),
            _instruction(20, "mov", _register("r0"), _immediate(2)),
            _instruction(24, "b", target_end),
            _instruction(28, "mov", _register("r0"), _immediate(3)),
            _instruction(32, "bx", _register("lr")),
        ]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                [_direct_packet(instructions, basic_blocks=6)],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
                artifact_dir=root,
            )

            self.assertEqual(failures, [])
            assembly = Path(manifests[0]["output_file"])
            emitted = assembly.read_text(encoding="utf-8")
            self.assertIn("b.lt .Lsrc_001c", emitted)
            self.assertIn("cbz w0, .Lsrc_0014", emitted)
            self.assertIn("b .Lsrc_0020", emitted)
            object_path = root / "control.o"
            assembled = subprocess.run(
                ["aarch64-linux-gnu-as", "-o", str(object_path), str(assembly)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(assembled.returncode, 0, assembled.stderr)
            report, diagnostics = inspect_function_object(
                object_path,
                symbol="rule_fixture",
                source_calls=[],
                source_globals=[],
            )
            self.assertEqual(diagnostics, [])
            self.assertEqual(report["status"], "passed")

            if platform.machine() != "aarch64" or shutil.which("cc") is None:
                return
            harness = root / "control.c"
            harness.write_text(
                "#include <stdint.h>\n"
                "extern int32_t rule_fixture(int32_t);\n"
                "int main(void) {\n"
                "  return rule_fixture(-7) == 3 && rule_fixture(0) == 2 "
                "&& rule_fixture(9) == 1 ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            executable = root / "control-test"
            compiled = subprocess.run(
                ["cc", str(assembly), str(harness), "-o", str(executable)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            self.assertEqual(subprocess.run([str(executable)], check=False).returncode, 0)

    def test_conditional_branch_keeps_flags_across_neutral_instructions(
        self,
    ) -> None:
        target = {"type": "target", "label": ".Lsrc_0010"}
        instructions = [
            _instruction(0, "cmp", _register("r0"), _immediate(0)),
            _instruction(4, "mov", _register("r1"), _immediate(7)),
            _instruction(8, "beq", target),
            _instruction(12, "mov", _register("r0"), _immediate(1)),
            _instruction(16, "bx", _register("lr")),
        ]
        source = _direct_packet(instructions, basic_blocks=3)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                [source],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
            )
            emitted = Path(manifests[0]["output_file"]).read_text(encoding="utf-8")

        self.assertEqual(failures, [])
        self.assertIn("cmp w0, #0", emitted)
        self.assertIn("movz w1, #7", emitted)
        self.assertIn("b.eq .Lsrc_0010", emitted)

        changed = copy.deepcopy(source)
        changed["instructions"][1] = _instruction(
            4, "eors", _register("r1"), _register("r1"), _register("r1")
        )
        changed["instructions"][1]["registers_written"] = ["r1", "cpsr"]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            declined, declined_failures = translate_functions(
                [changed],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
            )
        self.assertTrue(declined_failures)
        self.assertEqual(
            declined[0]["engine_attempts"][0]["reason_codes"],
            ["RULE_FLAG_PROVENANCE_UNSUPPORTED"],
        )

    def test_labelled_compare_replaces_unknown_incoming_flags(self) -> None:
        loop = {"type": "target", "label": ".Lsrc_000c"}
        done = {"type": "target", "label": ".Lsrc_0014"}
        source = _direct_packet(
            [
                _instruction(0, "cmp", _register("r0"), _immediate(0)),
                _instruction(4, "beq", done),
                _instruction(
                    8, "sub", _register("r0"), _register("r0"), _immediate(1)
                ),
                _instruction(12, "cmp", _register("r0"), _immediate(0)),
                _instruction(16, "bne", loop),
                _instruction(20, "bx", _register("lr")),
            ],
            basic_blocks=4,
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                [source],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
            )
            emitted = Path(manifests[0]["output_file"]).read_text(encoding="utf-8")

        self.assertEqual(failures, [])
        self.assertIn(".Lsrc_000c:\n    cmp w0, #0\n    b.ne .Lsrc_000c", emitted)

    def test_adds_and_subs_preserve_observed_nzcv(self) -> None:
        source = _direct_packet(
            [
                _instruction(
                    0, "adds", _register("r1"), _register("r1"), _immediate(7)
                ),
                _instruction(
                    4, "subs", _register("r0"), _register("r0"), _register("r1")
                ),
                _instruction(8, "mov", _register("r2"), _immediate(9)),
                _instruction(12, "bne", {"type": "target", "label": ".Lsrc_0014"}),
                _instruction(16, "mov", _register("r0"), _immediate(0)),
                _instruction(20, "bx", _register("lr")),
            ],
            basic_blocks=3,
        )
        source["instructions"][0]["registers_written"] = ["r1", "cpsr"]
        source["instructions"][1]["registers_written"] = ["r0", "cpsr"]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                [source],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
            )
            emitted = Path(manifests[0]["output_file"]).read_text(encoding="utf-8")
            object_path = root / "observed-flags.o"
            assembled = subprocess.run(
                ["aarch64-linux-gnu-as", "-o", str(object_path), manifests[0]["output_file"]],
                text=True,
                capture_output=True,
                check=False,
            )

        self.assertEqual(failures, [])
        self.assertEqual(assembled.returncode, 0, assembled.stderr)
        self.assertIn("adds w1, w1, #7", emitted)
        self.assertIn("subs w0, w0, w1", emitted)
        self.assertIn("b.ne .Lsrc_0014", emitted)

    def test_predicated_scalar_and_memory_rules_use_guarded_native_blocks(
        self,
    ) -> None:
        memory = {
            "type": "memory",
            "base": "r0",
            "index": None,
            "displacement": 0,
            "scale": 1,
            "shift_type": 0,
            "shift_value": 0,
        }
        load = _instruction(4, "ldrne", _register("r2"), memory)
        load["registers_read"] = ["r0"]
        load["registers_written"] = ["r2"]
        source = _direct_packet(
            [
                _instruction(0, "cmp", _register("r1"), _immediate(0)),
                load,
                _instruction(8, "moveq", _register("r2"), _immediate(7)),
                _instruction(12, "movwne", _register("r3"), _immediate(0x5678)),
                _instruction(16, "movtne", _register("r3"), _immediate(0x1234)),
                _instruction(20, "mov", _register("r0"), _register("r2")),
                _instruction(24, "bx", _register("lr")),
            ],
            basic_blocks=1,
            memory_accesses=[
                {
                    "instruction_offset": 4,
                    "mnemonic": "ldrne",
                    "base": "r0",
                    "index": None,
                    "offset": 0,
                    "width": 4,
                    "direction": "read",
                    "writeback": False,
                    "index_shift": 0,
                }
            ],
        )
        known = {
            "rule_fixture": {
                "arguments": [
                    {"role": "pointer"},
                    {"role": "signed_integer"},
                ],
                "return_role": "signed_integer",
            }
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                [source],
                provider=None,
                module_context={"known_prototypes": known},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
            )
            emitted = Path(manifests[0]["output_file"]).read_text(encoding="utf-8")
            object_path = root / "predicated.o"
            assembled = subprocess.run(
                [
                    "aarch64-linux-gnu-as",
                    "-o",
                    str(object_path),
                    manifests[0]["output_file"],
                ],
                text=True,
                capture_output=True,
                check=False,
            )
            report, diagnostics = inspect_function_object(
                object_path,
                symbol="rule_fixture",
                source_calls=[],
                source_globals=[],
                prototype=known["rule_fixture"],
            )

        self.assertEqual(failures, [])
        self.assertEqual(assembled.returncode, 0, assembled.stderr)
        self.assertIn("b.eq .Lrule_predicate_0004", emitted)
        self.assertIn("ldr w2, [x0]", emitted)
        self.assertIn("b.ne .Lrule_predicate_0008", emitted)
        self.assertIn("movz w2, #7", emitted)
        self.assertIn("b.eq .Lrule_predicate_000c", emitted)
        self.assertIn("movz w3, #22136", emitted)
        self.assertIn("b.eq .Lrule_predicate_0010", emitted)
        self.assertIn("movk w3, #4660, lsl #16", emitted)
        self.assertEqual(diagnostics, [])
        self.assertEqual(report["status"], "passed")

    def test_proven_pointer_load_maps_to_x_address_and_w_data(self) -> None:
        memory_operand = {
            "type": "memory",
            "base": "r0",
            "index": None,
            "displacement": 0,
            "scale": 1,
            "shift_type": 0,
            "shift_value": 0,
        }
        load = _instruction(0, "ldr", _register("r1"), memory_operand)
        load["registers_read"] = ["r0"]
        load["registers_written"] = ["r1"]
        instructions = [
            load,
            _instruction(4, "add", _register("r0"), _register("r1"), _immediate(5)),
            _instruction(8, "bx", _register("lr")),
        ]
        memory_accesses = [
            {
                "instruction_offset": 0,
                "mnemonic": "ldr",
                "base": "r0",
                "index": None,
                "offset": 0,
                "width": 4,
                "direction": "read",
                "writeback": False,
                "index_shift": 0,
            }
        ]
        source = _direct_packet(
            instructions,
            memory_accesses=memory_accesses,
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                [source],
                provider=None,
                module_context={
                    "known_prototypes": {
                        "rule_fixture": {
                            "arguments": [{"role": "pointer"}],
                            "return_role": "signed_integer",
                        }
                    }
                },
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
                artifact_dir=root,
            )

            self.assertEqual(failures, [])
            assembly = Path(manifests[0]["output_file"])
            self.assertIn("ldr w1, [x0]", assembly.read_text(encoding="utf-8"))
            if platform.machine() != "aarch64" or shutil.which("cc") is None:
                return
            harness = root / "memory.c"
            harness.write_text(
                "#include <stdint.h>\n"
                "extern uint32_t rule_fixture(const uint32_t *);\n"
                "int main(void) { uint32_t value = 37; "
                "return rule_fixture(&value) == 42 ? 0 : 1; }\n",
                encoding="utf-8",
            )
            executable = root / "memory-test"
            compiled = subprocess.run(
                ["cc", str(assembly), str(harness), "-o", str(executable)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            self.assertEqual(subprocess.run([str(executable)], check=False).returncode, 0)

    def test_near_match_declines_with_reason_code_then_falls_back(self) -> None:
        provider = _FallbackProvider()
        source = _direct_packet(
            [
                _instruction(0, "adc", _register("r0"), _register("r0"), _immediate(1)),
                _instruction(4, "bx", _register("lr")),
            ]
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                [source],
                provider=provider,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules", "llm"],
                artifact_dir=root,
            )

            self.assertEqual(failures, [])
            self.assertEqual(provider.calls, 1)
            self.assertEqual(manifests[0]["engine"]["name"], "llm")
            rule_attempt = manifests[0]["engine_attempts"][0]
            self.assertEqual(rule_attempt["status"], "declined")
            self.assertEqual(
                rule_attempt["reason_codes"], ["RULE_FLAG_PROVENANCE_UNSUPPORTED"]
            )
            summary = json.loads(
                (root / "engine-summary.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                summary["session"]["engines"]["rules"]["reason_codes"],
                {"RULE_FLAG_PROVENANCE_UNSUPPORTED": 1},
            )

    def test_unobservable_thumb_flag_writes_use_plain_scalar_rules(self) -> None:
        source = _direct_packet(
            [
                _instruction(0, "movs", _register("r1"), _immediate(40)),
                _instruction(4, "adds", _register("r0"), _register("r1"), _immediate(2)),
                _instruction(8, "bx", _register("lr")),
            ]
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                [source],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
            )

            self.assertEqual(failures, [])
            rules = manifests[0]["model_metadata"]["matched_rules"]
            self.assertEqual(
                [item["rule_id"] for item in rules[:2]],
                [
                    "scalar.mov.constant.dead_flags",
                    "scalar.add.immediate.dead_flags",
                ],
            )
            assembly = Path(manifests[0]["output_file"])
            if platform.machine() != "aarch64" or shutil.which("cc") is None:
                return
            harness = root / "dead-flags.c"
            harness.write_text(
                "extern int rule_fixture(void);\n"
                "int main(void) { return rule_fixture() == 42 ? 0 : 1; }\n",
                encoding="utf-8",
            )
            executable = root / "dead-flags-test"
            compiled = subprocess.run(
                ["cc", str(assembly), str(harness), "-o", str(executable)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            self.assertEqual(subprocess.run([str(executable)], check=False).returncode, 0)

    def test_relocation_proven_indexed_pc_got_pair_lowers_symbolically(self) -> None:
        producer = _instruction(
            0,
            "ldr",
            _register("r3"),
            {
                "type": "memory",
                "base": "pc",
                "index": None,
                "displacement": 4,
                "scale": 1,
                "shift_type": 0,
                "shift_value": 0,
            },
        )
        consumer = _instruction(
            4,
            "ldr",
            _register("r0"),
            {
                "type": "memory",
                "base": "pc",
                "index": "r3",
                "displacement": 0,
                "scale": 1,
                "shift_type": 0,
                "shift_value": 0,
            },
        )
        source = _direct_packet(
            [producer, consumer, _instruction(8, "bx", _register("lr"))]
        )
        source["code_size"] = 16
        source["global_references"] = ["global_object"]
        source["embedded_data"] = [
            {"offset": 12, "size": 4, "bytes": "00100000", "relocations": {}}
        ]
        source["extraction_evidence"] = {
            "pic_global_references": [
                {
                    "kind": "pc_indexed_got_address",
                    "producer_instruction_offset": 0,
                    "consumer_instruction_offset": 4,
                    "literal_offset": 12,
                    "literal_size": 4,
                    "destination_register": "r0",
                    "index_register": "r3",
                    "pipeline_pc_rule": "a32_pc_plus_8",
                    "slot_section": ".got",
                    "slot_section_offset": 12,
                    "relocation_type": "R_ARM_GLOB_DAT",
                    "symbol": "global_object",
                    "symbol_resolution": "relocation_symbol",
                    "proof": "fallthrough_literal_offset_and_exact_elf_relocation",
                }
            ]
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                [source],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
            )

            self.assertEqual(failures, [])
            assembly = Path(manifests[0]["output_file"]).read_text(encoding="utf-8")
            self.assertIn("adrp x0, global_object", assembly)
            self.assertIn("add x0, x0, :lo12:global_object", assembly)
            self.assertNotIn("0x1000", assembly)
            self.assertEqual(
                [
                    item["rule_id"]
                    for item in manifests[0]["model_metadata"]["matched_rules"]
                ],
                ["idiom.consumed", "global.pic_got.address", "return.bx_lr"],
            )

            near_miss = json.loads(json.dumps(source))
            del near_miss["extraction_evidence"]["pic_global_references"][0][
                "relocation_type"
            ]
            provider = _FallbackProvider()
            fallback, fallback_failures = translate_functions(
                [near_miss],
                provider=provider,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "near-generated",
                manifest_dir=root / "near-manifests",
                translation_route=["rules", "llm"],
            )
            self.assertEqual(fallback_failures, [])
            self.assertEqual(fallback[0]["engine"]["name"], "llm")
            self.assertEqual(
                fallback[0]["engine_attempts"][0]["reason_codes"],
                ["RULE_PIC_GOT_EVIDENCE_INVALID"],
            )

    def test_balanced_stack_and_complete_scalar_direct_call_execute(self) -> None:
        instructions = [
            _instruction(0, "push", _register("r4"), _register("lr")),
            _instruction(4, "mov", _register("r4"), _register("r0")),
            _instruction(8, "bl", {"type": "target", "label": "rule_helper"}),
            _instruction(12, "add", _register("r0"), _register("r0"), _register("r4")),
            _instruction(16, "pop", _register("r4"), _register("pc")),
        ]
        source = _direct_packet(instructions)
        source["calls"] = ["rule_helper"]
        known = {
            "rule_fixture": {
                "arguments": [{"role": "signed_integer"}],
                "return_role": "signed_integer",
                "arguments_complete": True,
                "variadic": False,
            },
            "rule_helper": {
                "arguments": [],
                "return_role": "signed_integer",
                "arguments_complete": True,
                "variadic": False,
            },
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                [source],
                provider=None,
                module_context={"known_prototypes": known},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
            )
            self.assertEqual(failures, [])
            assembly = Path(manifests[0]["output_file"])
            emitted = assembly.read_text(encoding="utf-8")
            self.assertIn("str x19, [sp, #0]", emitted)
            self.assertIn("str x30, [sp, #8]", emitted)
            self.assertIn("bl rule_helper", emitted)
            object_path = root / "stack-call.o"
            assembled = subprocess.run(
                ["aarch64-linux-gnu-as", "-o", str(object_path), str(assembly)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(assembled.returncode, 0, assembled.stderr)
            report, diagnostics = inspect_function_object(
                object_path,
                symbol="rule_fixture",
                source_calls=["rule_helper"],
                source_globals=[],
                prototype=known["rule_fixture"],
                known_prototypes=known,
            )
            self.assertEqual(diagnostics, [])
            self.assertEqual(report["status"], "passed")
            if platform.machine() != "aarch64" or shutil.which("cc") is None:
                return
            harness = root / "stack-call.c"
            harness.write_text(
                "int rule_helper(void) { return 2; }\n"
                "extern int rule_fixture(int);\n"
                "int main(void) { return rule_fixture(40) == 42 ? 0 : 1; }\n",
                encoding="utf-8",
            )
            executable = root / "stack-call-test"
            compiled = subprocess.run(
                ["cc", str(assembly), str(harness), "-o", str(executable)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            self.assertEqual(subprocess.run([str(executable)], check=False).returncode, 0)

    def test_dominating_stack_frame_supports_multiple_matching_returns(self) -> None:
        instructions = [
            _instruction(0, "cmp", _register("r0"), _immediate(0)),
            _instruction(4, "push", _register("r4"), _register("lr")),
            _instruction(8, "bne", {"type": "target", "label": ".Lsrc_0014"}),
            _instruction(12, "mov", _register("r0"), _immediate(1)),
            _instruction(16, "pop", _register("r4"), _register("pc")),
            _instruction(20, "pop", _register("r4"), _register("pc")),
        ]
        source = _direct_packet(instructions, basic_blocks=3)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                [source],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
            )
            emitted = Path(manifests[0]["output_file"]).read_text(encoding="utf-8")
            object_path = root / "multiple-returns.o"
            assembled = subprocess.run(
                ["aarch64-linux-gnu-as", "-o", str(object_path), manifests[0]["output_file"]],
                text=True,
                capture_output=True,
                check=False,
            )

        self.assertEqual(failures, [])
        self.assertEqual(assembled.returncode, 0, assembled.stderr)
        self.assertLess(emitted.index("cmp w0, #0"), emitted.index("sub sp, sp, #16"))
        self.assertEqual(emitted.count("ldr x30, [sp, #8]"), 2)
        self.assertEqual(emitted.count("\n    ret\n"), 2)

        cyclic = copy.deepcopy(source)
        cyclic["instructions"][2] = _instruction(
            8, "b", {"type": "target", "label": ".Lsrc_0004"}
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            declined, declined_failures = translate_functions(
                [cyclic],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
            )
        self.assertTrue(declined_failures)
        self.assertEqual(
            declined[0]["engine_attempts"][0]["reason_codes"],
            ["RULE_STACK_SHAPE_UNSUPPORTED"],
        )

    def test_conditional_pop_return_uses_proven_flags_and_final_restore(self) -> None:
        source = _direct_packet(
            [
                _instruction(0, "push", _register("r4"), _register("lr")),
                _instruction(4, "cmp", _register("r0"), _immediate(0)),
                _instruction(8, "popeq", _register("r4"), _register("pc")),
                _instruction(12, "mov", _register("r0"), _immediate(1)),
                _instruction(16, "pop", _register("r4"), _register("pc")),
            ],
            basic_blocks=2,
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                [source],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
            )
            emitted = Path(manifests[0]["output_file"]).read_text(encoding="utf-8")
            object_path = root / "conditional-return.o"
            assembled = subprocess.run(
                ["aarch64-linux-gnu-as", "-o", str(object_path), manifests[0]["output_file"]],
                text=True,
                capture_output=True,
                check=False,
            )

        self.assertEqual(failures, [])
        self.assertEqual(assembled.returncode, 0, assembled.stderr)
        self.assertIn("b.ne .Lstack_pop_continue_8", emitted)
        self.assertIn(".Lstack_pop_continue_8:", emitted)
        self.assertEqual(emitted.count("ret"), 2)

        changed = copy.deepcopy(source)
        changed["instructions"][1] = _instruction(
            4, "eors", _register("r0"), _register("r0"), _register("r0")
        )
        changed["instructions"][1]["registers_written"] = ["r0", "cpsr"]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            declined, declined_failures = translate_functions(
                [changed],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
            )
        self.assertTrue(declined_failures)
        self.assertEqual(
            declined[0]["engine_attempts"][0]["reason_codes"],
            ["RULE_FLAG_PROVENANCE_UNSUPPORTED"],
        )

    def test_conditional_bx_lr_return_uses_guarded_native_ret(self) -> None:
        source = _direct_packet(
            [
                _instruction(0, "cmp", _register("r0"), _immediate(0)),
                _instruction(4, "bxeq", _register("lr")),
                _instruction(8, "mov", _register("r0"), _immediate(1)),
                _instruction(12, "bx", _register("lr")),
            ],
            basic_blocks=2,
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                [source],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
            )
            emitted = Path(manifests[0]["output_file"]).read_text(encoding="utf-8")
            object_path = root / "conditional-bx.o"
            assembled = subprocess.run(
                ["aarch64-linux-gnu-as", "-o", str(object_path), manifests[0]["output_file"]],
                text=True,
                capture_output=True,
                check=False,
            )

        self.assertEqual(failures, [])
        self.assertEqual(assembled.returncode, 0, assembled.stderr)
        self.assertIn("b.ne .Lconditional_return_continue_4", emitted)
        self.assertEqual(emitted.count("\n    ret\n"), 2)

        changed = copy.deepcopy(source)
        changed["instructions"][0] = _instruction(
            0, "eors", _register("r0"), _register("r0"), _register("r0")
        )
        changed["instructions"][0]["registers_written"] = ["r0", "cpsr"]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            declined, declined_failures = translate_functions(
                [changed],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
            )
        self.assertTrue(declined_failures)
        self.assertEqual(
            declined[0]["engine_attempts"][0]["reason_codes"],
            ["RULE_FLAG_PROVENANCE_UNSUPPORTED"],
        )

    def test_zero_adjusted_pc_call_proof_lowers_and_rejects_changed_semantics(self):
        from armport.rule_control import _plan_a32_mov_lr_pc_call_rules
        from armport.rule_operands import _RuleDecline
        branch = _instruction(4,"b",{"type":"target","label":"helper"})
        evidence = dict(kind="a32_pc_to_lr_branch_call",producer_instruction_offset=0,
            branch_instruction_offset=4,return_instruction_offset=8,target_mode="arm",
            proof="adjacent_unconditional_a32_pc_to_lr_and_branch")
        for mnemonic in ("add","sub"):
            producer = _instruction(0,mnemonic,_register("lr"),_register("pc"),
                                    {"type":"immediate","value":0})
            producer.update(registers_read=["pc"],registers_written=["lr"])
            packet = dict(extraction_evidence=dict(direct_call_idioms=[evidence]))
            def plan(item):
                return _plan_a32_mov_lr_pc_call_rules(packet,[item,branch],
                    call_targets=frozenset({"helper"}),call_lowerings={})
            rules,skipped,branches,owners=plan(producer)
            self.assertEqual(rules[0],("call.a32_pc_to_lr.direct",["bl helper"]))
            self.assertEqual((skipped,branches,owners),(frozenset({4}),frozenset({4}),{4:0}))
            for changed in (dict(producer,mnemonic=mnemonic+"s"),
                            dict(producer,registers_written=["lr","cpsr"]),
                            dict(producer,writeback=True),
                            dict(producer,operands=producer["operands"][:2]+[{"type":"immediate","value":4}])):
                with self.assertRaises(_RuleDecline): plan(changed)

    def test_a32_mov_lr_pc_branch_call_lowers_to_verified_bl(self) -> None:
        instructions = [
            _instruction(0, "push", _register("lr")),
            _instruction(4, "mov", _register("lr"), _register("pc")),
            _instruction(8, "b", {"type": "target", "label": "rule_helper"}),
            _instruction(12, "pop", _register("pc")),
        ]
        source = _direct_packet(instructions, basic_blocks=2)
        source["calls"] = ["rule_helper"]
        source["extraction_evidence"] = {
            "direct_call_idioms": [
                {
                    "kind": "a32_mov_lr_pc_branch_call",
                    "producer_instruction_offset": 4,
                    "branch_instruction_offset": 8,
                    "return_instruction_offset": 12,
                    "target_section": ".text",
                    "target_section_offset": 64,
                    "target_mode": "arm",
                    "proof": "adjacent_unconditional_a32_mov_lr_pc_and_branch",
                }
            ]
        }
        known = {
            "rule_fixture": {
                "arguments": [],
                "return_role": "signed_integer",
                "arguments_complete": True,
                "variadic": False,
            },
            "rule_helper": {
                "arguments": [],
                "return_role": "signed_integer",
                "arguments_complete": True,
                "variadic": False,
            },
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                [source],
                provider=None,
                module_context={"known_prototypes": known},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
            )
            emitted = Path(manifests[0]["output_file"]).read_text(encoding="utf-8")
            object_path = root / "legacy-call.o"
            assembled = subprocess.run(
                [
                    "aarch64-linux-gnu-as",
                    "-o",
                    str(object_path),
                    manifests[0]["output_file"],
                ],
                text=True,
                capture_output=True,
                check=False,
            )
            report, diagnostics = inspect_function_object(
                object_path,
                symbol="rule_fixture",
                source_calls=["rule_helper"],
                source_globals=[],
                prototype=known["rule_fixture"],
                known_prototypes=known,
            )

        self.assertEqual(failures, [])
        self.assertEqual(assembled.returncode, 0, assembled.stderr)
        self.assertIn("bl rule_helper", emitted)
        self.assertNotIn("mov lr, pc", emitted)
        self.assertEqual(diagnostics, [])
        self.assertEqual(report["status"], "passed")
        matched = manifests[0]["model_metadata"]["matched_rules"]
        self.assertEqual(matched[1]["rule_id"], "call.a32_mov_lr_pc.direct")
        self.assertEqual(matched[2]["rule_id"], "idiom.consumed")

        changed = copy.deepcopy(source)
        changed["extraction_evidence"]["direct_call_idioms"][0][
            "return_instruction_offset"
        ] = 16
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            declined, declined_failures = translate_functions(
                [changed],
                provider=None,
                module_context={"known_prototypes": known},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
            )
        self.assertTrue(declined_failures)
        self.assertEqual(
            declined[0]["engine_attempts"][0]["reason_codes"],
            ["RULE_DIRECT_CALL_EVIDENCE_MISMATCH"],
        )

    def test_relocation_global_pair_keeps_a_symbolic_pointer(self) -> None:
        low = _instruction(0, "movw", _register("r0"), _immediate(0))
        high = _instruction(4, "movt", _register("r0"), _immediate(0))
        low["relocation"] = "rule_global"
        high["relocation"] = "rule_global"
        source = _direct_packet([low, high, _instruction(8, "bx", _register("lr"))])
        source["global_references"] = ["rule_global"]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                [source],
                provider=None,
                module_context={
                    "known_prototypes": {
                        "rule_fixture": {
                            "arguments": [],
                            "return_role": "pointer",
                            "arguments_complete": True,
                            "variadic": False,
                        }
                    }
                },
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
            )
            self.assertEqual(failures, [])
            assembly = Path(manifests[0]["output_file"])
            emitted = assembly.read_text(encoding="utf-8")
            self.assertIn("adrp x0, rule_global", emitted)
            self.assertIn(":lo12:rule_global", emitted)
            object_path = root / "global.o"
            assembled = subprocess.run(
                ["aarch64-linux-gnu-as", "-o", str(object_path), str(assembly)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(assembled.returncode, 0, assembled.stderr)
            report, diagnostics = inspect_function_object(
                object_path,
                symbol="rule_fixture",
                source_calls=[],
                source_globals=["rule_global"],
                prototype={"return_role": "pointer"},
            )
            self.assertEqual(diagnostics, [])
            self.assertEqual(report["status"], "passed")

    def test_compiler_helper_tail_call_uses_approved_abi_lowering(self) -> None:
        source = _direct_packet(
            [_instruction(0, "b", {"type": "target", "label": "__aeabi_memcpy"})]
        )
        source["calls"] = ["__aeabi_memcpy"]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                [source],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
            )
            self.assertEqual(failures, [])
            assembly = Path(manifests[0]["output_file"])
            emitted = assembly.read_text(encoding="utf-8")
            self.assertIn("uxtw x2, w2", emitted)
            self.assertIn("b memcpy", emitted)
            object_path = root / "helper.o"
            assembled = subprocess.run(
                ["aarch64-linux-gnu-as", "-o", str(object_path), str(assembly)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(assembled.returncode, 0, assembled.stderr)
            report, diagnostics = inspect_function_object(
                object_path,
                symbol="rule_fixture",
                source_calls=["__aeabi_memcpy"],
                source_globals=[],
            )
            self.assertEqual(diagnostics, [])
            self.assertEqual(report["status"], "passed")

    def test_known_wide_signature_is_a_decline_not_a_truncating_rule(self) -> None:
        source = _direct_packet(
            [
                _instruction(0, "mov", _register("r0"), _register("r1")),
                _instruction(4, "bx", _register("lr")),
            ]
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                [source],
                provider=None,
                module_context={
                    "known_prototypes": {
                        "rule_fixture": {
                            "arguments": [{"role": "pointer"}],
                            "return_role": "pointer",
                        }
                    }
                },
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules"],
            )

            self.assertEqual(manifests[0]["status"], "translation_failed")
            self.assertEqual(failures[0]["status"], "translation_failed")
            self.assertEqual(
                manifests[0]["engine_attempts"][0]["reason_codes"],
                ["RULE_WIDE_SIGNATURE_UNSUPPORTED"],
            )

    def test_post_indexed_stack_return_requires_and_consumes_exact_proof(
        self,
    ) -> None:
        prologue = _instruction(
            0,
            "str",
            _register("lr"),
            {
                "type": "memory",
                "base": "sp",
                "index": None,
                "displacement": -8,
            },
        )
        prologue.update(
            registers_read=["lr", "sp"],
            registers_written=["sp"],
            writeback=True,
        )
        epilogue = _instruction(
            8,
            "ldr",
            _register("pc"),
            {
                "type": "memory",
                "base": "sp",
                "index": None,
                "displacement": 0,
            },
            _immediate(8),
        )
        epilogue.update(
            registers_read=["sp"],
            registers_written=["pc", "sp"],
            writeback=True,
        )
        source = _direct_packet(
            [
                prologue,
                _instruction(4, "mov", _register("r0"), _immediate(7)),
                epilogue,
            ]
        )
        source["extraction_evidence"] = {
            "stack_returns": [
                {
                    "instruction_offset": 8,
                    "kind": "post_indexed_stack_return",
                    "stack_delta": 8,
                    "source_load_width": 4,
                    "return_address_source": "stack_pointer",
                }
            ]
        }
        without_proof = {**source, "extraction_evidence": {}}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            common = {
                "provider": None,
                "module_context": {"known_prototypes": {}},
                "layout_candidates": {"object_candidates": []},
                "frozen_layouts": {"object_families": []},
                "translation_route": ["rules"],
            }
            manifests, failures = translate_functions(
                [source],
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                **common,
            )
            rejected, rejected_failures = translate_functions(
                [without_proof],
                generated_dir=root / "rejected-generated",
                manifest_dir=root / "rejected-manifests",
                **common,
            )

            self.assertEqual(failures, [])
            emitted = Path(manifests[0]["output_file"]).read_text(
                encoding="utf-8"
            )
            self.assertIn("str x30, [sp]", emitted)
            self.assertIn("ldr x30, [sp]", emitted)
            self.assertIn("add sp, sp, #16", emitted)
            self.assertIn("ret", emitted)
            self.assertEqual(rejected_failures[0]["status"], "translation_failed")
            self.assertEqual(
                rejected[0]["engine_attempts"][0]["reason_codes"],
                ["RULE_STACK_RETURN_SHAPE_UNSUPPORTED"],
            )

    def test_conditional_post_indexed_return_lowers_with_exact_proof(self) -> None:
        prologue = _instruction(
            0,
            "str",
            _register("lr"),
            {
                "type": "memory",
                "base": "sp",
                "index": None,
                "displacement": -8,
            },
        )
        prologue.update(
            registers_read=["lr", "sp"],
            registers_written=["sp"],
            writeback=True,
        )
        conditional = _instruction(
            8,
            "ldrne",
            _register("pc"),
            {
                "type": "memory",
                "base": "sp",
                "index": None,
                "displacement": 0,
            },
            _immediate(8),
        )
        conditional.update(
            registers_read=["sp"],
            registers_written=["pc", "sp"],
            writeback=True,
        )
        final = copy.deepcopy(conditional)
        final["offset"] = 16
        final["mnemonic"] = "ldr"
        source = _direct_packet(
            [
                prologue,
                _instruction(4, "cmp", _register("r0"), _immediate(0)),
                conditional,
                _instruction(12, "mov", _register("r0"), _immediate(7)),
                final,
            ]
        )
        source["extraction_evidence"] = {
            "stack_returns": [
                {
                    "instruction_offset": 8,
                    "kind": "post_indexed_stack_return",
                    "stack_delta": 8,
                    "source_load_width": 4,
                    "return_address_source": "stack_pointer",
                    "condition": "ne",
                    "fallthrough_preserves_stack": True,
                },
                {
                    "instruction_offset": 16,
                    "kind": "post_indexed_stack_return",
                    "stack_delta": 8,
                    "source_load_width": 4,
                    "return_address_source": "stack_pointer",
                },
            ]
        }
        changed = copy.deepcopy(source)
        changed["extraction_evidence"]["stack_returns"][0]["condition"] = "eq"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            common = {
                "provider": None,
                "module_context": {"known_prototypes": {}},
                "layout_candidates": {"object_candidates": []},
                "frozen_layouts": {"object_families": []},
                "translation_route": ["rules"],
            }
            manifests, failures = translate_functions(
                [source],
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                **common,
            )
            rejected, rejected_failures = translate_functions(
                [changed],
                generated_dir=root / "changed-generated",
                manifest_dir=root / "changed-manifests",
                **common,
            )
            emitted = Path(manifests[0]["output_file"]).read_text(
                encoding="utf-8"
            )

        self.assertEqual(failures, [])
        self.assertIn("b.eq .Lstack_return_continue_8", emitted)
        self.assertEqual(emitted.count("ldr x30, [sp]"), 2)
        self.assertEqual(emitted.count("\n    ret\n"), 2)
        self.assertEqual(rejected_failures[0]["status"], "translation_failed")
        self.assertEqual(
            rejected[0]["engine_attempts"][0]["reason_codes"],
            ["RULE_STACK_RETURN_EVIDENCE_MISMATCH"],
        )

    def test_single_slot_ldm_return_requires_and_consumes_exact_proof(
        self,
    ) -> None:
        prologue = _instruction(
            0,
            "str",
            _register("lr"),
            {
                "type": "memory",
                "base": "sp",
                "index": None,
                "displacement": -4,
            },
        )
        prologue.update(
            registers_read=["lr", "sp"],
            registers_written=["sp"],
            writeback=True,
        )
        epilogue = _instruction(
            8,
            "ldm",
            _register("sp"),
            _register("pc"),
        )
        epilogue.update(
            registers_read=["sp"],
            registers_written=["sp", "pc"],
            writeback=True,
        )
        source = _direct_packet(
            [
                prologue,
                _instruction(4, "mov", _register("r0"), _immediate(7)),
                epilogue,
            ]
        )
        source["extraction_evidence"] = {
            "stack_returns": [
                {
                    "instruction_offset": 8,
                    "kind": "load_multiple_stack_return",
                    "stack_delta": 4,
                    "source_load_width": 4,
                    "return_address_source": "stack_pointer",
                    "registers_restored": ["pc"],
                    "addressing_mode": "increment_after",
                }
            ]
        }
        changed = copy.deepcopy(source)
        del changed["extraction_evidence"]["stack_returns"][0][
            "addressing_mode"
        ]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            common = {
                "provider": None,
                "module_context": {"known_prototypes": {}},
                "layout_candidates": {"object_candidates": []},
                "frozen_layouts": {"object_families": []},
                "translation_route": ["rules"],
            }
            manifests, failures = translate_functions(
                [source],
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                **common,
            )
            rejected, rejected_failures = translate_functions(
                [changed],
                generated_dir=root / "changed-generated",
                manifest_dir=root / "changed-manifests",
                **common,
            )
            emitted = Path(manifests[0]["output_file"]).read_text(
                encoding="utf-8"
            )

        self.assertEqual(failures, [])
        self.assertIn("str x30, [sp]", emitted)
        self.assertIn("ldr x30, [sp]", emitted)
        self.assertIn("ret", emitted)
        self.assertEqual(rejected_failures[0]["status"], "translation_failed")
        self.assertEqual(
            rejected[0]["engine_attempts"][0]["reason_codes"],
            ["RULE_STACK_RETURN_EVIDENCE_MISMATCH"],
        )

    def test_rules_only_pipeline_needs_no_provider_and_executes_on_aarch64(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "input.o"
            output = root / "out"
            write_arm_elf(source)
            summary = run_pipeline(
                RunOptions(
                    input_elf=source,
                    output_dir=output,
                    provider=None,
                    translation_route=["rules"],
                    assembler_command="aarch64-linux-gnu-as",
                    linker_command="aarch64-linux-gnu-ld",
                    allow_non_android_toolchain=True,
                )
            )

            self.assertEqual(summary["status"], "linked")
            self.assertEqual(summary["counts"]["failures"], 0)
            self.assertEqual(summary["translation"]["route"], ["rules"])
            self.assertEqual(
                summary["translation"]["engines"]["rules"][
                    "source_instructions_verified"
                ],
                2,
            )

            if platform.machine() != "aarch64" or shutil.which("cc") is None:
                self.skipTest("native AArch64 C compiler is unavailable")
            assembly = next((output / "generated").glob("*.S"))
            harness = root / "harness.c"
            harness.write_text(
                "#include <stdint.h>\n"
                "extern uint32_t add_one(uint32_t);\n"
                "int main(void) {\n"
                "  return add_one(0) == 1 && add_one(41) == 42 "
                "&& add_one(UINT32_MAX) == 0 ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            executable = root / "behavior-test"
            compiled = subprocess.run(
                ["cc", str(assembly), str(harness), "-o", str(executable)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            executed = subprocess.run([str(executable)], check=False)
            self.assertEqual(executed.returncode, 0)

    def test_cli_accepts_rules_only_without_provider_options(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "input.o"
            output = root / "out"
            write_arm_elf(source)
            environment = dict(os.environ)
            environment["PYTHONPATH"] = str(
                (Path(__file__).parents[1] / "src").resolve()
            )
            completed = subprocess.run(
                [
                    "python3",
                    "-m",
                    "armport",
                    "run",
                    str(source),
                    "--output-dir",
                    str(output),
                    "--translation-route",
                    "rules",
                    "--assembler",
                    "aarch64-linux-gnu-as",
                    "--linker",
                    "aarch64-linux-gnu-ld",
                    "--allow-non-android-toolchain",
                ],
                text=True,
                capture_output=True,
                check=False,
                timeout=30,
                env=environment,
            )

            self.assertEqual(completed.returncode, 0, completed.stderr)
            summary = json.loads(completed.stdout)
            self.assertEqual(summary["status"], "linked")
            self.assertEqual(summary["translation"]["route"], ["rules"])

    def test_reusable_coverage_script_reports_verified_rule_share(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "input.o"
            report_path = root / "coverage.json"
            write_arm_elf(source)
            completed = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).parents[1] / "tools" / "rule_coverage.py"),
                    str(source),
                    "--assembler",
                    "aarch64-linux-gnu-as",
                    "--output",
                    str(report_path),
                ],
                text=True,
                capture_output=True,
                check=False,
                timeout=30,
            )

            self.assertEqual(completed.returncode, 0, completed.stderr)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["counts"]["extracted_functions"], 1)
            self.assertEqual(report["counts"]["object_verified_functions"], 1)
            self.assertEqual(report["counts"]["object_verified_instructions"], 2)
            self.assertEqual(report["coverage"]["whole_function_percent"], 100.0)
            self.assertTrue(
                report["coverage"]["mnemonic_opportunity_is_upper_bound"]
            )
            self.assertEqual(report["schema_version"], 2)
            self.assertEqual(report["status"], "complete")
            self.assertTrue(
                report["measurement"]["atomic_per_library_checkpoints"]
            )

            resumed = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).parents[1] / "tools" / "rule_coverage.py"),
                    str(source),
                    "--assembler",
                    "aarch64-linux-gnu-as",
                    "--output",
                    str(report_path),
                ],
                text=True,
                capture_output=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(resumed.returncode, 0, resumed.stderr)
            self.assertIn("[checkpoint]", resumed.stderr)
            repeated = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(repeated, report)


if __name__ == "__main__":
    unittest.main()
