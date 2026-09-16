from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

from armport.dynarmic_branch import (
    AdmittedScalarF32,
    DynarmicGraphError,
    DynarmicTranslationEngine,
    _static_admission_reason,
    validate_dynarmic_graph,
)
from armport.dynarmic_bridge import (
    BridgeLimits,
    DynarmicBridge,
    DynarmicRequest,
    SourceLocation,
)
from armport.dynarmic_verification_adapter import (
    DynarmicVerificationBoundaryAdapter,
    deserialize_dynarmic_evidence,
    frozen_target_from_record,
    frozen_target_record,
    measure_dynarmic_frozen_cohort,
    qualify_dynarmic_boundary,
    serialize_dynarmic_evidence,
    verify_dynarmic_case,
)
from armport.cli import build_parser
from armport.config import load_run_config
from armport.translation_engine import EngineRequest, TranslationRegion
from armport.verification_boundary import VerificationBoundaryError
from armport.verification_dispatch import (
    measure_verification_exact_pc_gate,
    validate_verification_evidence,
)
from armport.verify import Assembler


ROOT = Path(__file__).parents[1]
LOCK = ROOT / "native" / "dynarmic_bridge" / "dynarmic.lock.json"
HELPER = os.environ.get("ARMPORT_DYNARMIC_HELPER")
CLANG = shutil.which("clang")
ARM_AS = shutil.which("arm-linux-gnueabihf-as") or shutil.which("arm-none-eabi-as")
AS = shutil.which("aarch64-linux-gnu-as")


def _encode(operation: str, destination: int, left: int, right: int) -> bytes:
    word = {"vadd.f32": 0xEE300A00, "vsub.f32": 0xEE300A40, "vmul.f32": 0xEE200A00}[operation]
    word |= (destination >> 1) << 12 | (destination & 1) << 22
    word |= (left >> 1) << 16 | (left & 1) << 7
    word |= right >> 1 | (right & 1) << 5
    return word.to_bytes(4, "little")


def _admitted(operation: str = "vadd.f32", registers=(0, 2, 4)) -> AdmittedScalarF32:
    code = _encode(operation, *registers)
    return AdmittedScalarF32("insn-0", operation, *registers, code)


def _graph(admitted: AdmittedScalarF32) -> dict:
    operation = {"vadd.f32": "FPAdd32", "vsub.f32": "FPSub32", "vmul.f32": "FPMul32"}[admitted.mnemonic]
    return {
        "schema_version": 1,
        "profile": "compat32-scalar-f32-v1",
        "source_instructions": [{
            "instruction_id": admitted.instruction_id,
            "pc": 0x1000,
            "mode": "arm",
            "width": 32,
            "bytes": admitted.source_bytes.hex(),
        }],
        "operations": [
            {"id": "op-1", "kind": "A32GetExtendedRegister32", "type": "U32", "operands": [{"kind": "s_register", "value": admitted.left}], "origins": [admitted.instruction_id]},
            {"id": "op-2", "kind": "A32GetExtendedRegister32", "type": "U32", "operands": [{"kind": "s_register", "value": admitted.right}], "origins": [admitted.instruction_id]},
            {"id": "op-3", "kind": operation, "type": "U32", "operands": [{"kind": "value", "value": "op-1"}, {"kind": "value", "value": "op-2"}], "origins": [admitted.instruction_id]},
            {"id": "op-4", "kind": "A32SetExtendedRegister32", "type": "Void", "operands": [{"kind": "s_register", "value": admitted.destination}, {"kind": "value", "value": "op-3"}], "origins": [admitted.instruction_id]},
        ],
        "terminal": {"kind": "fallthrough", "exit_id": "fallthrough", "target_pc": 0x1004, "origins": [admitted.instruction_id]},
        "entry_pc": 0x1000,
        "end_pc": 0x1004,
        "condition": "al",
        "memory_effects": [],
        "runtime_effects": [],
    }


def _request(source_elf: Path, operation: str, registers: tuple[int, int, int], symbol: str) -> EngineRequest:
    destination, left, right = registers
    instruction_id = "insn-0"
    with source_elf.open("rb") as handle:
        elf = ELFFile(handle)
        section_index = next(index for index, section in enumerate(elf.iter_sections()) if section.name == ".text")
    instruction = {
        "offset": 0,
        "size": 4,
        "mnemonic": operation,
        "operands": [{"type": "register", "name": f"s{value}"} for value in registers],
        "registers_read": [f"s{left}", f"s{right}"],
        "registers_written": [f"s{destination}"],
        "writeback": False,
    }
    region = TranslationRegion(
        "region-0", "full_function", (instruction_id,), 0, 4,
        "a32-scalar-entry", "a32-scalar-exit", ("single-instruction",),
    )
    return EngineRequest(
        packet={
            "function_id": symbol,
            "symbol": symbol,
            "source_isa": "arm",
            "instructions": [instruction],
            "extraction_evidence": {"boundary": {"section_index": section_index, "section_offset": 0, "size": 4}},
        },
        function_plan={
            "plan_id": "plan-0",
            "route": ["dynarmic_a32"],
            "target": {"triple": "aarch64-linux-android21", "style": "speed"},
            "instructions": [{"instruction_id": instruction_id, "offset": 0, "size": 4, "mnemonic": operation}],
        },
        region=region,
        module_context={},
        layout_facts=[],
        target_style="speed",
        target="aarch64-linux-android21",
    )


def _source_object(root: Path, code: bytes, name: str) -> Path:
    source = root / f"{name}.S"
    output = root / f"{name}.o"
    source.write_text(f".text\n.p2align 2\n.word 0x{int.from_bytes(code, 'little'):08x}\n", encoding="utf-8")
    command = (
        [CLANG, "--target=armv7-linux-gnueabihf", "-c", str(source), "-o", str(output)]
        if CLANG
        else [ARM_AS, "-o", str(output), str(source)]
    )
    completed = subprocess.run(
        command,
        text=True, capture_output=True, check=False,
    )
    if completed.returncode:
        raise AssertionError(completed.stderr)
    return output


def _build_boundary(root: Path, operation: str, registers: tuple[int, int, int], ordinal: int):
    code = _encode(operation, *registers)
    source_elf = _source_object(root, code, f"source_{ordinal}")
    request = _request(source_elf, operation, registers, f"dyn_case_{ordinal}")
    engine = DynarmicTranslationEngine(helper_command=HELPER, source_elf=source_elf, build_metadata=LOCK)
    result = engine.translate(request)
    if result.status != "translated":
        raise AssertionError((result.status, result.diagnostics))
    manifest = {"status": "translated", "engine": engine.identity(), "engine_result_id": f"result-{ordinal}"}
    adapter = DynarmicVerificationBoundaryAdapter(Assembler([AS], "gas", "aarch64-linux-android21"))
    return adapter.bind(source_elf=source_elf, request=request, result=result, manifest=manifest, engine=engine), adapter


class DynarmicGraphValidationTests(unittest.TestCase):
    def test_valid_add_subtract_and_multiply_graphs(self) -> None:
        for operation, registers in (
            ("vadd.f32", (0, 2, 4)),
            ("vsub.f32", (31, 31, 4)),
            ("vmul.f32", (17, 17, 17)),
        ):
            admitted = _admitted(operation, registers)
            self.assertEqual(validate_dynarmic_graph(_graph(admitted), admitted)["operations"][2]["kind"], {"vadd.f32": "FPAdd32", "vsub.f32": "FPSub32", "vmul.f32": "FPMul32"}[operation])

    def test_malformed_origin_value_exit_and_extra_read_fail_closed(self) -> None:
        admitted = _admitted()
        mutations = []
        malformed = _graph(admitted); malformed["foreign"] = True; mutations.append(malformed)
        foreign = _graph(admitted); foreign["operations"][0]["origins"] = ["foreign"]; mutations.append(foreign)
        missing = _graph(admitted); missing["operations"][1]["origins"] = []; mutations.append(missing)
        undefined = _graph(admitted); undefined["operations"][2]["operands"][0]["value"] = "op-99"; mutations.append(undefined)
        bad_exit = _graph(admitted); bad_exit["terminal"]["target_pc"] = 0x1008; mutations.append(bad_exit)
        extra_read = _graph(admitted); extra_read["operations"].insert(2, copy.deepcopy(extra_read["operations"][0])); mutations.append(extra_read)
        unknown = _graph(admitted); unknown["operations"][2]["kind"] = "HelperCall"; mutations.append(unknown)
        duplicate = _graph(admitted); duplicate["operations"][1]["id"] = "op-1"; mutations.append(duplicate)
        cycle = _graph(admitted); cycle["operations"][0]["operands"] = [{"kind": "value", "value": "op-3"}]; mutations.append(cycle)
        merged_foreign = _graph(admitted); merged_foreign["operations"][2]["origins"] = [admitted.instruction_id, "foreign"]; mutations.append(merged_foreign)
        for graph in mutations:
            with self.subTest(graph=graph.get("terminal")):
                with self.assertRaises(DynarmicGraphError):
                    validate_dynarmic_graph(graph, admitted)

    def test_near_misses_decline_statically(self) -> None:
        admitted = _admitted()
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source.bin"; source.write_bytes(admitted.source_bytes)
            engine = DynarmicTranslationEngine(helper_command="missing-helper", source_elf=source, build_metadata=LOCK)
            base = EngineRequest(
                packet={"source_isa": "thumb", "instructions": []},
                function_plan={"instructions": []},
                region=TranslationRegion("r", "full_function", ("i",), 0, 4, "e", "x", ("proof",)),
                module_context={}, layout_facts=[], target_style="speed", target="aarch64-linux-android21",
            )
            self.assertEqual(engine.check_capability(base).status, "declined")
            self.assertEqual(_static_admission_reason(base), "DYNARMIC_SOURCE_MODE_UNSUPPORTED")


class DynarmicRoutingConfigurationTests(unittest.TestCase):
    def test_cli_and_config_keep_dynarmic_selection_explicit(self) -> None:
        arguments = build_parser().parse_args(
            [
                "run", "source.so", "--translation-route", "dynarmic_a32",
                "--dynarmic-helper", "helper", "--dynarmic-lock", "lock.json",
                "--dynarmic-limits", "limits.json",
            ]
        )
        self.assertEqual(arguments.translation_route, ["dynarmic_a32"])
        self.assertEqual(arguments.dynarmic_limits, Path("limits.json"))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            profile = root / "profile.json"
            profile.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "translation": {
                            "route": ["dynarmic_a32"],
                            "dynarmic_helper": "helper",
                            "dynarmic_lock": "lock.json",
                            "dynarmic_limits": "limits.json",
                        },
                    }
                ),
                encoding="utf-8",
            )
            loaded = load_run_config(profile)
            self.assertEqual(loaded.settings["translation_route"], ["dynarmic_a32"])
            self.assertEqual(loaded.settings["dynarmic_limits"], (root / "limits.json").resolve())


@unittest.skipUnless(HELPER and (CLANG or ARM_AS) and AS, "native helper and cross assemblers are required")
class DynarmicNativeQualificationTests(unittest.TestCase):
    def test_native_endpoint_exports_exact_graph_for_all_operations(self) -> None:
        with DynarmicBridge(HELPER) as bridge:
            for operation, registers in (("vadd.f32", (0, 2, 4)), ("vsub.f32", (31, 31, 4)), ("vmul.f32", (17, 17, 17))):
                admitted = _admitted(operation, registers)
                request = DynarmicRequest(
                    operation="translate_a32", request_label=operation,
                    source_artifact={"artifact_identity": "native-test"},
                    source_bytes=admitted.source_bytes,
                    source_locations=(SourceLocation(admitted.instruction_id, 0x1000, "arm", 32),),
                    pilot_profile="compat32",
                    limits=BridgeLimits(source_bytes=4, mapped_bytes=4, operation_count=16, output_bytes=65536, guest_steps=8, wall_time_ms=5000),
                    payload={"architecture_version": "v7", "cpsr": 0x10, "fpscr": 0, "allowed_exit_ids": ["fallthrough"]},
                )
                response = bridge.request(request)
                validate_dynarmic_graph(response["payload"]["graph"], admitted)

    def test_target_construction_reconstruction_mutations_and_384_case_replay(self) -> None:
        patterns = ((0, 2, 4), (31, 31, 4), (30, 2, 30), (17, 17, 17))
        specifications = []
        evidence = []
        retained = None
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            ordinal = 0
            for operation in ("vadd.f32", "vmul.f32", "vsub.f32"):
                for registers in patterns:
                    boundary, adapter = _build_boundary(root, operation, registers, ordinal)
                    adapter.validate_binding(boundary)
                    self.assertEqual(len(boundary.target.target_bytes), 8)
                    self.assertEqual(boundary.target.region_mappings[0].target_range.end, 8)
                    reconstructed = frozen_target_from_record(frozen_target_record(boundary.target))
                    self.assertEqual(reconstructed, boundary.target)
                    stale = frozen_target_record(boundary.target)
                    stale["target_bytes"] = (bytes([boundary.target.target_bytes[0] ^ 1]) + boundary.target.target_bytes[1:]).hex()
                    with self.assertRaises(VerificationBoundaryError):
                        frozen_target_from_record(stale)
                    specification, item = qualify_dynarmic_boundary(boundary)
                    encoded = serialize_dynarmic_evidence(item)
                    self.assertEqual(deserialize_dynarmic_evidence(encoded, expected=specification), item)
                    specifications.append(specification)
                    evidence.append(item)
                    retained = (
                        boundary,
                        specification.cases[0].initial_state,
                        json.loads(boundary.result_record)["assembly"],
                    )
                    ordinal += 1
        self.assertEqual(sum(len(item.cases) for item in specifications), 384)
        self.assertTrue(all(mutation.detected for item in evidence for mutation in item.mutations))
        promoted = validate_verification_evidence(
            backend="dynarmic_a32",
            records=tuple(evidence),
            dynarmic_specifications=tuple(specifications),
        )
        self.assertEqual(len(promoted), 12)
        dispatch_gate = measure_verification_exact_pc_gate(
            backend="dynarmic_a32",
            records=tuple(evidence),
            dynarmic_specifications=tuple(specifications),
        )
        self.assertEqual(
            (dispatch_gate["promoted_exact_pcs"], dispatch_gate["exact_pcs"]),
            (12, 12),
        )
        with self.assertRaises(VerificationBoundaryError):
            validate_verification_evidence(
                backend="dynarmic_a32",
                records=tuple(evidence[:-1]),
                dynarmic_specifications=tuple(specifications),
            )
        selected = tuple(("frozen-cohort", index * 4, "arm", 4) for index in range(16011))
        accepted = selected[:5332]
        gate = measure_dynarmic_frozen_cohort(
            specifications=tuple(specifications), evidence=tuple(evidence),
            predeclared_source_keys=selected, accepted_source_keys=accepted,
            remaining_exact_pcs=336801,
        )
        self.assertEqual((gate["marginal_exact_pcs"], gate["decision"]), (10679, "CONTINUE"))
        assert retained is not None
        boundary, initial_state, assembly_text = retained
        with tempfile.TemporaryDirectory() as removal_temporary:
            removal_root = Path(removal_temporary)
            assembly_path = removal_root / "frozen-target.S"
            object_path = removal_root / "frozen-target.o"
            assembly_path.write_text(assembly_text, encoding="utf-8")
            self.assertEqual(
                Assembler([AS], "gas", "aarch64-linux-android21").assemble(
                    assembly_path, object_path
                ),
                [],
            )
        with patch(
            "armport.dynarmic_branch.DynarmicBridge",
            side_effect=AssertionError("frozen target attempted to probe Dynarmic"),
        ):
            self.assertTrue(verify_dynarmic_case(boundary, initial_state).passed)

    def test_helper_and_metadata_identity_are_dynarmic_local(self) -> None:
        admitted = _admitted()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.bin"; source.write_bytes(admitted.source_bytes)
            helper_copy = root / "helper"; shutil.copy2(HELPER, helper_copy)
            first = DynarmicTranslationEngine(helper_command=helper_copy, source_elf=source, build_metadata=LOCK).identity()
            with helper_copy.open("ab") as stream:
                stream.write(b"changed")
            second = DynarmicTranslationEngine(helper_command=helper_copy, source_elf=source, build_metadata=LOCK).identity()
            self.assertNotEqual(first, second)

    def test_malformed_present_helper_is_failed_not_fallback_unavailable(self) -> None:
        admitted = _admitted()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _source_object(root, admitted.source_bytes, "malformed_helper_source")
            result = DynarmicTranslationEngine(
                helper_command=f"{sys.executable} {ROOT / 'tests' / 'fixtures' / 'dynarmic_bridge_fixture.py'} --malformed-handshake",
                source_elf=source,
                build_metadata=LOCK,
            ).translate(_request(source, "vadd.f32", (0, 2, 4), "malformed_helper_case"))
            self.assertEqual(result.status, "failed")
            self.assertEqual(
                result.metadata["reason_codes"],
                ["BRIDGE_HANDSHAKE_MISSING_FIELD"],
            )


class DynarmicRemovalTests(unittest.TestCase):
    def test_default_import_does_not_load_or_probe_dynarmic(self) -> None:
        environment = dict(os.environ)
        environment["PYTHONPATH"] = str(ROOT / "src")
        code = "import sys,armport,armport.translate; assert 'armport.dynarmic_branch' not in sys.modules; assert 'armport.dynarmic_bridge' not in sys.modules"
        completed = subprocess.run([sys.executable, "-c", code], env=environment, text=True, capture_output=True, check=False, cwd=tempfile.gettempdir())
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_explicit_missing_helper_is_bounded_unavailable(self) -> None:
        admitted = _admitted()
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source.bin"; source.write_bytes(admitted.source_bytes)
            engine = DynarmicTranslationEngine(helper_command="definitely-missing-dynarmic", source_elf=source, build_metadata=LOCK)
            with DynarmicBridge(engine.helper_command) as bridge:
                status, reason, _ = bridge.capability(operation="translate_a32", pilot_profile="compat32")
            self.assertEqual((status, reason), ("unavailable", "BRIDGE_HELPER_UNAVAILABLE"))


if __name__ == "__main__":
    unittest.main()
