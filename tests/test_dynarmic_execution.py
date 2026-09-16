from __future__ import annotations

import os
import unittest
from dataclasses import replace

from unicorn import UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN, UC_PROT_ALL, Uc
from unicorn import arm_const

from armport.dynarmic_bridge import (
    BridgeLimits,
    DynarmicBridge,
    DynarmicRequest,
    SourceLocation,
    response_disposition,
)
from armport.dynarmic_execution import (
    DYNARMIC_A32_SOURCE_EXECUTOR_IDENTITY,
    DynarmicA32InitialState,
    DynarmicA32ObservationConverter,
    DynarmicA32SourceExecutor,
)
from armport.translation_engine import TranslationRegion
from armport.verification_boundary import (
    AbiDeclaration,
    BoundaryObservationValidator,
    ByteRange,
    ExecutionRequest,
    FrozenTarget,
    MappedImageRegion,
    ProjectedState,
    ProjectedStateComponent,
    RegionMapping,
    SourceImage,
    SourceInstructionRange,
    SourceRegion,
    StateComponentClass,
    StateComponentDeclaration,
    StateProjectionDeclaration,
    TargetEntry,
    TypedExit,
)
from tools.task7a_select_pilot import verification_matrix


def _native_request(
    *,
    source_bytes: bytes = bytes.fromhex("200a30ee"),
    registers: list[int] | None = None,
    extension: list[int] | None = None,
    fpscr: int = 0,
    label: str = "native-vadd-f32",
) -> DynarmicRequest:
    registers = list(registers) if registers is not None else [0] * 16
    registers[15] = 0x1000
    use_default_operands = extension is None
    extension = list(extension) if extension is not None else [0] * 64
    if use_default_operands:
        extension[0] = 0x3F800000  # 1.0
        extension[1] = 0x40000000  # 2.0
    return DynarmicRequest(
        operation="execute_a32",
        request_label=label,
        source_artifact={"artifact_identity": "native-execution-fixture"},
        source_bytes=source_bytes,
        source_locations=(SourceLocation("vadd-s0-s0-s1", 0x1000, "arm", 32),),
        pilot_profile="compat32",
        limits=BridgeLimits(guest_steps=32, wall_time_ms=5000),
        payload={
            "architecture_version": "v7",
            "entry_pc": 0x1000,
            "registers": registers,
            "extension_registers": extension,
            "cpsr": 0x1D0,
            "fpscr": fpscr,
            "mapped_memory": [],
            "allowed_exit_ids": ["fallthrough"],
            "allowed_callbacks": [],
        },
    )


def _encode_scalar_f32(operation: str, destination: int, left: int, right: int) -> bytes:
    bases = {"vadd": 0xEE300A00, "vsub": 0xEE300A40, "vmul": 0xEE200A00}
    word = bases[operation]
    word |= (destination >> 1) << 12 | (destination & 1) << 22
    word |= (left >> 1) << 16 | (left & 1) << 7
    word |= right >> 1 | (right & 1) << 5
    return word.to_bytes(4, "little")


def _unicorn_observation(
    code: bytes,
    registers: list[int],
    extension: list[int],
    fpscr: int,
) -> tuple[tuple[int, ...], tuple[int, ...], int, int]:
    engine = Uc(UC_ARCH_ARM, UC_MODE_ARM | UC_MODE_LITTLE_ENDIAN)
    engine.mem_map(0x1000, 0x1000, UC_PROT_ALL)
    engine.mem_write(0x1000, code)
    engine.reg_write(arm_const.UC_ARM_REG_C1_C0_2, 0xF << 20)
    engine.reg_write(arm_const.UC_ARM_REG_FPEXC, 1 << 30)
    # Select the requested bank before loading r13/r14; changing CPSR after
    # loading them would compare Dynarmic's user-bank values with Unicorn's
    # newly selected, zero-initialized user bank.
    engine.reg_write(arm_const.UC_ARM_REG_CPSR, 0x1D0)
    for index, value in enumerate(registers[:15]):
        engine.reg_write(getattr(arm_const, f"UC_ARM_REG_R{index}"), value)
    engine.reg_write(arm_const.UC_ARM_REG_PC, 0x1000)
    engine.reg_write(arm_const.UC_ARM_REG_FPSCR, fpscr)
    for index in range(32):
        value = extension[index * 2] | extension[index * 2 + 1] << 32
        engine.reg_write(getattr(arm_const, f"UC_ARM_REG_D{index}"), value)
    engine.emu_start(0x1000, 0x1004, count=1)
    final_registers = tuple(
        int(engine.reg_read(getattr(arm_const, f"UC_ARM_REG_R{index}"))) & 0xFFFFFFFF
        for index in range(16)
    )
    final_extension: list[int] = []
    for index in range(32):
        value = int(engine.reg_read(getattr(arm_const, f"UC_ARM_REG_D{index}")))
        final_extension.extend((value & 0xFFFFFFFF, value >> 32 & 0xFFFFFFFF))
    return (
        final_registers,
        tuple(final_extension),
        int(engine.reg_read(arm_const.UC_ARM_REG_CPSR)) & 0xFFFFFFFF,
        int(engine.reg_read(arm_const.UC_ARM_REG_FPSCR)) & 0xFFFFFFFF,
    )


class DynarmicExecutionContractTests(unittest.TestCase):
    def test_initial_state_is_complete_and_u32_bounded(self) -> None:
        state = DynarmicA32InitialState((0,) * 16, (0,) * 64, 0x1D0, 0)
        self.assertEqual(len(state.registers), 16)
        with self.assertRaisesRegex(ValueError, "DYNARMIC_STATE_SHAPE"):
            DynarmicA32InitialState((0,) * 15, (0,) * 64, 0x1D0, 0)
        with self.assertRaisesRegex(ValueError, "DYNARMIC_STATE_VALUE"):
            DynarmicA32InitialState((0,) * 16, (0,) * 64, 0x1D0, 1 << 32)

    def test_source_executor_and_converter_bind_the_shared_boundary(self) -> None:
        code = bytes.fromhex("200a30ee")
        source_image = SourceImage(
            "source-artifact",
            "armv7-little-endian",
            (MappedImageRegion("text", 0x1000, code, ("read", "execute")),),
        )
        source_region = SourceRegion(
            TranslationRegion(
                region_id="scalar-f32",
                kind="instruction_run",
                instruction_ids=("vadd-s0-s0-s1",),
                start_offset=0x1000,
                end_offset=0x1004,
                entry_state="a32-entry",
                exit_state="a32-exit",
                safe_boundary_evidence=("task7-pilot",),
            ),
            (SourceInstructionRange("vadd-s0-s0-s1", ByteRange(0x1000, 0x1004), 4, "arm"),),
        )
        declaration = StateProjectionDeclaration(
            tuple(
                StateComponentDeclaration(name, StateComponentClass.ARCHITECTURAL)
                for name in ("gpr_r0", "cpsr", "fpscr", "s0")
            )
        )
        target = FrozenTarget.create(
            source_artifact_identity="source-artifact",
            source_region_id="scalar-f32",
            source_instruction_ids=("vadd-s0-s0-s1",),
            backend_label="test-target",
            compatibility_labels=("compat32",),
            target_bytes=b"\x1f\x20\x03\xd5",
            executable_ranges=(ByteRange(0, 4),),
            region_mappings=(RegionMapping("mapping", ("vadd-s0-s0-s1",), ByteRange(0, 4)),),
            entries=(TargetEntry("entry", 0),),
            exits=(TypedExit("fallthrough", "fallthrough", 4),),
            abi=AbiDeclaration("task7-a32", 8, "a32-entry", "a32-exit"),
            state_projection=declaration,
            executor_identity="test-target-executor",
            artifact_identity="test-target-artifact",
            validation_identity="test-target-validation",
        )
        registers = (0,) * 15 + (0x1000,)
        extension = (0x3F800000, 0x40000000) + (0,) * 62
        initial = DynarmicA32InitialState(registers, extension, 0x1D0, 0)
        initial_projection = ProjectedState(
            tuple(
                ProjectedStateComponent(name, StateComponentClass.ARCHITECTURAL, value)
                for name, value in (
                    ("gpr_r0", 0),
                    ("cpsr", 0x1D0),
                    ("fpscr", 0),
                    ("s0", 0x3F800000),
                )
            )
        )
        request = ExecutionRequest(
            source_image=source_image,
            source_region=source_region,
            target=target,
            entry_id="entry",
            initial_state=initial,
            initial_projection=initial_projection,
            runtime_bindings=(),
            source_executor_identity=DYNARMIC_A32_SOURCE_EXECUTOR_IDENTITY,
        )

        class _Bridge:
            def request(self, native_request: DynarmicRequest) -> dict:
                self.native_request = native_request
                final_registers = list(registers)
                final_registers[15] = 0x1004
                final_extension = list(extension)
                final_extension[0] = 0x40400000
                return {
                    "protocol_schema_version": 1,
                    "contract_version": "dynarmic-bridge-v1",
                    "operation": "execute_a32",
                    "request_label": native_request.request_label,
                    "status": "ok",
                    "payload": {
                        "executor_identity": DYNARMIC_A32_SOURCE_EXECUTOR_IDENTITY,
                        "entry_pc": 0x1000,
                        "exit_id": "fallthrough",
                        "exit_pc": 0x1004,
                        "registers": final_registers,
                        "extension_registers": final_extension,
                        "cpsr": 0x1D0,
                        "fpscr": 0,
                        "memory_effects": [],
                        "runtime_effects": [],
                        "guest_ticks": 1,
                    },
                }

        bridge = _Bridge()
        raw = DynarmicA32SourceExecutor(bridge).execute_source(request)  # type: ignore[arg-type]
        observation = DynarmicA32ObservationConverter().convert_observation(
            raw, request=request, side="source"
        )
        BoundaryObservationValidator().validate_observation(
            observation, request=request, side="source"
        )
        self.assertEqual(bridge.native_request.source_bytes, code)
        self.assertEqual(observation.projected_state.components[-1].value, 0x40400000)

        bridge.native_request = None
        with self.assertRaisesRegex(ValueError, "A3_FPSCR_MODE_UNSUPPORTED"):
            DynarmicA32SourceExecutor(bridge).execute_source(  # type: ignore[arg-type]
                replace(request, initial_state=replace(initial, fpscr=1 << 8))
            )
        self.assertIsNone(bridge.native_request)

        predicated_code = bytes.fromhex("200a300e")
        predicated_image = replace(
            source_image,
            regions=(replace(source_image.regions[0], data=predicated_code),),
        )
        with self.assertRaisesRegex(ValueError, "A3_OPCODE_OUTSIDE_SLICE"):
            DynarmicA32SourceExecutor(bridge).execute_source(  # type: ignore[arg-type]
                replace(request, source_image=predicated_image)
            )
        self.assertIsNone(bridge.native_request)

    @unittest.skipUnless(
        os.environ.get("ARMPORT_DYNARMIC_HELPER"),
        "native helper path is not configured",
    )
    def test_native_helper_executes_scalar_f32_and_replays_cleanly(self) -> None:
        helper = os.environ["ARMPORT_DYNARMIC_HELPER"]
        results = []
        for _ in range(2):
            with DynarmicBridge(helper) as bridge:
                self.assertEqual(
                    bridge.capability(operation="execute_a32", pilot_profile="compat32")[0],
                    "supported",
                )
                self.assertEqual(
                    bridge.handshake.supported_operations,
                    ("execute_a32", "translate_a32"),
                )
                response = bridge.request(_native_request())
                self.assertEqual(response_disposition(response), "ok")
                payload = response["payload"]
                self.assertEqual(payload["executor_identity"], DYNARMIC_A32_SOURCE_EXECUTOR_IDENTITY)
                self.assertEqual(payload["exit_id"], "fallthrough")
                self.assertEqual(payload["exit_pc"], 0x1004)
                self.assertEqual(payload["extension_registers"][0], 0x40400000)
                results.append(response)
        self.assertEqual(results[0], results[1])

    @unittest.skipUnless(
        os.environ.get("ARMPORT_DYNARMIC_HELPER"),
        "native helper path is not configured",
    )
    def test_native_helper_declines_unsupported_fpscr_mode(self) -> None:
        with DynarmicBridge(os.environ["ARMPORT_DYNARMIC_HELPER"]) as bridge:
            response = bridge.request(_native_request(fpscr=1 << 8))
            self.assertEqual(response_disposition(response), "declined")
            self.assertEqual(
                response["payload"]["reason_code"],
                "DYNARMIC_FPSCR_MODE_UNSUPPORTED",
            )

    @unittest.skipUnless(
        os.environ.get("ARMPORT_DYNARMIC_HELPER"),
        "native helper path is not configured",
    )
    def test_native_helper_matches_unicorn_on_frozen_384_case_matrix(self) -> None:
        fpscr_profiles = {
            "nearest_default": 0,
            "plus_infinity_flush_to_zero": (1 << 22) | (1 << 24),
            "minus_infinity_default_nan": (2 << 22) | (1 << 25),
            "toward_zero_flush_default_nan_sticky":
                (3 << 22) | (1 << 24) | (1 << 25) | 0x9F,
        }
        value_families = {
            "positive_and_negative_zero": (0x00000000, 0x80000000),
            "ordinary_exact_normals": (0x3FC00000, 0x40100000),
            "ordinary_inexact_normals": (0x3F800000, 0x33800000),
            "overflow_boundary": (0x7F7FFFFF, 0x40000000),
            "underflow_boundary": (0x00800000, 0x00800000),
            "subnormal_inputs": (0x00000001, 0x00000002),
            "infinity_and_finite": (0x7F800000, 0x3F800000),
            "quiet_and_signaling_nan": (0x7FC12345, 0x7F812345),
        }
        case_count = 0
        with DynarmicBridge(os.environ["ARMPORT_DYNARMIC_HELPER"]) as bridge:
            for operation, aliases, fpscr_profile, value_family in verification_matrix():
                destination, left, right = (int(name[1:]) for name in aliases)
                left_value, right_value = value_families[value_family]
                fpscr = fpscr_profiles[fpscr_profile]
                code = _encode_scalar_f32(operation.split(".", 1)[0], destination, left, right)
                registers = [0x10000000 + index for index in range(16)]
                registers[15] = 0x1000
                extension = [0x20000000 + index for index in range(64)]
                extension[left] = left_value
                extension[right] = right_value
                expected = _unicorn_observation(code, registers, extension, fpscr)
                label = f"{operation}-{destination}-{left}-{right}-{fpscr_profile}-{value_family}"
                response = bridge.request(
                    _native_request(
                        source_bytes=code,
                        registers=registers,
                        extension=extension,
                        fpscr=fpscr,
                        label=label,
                    )
                )
                self.assertEqual(response_disposition(response), "ok", label)
                payload = response["payload"]
                actual = (
                    tuple(payload["registers"]),
                    tuple(payload["extension_registers"]),
                    payload["cpsr"],
                    payload["fpscr"],
                )
                self.assertEqual(actual, expected, label)
                case_count += 1
        self.assertEqual(case_count, 384)


if __name__ == "__main__":
    unittest.main()
