from __future__ import annotations

import errno
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError, ToolchainError
from armport.sr_target_exec import (
    AssembledTemplate,
    NativeTargetExecutor,
    SR_OBSERVATION_BYTES,
    SrExecutionState,
    SrLandingPad,
    SrMappedPage,
    assemble_template,
    assemble_template_identity,
    build_native_executor,
    deterministic_selftest_state,
)
from armport.sr_template_core import (
    TemplateContext,
    TemplateInstance,
    TemplateResult,
    emit_identity,
    emit_unsupported_trap,
)


class SrTargetExecutorTests(unittest.TestCase):
    def test_normal_return_materializes_pending_status_like_signal_exit(self):
        from dataclasses import replace

        mask = 0x0800009f
        with tempfile.TemporaryDirectory() as temporary:
            executor = NativeTargetExecutor(build_native_executor(
                Path(temporary) / 'executor.so'))
            # Hardware and the context deliberately disagree. Only the lazy
            # bit transfers ownership to FPSR. Both exits must agree, while
            # eager execution must retain its stored status image.
            for mode in (0, 1):
                for hardware in (0, 1, 0x80, mask):
                    states = tuple(replace(deterministic_selftest_state(i),
                        fpscr=0xb0000000 | ((i & 3) << 22) | ((i >> 2) << 24)
                            | initial) for i in range(16)
                        for initial in (0, 0x10, mask))
                    results = []
                    for terminal in ((), ('brk #1', '.word 0')):
                        body = TemplateResult(lines=(
                            f'movz w11, #{hardware & 0xffff}',
                            f'movk w11, #{hardware >> 16}, lsl #16', 'msr fpsr, x11',
                            f'mov w11, #{mode}', 'str w11, [x15, #12]',
                            *terminal))
                        actual = executor.execute(assemble_template(body), states,
                            guest_pc=0x10001000, guest_instruction_size=4)
                        for state, observed in zip(states, actual):
                            expected = ((state.fpscr & ~mask) | hardware
                                        if mode & 1 else state.fpscr)
                            self.assertEqual(observed.fpscr, expected)
                            self.assertEqual(observed.core[:15], state.core)
                            self.assertEqual(observed.nzcv, state.nzcv)
                            self.assertEqual(observed.vectors, state.vectors)
                        results.append(tuple(item.fpscr for item in actual))
                    self.assertEqual(*results)

    def test_identity_assembly_admits_only_declared_external_calls(self) -> None:
        runtime_call = TemplateResult(lines=("mov w16, wzr", "bl sr_svc"))
        with self.assertRaisesRegex(ToolchainError, "unresolved template relocation"):
            assemble_template(runtime_call)
        identity = assemble_template_identity(
            runtime_call, allowed_external_calls=("sr_svc",),
        )
        call = int.from_bytes(identity.code[4:8], "little")
        self.assertEqual(call & 0xFC00_0000, 0x9400_0000)

        near_misses = (
            TemplateResult(lines=("bl unknown_runtime",)),
            TemplateResult(lines=("bl sr_svc + 4",)),
            TemplateResult(lines=(".word sr_svc",)),
        )
        for result in near_misses:
            with self.subTest(lines=result.lines):
                with self.assertRaisesRegex(
                    ToolchainError, "unresolved template relocation",
                ):
                    assemble_template_identity(
                        result, allowed_external_calls=("sr_svc",),
                    )

    def test_state_schema_rejects_wrong_vector_width(self) -> None:
        with self.assertRaisesRegex(InputError, "256 bytes"):
            SrExecutionState((0,) * 15, 0, 0, 0, 0, b"\0" * 255)

    def test_memory_change_storage_retries_from_pristine_capacity(self) -> None:
        capacities: list[int] = []

        def run(*arguments):
            capacity = arguments[-2]
            capacities.append(capacity)
            return errno.ENOSPC if len(capacities) == 1 else 0

        executor = NativeTargetExecutor.__new__(NativeTargetExecutor)
        executor._run = run
        observations = executor.execute(
            AssembledTemplate(bytes(4), 4),
            (deterministic_selftest_state(0),),
            guest_pc=0x10000000,
            guest_instruction_size=4,
            pages=(SrMappedPage(0x28000000, bytes(4096)),),
        )
        self.assertEqual(capacities, [64, 128])
        self.assertEqual(len(observations), 1)

    def test_identity_and_trap_round_trip_small_batch(self) -> None:
        instance = TemplateInstance(
            "A32", bytes.fromhex("0000a0e1"), None,
            {"isa": "A32", "base_mnemonic": "nop"}, "fixture",
        )
        context = TemplateContext.create(0x1234)
        states = tuple(deterministic_selftest_state(index) for index in range(32))
        with tempfile.TemporaryDirectory() as temporary:
            executor = NativeTargetExecutor(
                build_native_executor(Path(temporary) / "libsr_form_exec.so")
            )
            identity = executor.execute(
                assemble_template(emit_identity(instance, context)),
                states,
                guest_pc=0x10000000,
                guest_instruction_size=4,
            )
            trapped = executor.execute(
                assemble_template(emit_unsupported_trap(instance, context)),
                states,
                guest_pc=0x14000000,
                guest_instruction_size=4,
            )
        self.assertTrue(all(item.core[:15] == state.core for item, state in zip(identity, states)))
        self.assertTrue(all(item.vectors == state.vectors for item, state in zip(identity, states)))
        self.assertTrue(all(item.outcome == 1 for item in identity))
        self.assertTrue(all(item.outcome == 2 and item.instance_id == 0x1234 for item in trapped))
        self.assertEqual(len(identity[0].to_bytes()), SR_OBSERVATION_BYTES)

    def test_memory_delta_is_complete_and_page_is_restored_per_vector(self) -> None:
        instance = TemplateInstance(
            "A32", bytes.fromhex("0000a0e1"), None,
            {"isa": "A32", "base_mnemonic": "str"}, "fixture",
        )
        context = TemplateContext.create(8)
        # The guest address in w0 is translated through x28, then one byte is
        # changed. Both vectors must observe the same initial page.
        result = TemplateResult(
            lines=("add x4, x28, w0, uxtw", "strb w1, [x4]"),
            reads=frozenset({"w0", "w1", "x28"}),
            memory_effects=frozenset({"write"}),
        )
        original = bytes(4096)
        states = []
        for value in (0x5A, 0xA5):
            base = deterministic_selftest_state(value)
            core = list(base.core)
            core[0] = 0x28000000
            core[1] = value
            states.append(SrExecutionState(tuple(core), base.nzcv, base.fpscr, base.q_flag, base.ge_bits, base.vectors))
        with tempfile.TemporaryDirectory() as temporary:
            executor = NativeTargetExecutor(
                build_native_executor(Path(temporary) / "libsr_form_exec.so")
            )
            observations = executor.execute(
                assemble_template(result),
                tuple(states),
                guest_pc=0x10000000,
                guest_instruction_size=4,
                pages=(SrMappedPage(0x28000000, original),),
            )
        self.assertEqual(observations[0].memory_delta, ((0x28000000, 0x5A),))
        self.assertEqual(observations[1].memory_delta, ((0x28000000, 0xA5),))

    def test_direct_control_landing_records_kind_and_guest_target(self) -> None:
        instance = TemplateInstance(
            "A32", bytes.fromhex("000000eb"), None,
            {"isa": "A32", "base_mnemonic": "bl"}, "fixture",
        )
        context = TemplateContext.create(10)
        result = TemplateResult(lines=("bl sr_f_target",), control_kind="call")
        template = assemble_template(
            result,
            landing_pads=(SrLandingPad("sr_f_target", 5, 0x14001234),),
        )
        with tempfile.TemporaryDirectory() as temporary:
            executor = NativeTargetExecutor(
                build_native_executor(Path(temporary) / "libsr_form_exec.so")
            )
            observation = executor.execute(
                template,
                (deterministic_selftest_state(1),),
                guest_pc=0x10000000,
                guest_instruction_size=4,
            )[0]
        self.assertEqual(observation.outcome, 5)
        self.assertEqual(observation.control_target, 0x14001234)
        self.assertEqual(observation.core[15], 0x14001234)
        self.assertEqual(observation.guest_pc, 0x14001234)
        self.assertEqual(observation.signal_number, 0)
        self.assertEqual(observation.fault_guest_address, 0xFFFFFFFF)
        self.assertEqual(observation.trap_code, 0)

    def test_thread_context_is_loaded_from_the_vector(self) -> None:
        instance = TemplateInstance(
            "A32", bytes.fromhex("70 0f 1d ee"), None,
            {"isa": "A32", "base_mnemonic": "mrc"}, "fixture",
        )
        context = TemplateContext.create(11)
        result = TemplateResult(lines=("ldr w0, [x15, #16]",), reads=frozenset({"x15"}), writes=frozenset({"w0"}))
        base = deterministic_selftest_state(3)
        state = SrExecutionState(
            base.core, base.nzcv, base.fpscr, base.q_flag, base.ge_bits,
            base.vectors, tpidruro=0x12345678,
        )
        with tempfile.TemporaryDirectory() as temporary:
            executor = NativeTargetExecutor(
                build_native_executor(Path(temporary) / "libsr_form_exec.so")
            )
            observation = executor.execute(
                assemble_template(result), (state,),
                guest_pc=0x10000000, guest_instruction_size=4,
            )[0]
        self.assertEqual(observation.core[0], 0x12345678)

    def test_fault_reports_guest_address_and_guest_pc(self) -> None:
        result = TemplateResult(
            lines=("ldr w0, [x28]",),
            reads=frozenset({"x28"}),
            writes=frozenset({"w0"}),
            memory_effects=frozenset({"read"}),
        )
        with tempfile.TemporaryDirectory() as temporary:
            executor = NativeTargetExecutor(
                build_native_executor(Path(temporary) / "libsr_form_exec.so")
            )
            observation = executor.execute(
                assemble_template(result),
                (deterministic_selftest_state(4),),
                guest_pc=0x14002000,
                guest_instruction_size=4,
            )[0]
        self.assertEqual(observation.outcome, 3)
        self.assertNotEqual(observation.signal_number, 0)
        self.assertEqual(observation.fault_guest_address, 0)
        self.assertEqual(observation.guest_pc, 0x14002000)


if __name__ == "__main__":
    unittest.main()
