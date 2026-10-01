from __future__ import annotations

import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from armport.sr_target_exec import (
    NativeTargetExecutor,
    SrExecutionState,
    assemble_template,
    assemble_template_group,
    build_native_executor,
    deterministic_selftest_state,
)
from armport.sr_template_core import TemplateContext, TemplateInstance
from armport.sr_template_lint import assemble_template_batch, lint_template_text
from armport.sr_templates_int import _decoder, emit_integer, integer_template_registry


def _instance(
    encoding: str,
    mnemonic: str,
    *,
    isa: str = "A32",
    condition: str | None = None,
) -> TemplateInstance:
    return TemplateInstance(
        isa,
        bytes.fromhex(encoding),
        condition,
        {"isa": isa, "base_mnemonic": mnemonic},
        "fixture.so",
    )


class SrIntegerTemplateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._temporary = tempfile.TemporaryDirectory()
        cls.executor = NativeTargetExecutor(
            build_native_executor(Path(cls._temporary.name) / "sr_exec.so")
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._temporary.cleanup()

    def _execute(
        self,
        instance: TemplateInstance,
        core: tuple[int, ...],
        nzcv: int,
        *,
        guest_pc: int = 0x10000000,
        q_flag: int = 0,
    ):
        context = TemplateContext.create(7, guest_pc=guest_pc)
        emitted = emit_integer(instance, context)
        self.assertIsNone(emitted.trap_code)
        base = deterministic_selftest_state(1)
        state = SrExecutionState(
            core, nzcv, base.fpscr, q_flag, base.ge_bits, base.vectors
        )
        return self.executor.execute(
            assemble_template(emitted),
            (state,),
            guest_pc=guest_pc,
            guest_instruction_size=len(instance.encoding),
        )[0]

    def test_arithmetic_flags_and_nonflag_preservation(self) -> None:
        core = [0] * 15
        core[1], core[2] = 0xFFFFFFFF, 1
        plain = self._execute(_instance("020081e0", "add"), tuple(core), 0xA)
        flagged = self._execute(_instance("020091e0", "add"), tuple(core), 0xA)
        self.assertEqual((plain.core[0], plain.nzcv), (0, 0xA))
        self.assertEqual((flagged.core[0], flagged.nzcv), (0, 0x6))

    def test_a32_carry_operations_take_flag_write_from_encoded_s_bit(self) -> None:
        # Capstone 5 marks non-S ADC as update_flags=True because ADC consumes C.
        # The architectural S bit, not decoder metadata, controls the write.
        core = [0] * 15
        cases = (
            ("0000a0e2", "0000b0e2", "adc", 1, 0x0),
            ("0000c0e2", "0000d0e2", "sbc", 0, 0x6),
        )
        for plain_encoding, flagged_encoding, mnemonic, value, flags in cases:
            with self.subTest(mnemonic=mnemonic):
                plain = self._execute(
                    _instance(plain_encoding, mnemonic), tuple(core), 0xB
                )
                flagged = self._execute(
                    _instance(flagged_encoding, mnemonic), tuple(core), 0xB
                )
                self.assertEqual((plain.core[0], plain.nzcv), (value, 0xB))
                self.assertEqual((flagged.core[0], flagged.nzcv), (value, flags))

    def test_a32_flag_rule_rejects_non_word_near_miss(self) -> None:
        emitted = emit_integer(
            _instance("0000a0", "adc"), TemplateContext.create(8)
        )
        self.assertEqual(emitted.trap_code, "SR_UNSUPPORTED_INSTANCE")

    def test_capstone_decoders_are_cached_per_thread(self) -> None:
        barrier = threading.Barrier(2)

        def decoders_for_thread(_: int):
            arm = _decoder(False)
            thumb = _decoder(True)
            barrier.wait()
            return arm, _decoder(False), thumb, _decoder(True)

        with ThreadPoolExecutor(max_workers=2) as pool:
            first, second = pool.map(decoders_for_thread, range(2))
        self.assertIs(first[0], first[1])
        self.assertIs(first[2], first[3])
        self.assertIs(second[0], second[1])
        self.assertIs(second[2], second[3])
        self.assertIsNot(first[0], second[0])
        self.assertIsNot(first[2], second[2])

    def test_logical_s_rebuilds_nzc_and_preserves_v(self) -> None:
        core = [0] * 15
        core[1], core[2] = 0x80000001, 0xFFFFFFFF
        observation = self._execute(
            _instance("020011e0", "and"), tuple(core), 0x3
        )
        self.assertEqual(observation.core[0], 0x80000001)
        self.assertEqual(observation.nzcv, 0xB)

    def test_predication_commits_only_when_condition_passes(self) -> None:
        core = [0] * 15
        core[0], core[1] = 7, 9
        instruction = _instance("01008100", "add")  # addeq r0, r1, r1
        passed = self._execute(instruction, tuple(core), 0x4)
        failed = self._execute(instruction, tuple(core), 0x0)
        self.assertEqual((passed.core[0], passed.nzcv), (18, 0x4))
        self.assertEqual((failed.core[0], failed.nzcv), (7, 0x0))

    def test_pc_source_is_folded_by_isa(self) -> None:
        core = tuple([0] * 15)
        arm = self._execute(
            _instance("0f00a0e1", "mov"), core, 5, guest_pc=0x10001000
        )
        self.assertEqual((arm.core[0], arm.nzcv), (0x10001008, 5))

    def test_register_shift_edges_use_low_byte_arm_rules(self) -> None:
        # add r0, r1, r2, lsl r3
        instruction = _instance("120381e0", "add")
        expected = {0: 3, 1: 5, 31: 1, 32: 1, 33: 1, 255: 1}
        for amount, value in expected.items():
            with self.subTest(amount=amount):
                core = [0] * 15
                core[1], core[2], core[3] = 1, 2, amount
                observation = self._execute(instruction, tuple(core), 0xD)
                self.assertEqual(observation.core[0], value)
                self.assertEqual(observation.nzcv, 0xD)

    def test_movw_bitfield_extend_and_multiply_families_assemble(self) -> None:
        cases = (
            _instance("00000043", "movw"),
            _instance("001040e3", "movt"),
            _instance("5001e0e7", "ubfx"),
            _instance("1010d7e7", "bfi"),
            _instance("7000efe6", "uxtb"),
            _instance("b00fbfe6", "rev16"),
            _instance("901220e0", "mla"),
            _instance("900181e0", "umull"),
            _instance("10f150e7", "smmul"),
        )
        results = tuple(
            emit_integer(case, TemplateContext.create(index + 20))
            for index, case in enumerate(cases)
        )
        self.assertTrue(all(result.trap_code is None for result in results))
        self.assertTrue(all(not lint_template_text(result) for result in results))
        assemble_template_batch(results)
        grouped = assemble_template_group(results)
        separate = tuple(assemble_template(result) for result in results)
        self.assertEqual(grouped, separate)

    def test_bitfield_and_multiply_aliases_execute_before_commit(self) -> None:
        core = [0] * 15
        core[0], core[1] = 0xABCDEF12, 0x55000000
        inserted = self._execute(_instance("1010d7e7", "bfi"), tuple(core), 9)
        self.assertEqual((inserted.core[1], inserted.nzcv), (0x55CDEF12, 9))

        core[0], core[1] = 0xFFFFFFFF, 2
        product = self._execute(_instance("900181e0", "umull"), tuple(core), 9)
        self.assertEqual((product.core[0], product.core[1]), (0xFFFFFFFE, 1))
        self.assertEqual(product.nzcv, 9)

    def test_smlabb_sets_sticky_q_without_changing_nzcv(self) -> None:
        # smlabb r0, r0, r2, r1
        core = [0] * 15
        core[0], core[1], core[2] = 0x7FFF, 0x7FFFFFFF, 0x7FFF
        overflow = self._execute(
            _instance("801200e1", "smlabb"), tuple(core), 0xA
        )
        sticky = self._execute(
            _instance("801200e1", "smlabb"), tuple(core), 0xA, q_flag=1
        )
        self.assertEqual(overflow.core[0], 0xBFFF0000)
        self.assertEqual((overflow.nzcv, overflow.q_flag), (0xA, 1))
        self.assertEqual(sticky.q_flag, 1)

    def test_pc_destination_and_mismatched_family_fail_closed(self) -> None:
        pc_destination = emit_integer(
            _instance("00f081e0", "add"), TemplateContext.create(40)
        )
        mismatched = emit_integer(
            _instance("020081e0", "sub"), TemplateContext.create(41)
        )
        self.assertEqual(pc_destination.trap_code, "SR_UNSUPPORTED_INSTANCE")
        self.assertEqual(mismatched.trap_code, "SR_UNSUPPORTED_INSTANCE")

    def test_registry_routes_known_family_and_traps_unknown(self) -> None:
        registry = integer_template_registry()
        context = TemplateContext.create(50)
        emitted = registry.emit(_instance("020081e0", "add"), context)
        trapped = registry.emit(_instance("0000a0e1", "nop"), context)
        self.assertIsNone(emitted.trap_code)
        self.assertEqual(trapped.trap_code, "SR_UNSUPPORTED_INSTANCE")


if __name__ == "__main__":
    unittest.main()
