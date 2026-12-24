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
        # Production emits through a registry, which applies the template-core
        # flag cleanups; execute exactly that body.
        emitted = integer_template_registry().emit(instance, context)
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

    def test_a32_constants_with_any_rotation(self) -> None:
        core = [0] * 15
        core[1] = 0x28
        for raw, family, nzcv, result, flags in (
            ("040c81e2", "add", 0xA, 0x428, 0xA),    # add r0, r1, #4, 24
            ("010b81e2", "add", 0xA, 0x428, 0xA),    # add r0, r1, #1, 22: the usual form
            ("8004e0e3", "mvn", 0x0, 0x7FFFFFFF, 0x0),  # mvn r0, #0x80, 8
            ("8004b0e3", "mov", 0x1, 0x80000000, 0xB),  # movs r0, #0x80, 8: carry is bit 31
            ("280f51e3", "cmp", 0x0, 0, 0x8),        # cmp r1, #0x28, 30
        ):
            with self.subTest(raw=raw):
                seen = self._execute(_instance(raw, family), tuple(core), nzcv)
                self.assertEqual((seen.core[0], seen.nzcv), (result, flags))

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

    def test_unconditional_movt_writes_its_guest_home(self) -> None:
        context = TemplateContext.create(0)
        for guest, host in ((0, 'w0'), (8, 'w23'), (12, 'w9'), (13, 'w27'), (14, 'w10')):
            word = 0xe3410234 | guest << 12
            instance = _instance(word.to_bytes(4, 'little').hex(), 'movt')
            result = emit_integer(instance, context)
            self.assertEqual(result.lines, (f'movk {host}, #4660, lsl #16',))
            self.assertTrue(result.reads & result.writes)
            core = [0] * 15
            core[guest] = 0xabcd5678
            self.assertEqual(self._execute(instance, tuple(core), 0xD).core[guest], 0x12345678)

        conditional = _instance('34224103', 'movt')
        result = emit_integer(conditional, context)
        self.assertEqual(result.lines, ('mov w4, w2', 'movk w4, #4660, lsl #16',
                                       'csel w2, w4, w2, eq'))
        core = (0, 0, 0xabcd5678, *([0] * 12))
        self.assertEqual(self._execute(conditional, core, 0).core[2], 0xabcd5678)
        self.assertEqual(self._execute(conditional, core, 4).core[2], 0x12345678)

    def test_bitfield_and_multiply_aliases_execute_before_commit(self) -> None:
        core = [0] * 15
        core[0], core[1] = 0xABCDEF12, 0x55000000
        inserted = self._execute(_instance("1010d7e7", "bfi"), tuple(core), 9)
        self.assertEqual((inserted.core[1], inserted.nzcv), (0x55CDEF12, 9))

        core[0], core[1] = 0xFFFFFFFF, 2
        product = self._execute(_instance("900181e0", "umull"), tuple(core), 9)
        self.assertEqual((product.core[0], product.core[1]), (0xFFFFFFFE, 1))
        self.assertEqual(product.nzcv, 9)

    def test_non_flag_multiplies_carry_no_nzcv_save(self) -> None:
        # Template-core cleanup: UMULL/SMULL/SMULxy bodies never touch host
        # flags, so their save/restore pair is gone and NZCV is preserved.
        core = [0] * 15
        core[0], core[1] = 0xFFFFFFFF, 2
        for encoding, mnemonic in (("900181e0", "umull"), ("9001c1e0", "smull"),
                                   ("810260e1", "smulbb"), ("90018100", "umull")):
            with self.subTest(mnemonic=mnemonic, encoding=encoding):
                lines = integer_template_registry().emit(
                    _instance(encoding, mnemonic), TemplateContext.create(3)).lines
                self.assertFalse(any("nzcv" in line for line in lines), lines)
                for nzcv in (0x0, 0x4, 0xF):
                    self.assertEqual(self._execute(_instance(encoding, mnemonic),
                                                   tuple(core), nzcv).nzcv, nzcv)
        # umulleq commits only when Z is set.
        passed = self._execute(_instance("90018100", "umull"), tuple(core), 0x4)
        failed = self._execute(_instance("90018100", "umull"), tuple(core), 0x0)
        self.assertEqual((passed.core[0], passed.core[1]), (0xFFFFFFFE, 1))
        self.assertEqual((failed.core[0], failed.core[1]), (0xFFFFFFFF, 2))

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

    def test_signed_halfword_accumulate_matches_arm_q_and_flags(self) -> None:
        import unicorn
        from unicorn import arm_const as arm
        values = (0, 1, 0x7FFF, 0x8000, 0xFFFF, 0x7FFF8000, 0x80007FFF, 0x7FFFFFFF,
                  0x80000000, 0xFFFFFFFF, 0x40000000, 0xBFFF0001)
        source = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
        source.mem_map(0x10000000, 4096)
        registers = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
        for name, bits in (("smlabb", 0), ("smlatb", 0x20), ("smlabt", 0x40), ("smlatt", 0x60)):
            # smla<x><y>ne/al r0, r1, r2, r3 (the conditional form skips on Z).
            for condition in (0xE, 0x1):
                word = (condition << 28) | 0x01000080 | bits | (2 << 8) | (3 << 12) | 1
                instance = _instance(word.to_bytes(4, "little").hex(), name)
                for index, (a, b, c) in enumerate(
                        (values[i % 12], values[(i * 5 + 1) % 12], values[(i * 7 + 3) % 12])
                        for i in range(36)):
                    nzcv, q = index % 16, index % 2
                    core = [0] * 15
                    core[1], core[2], core[3] = a, b, c
                    result = self._execute(instance, tuple(core), nzcv, q_flag=q)
                    source.mem_write(0x10000000, word.to_bytes(4, "little"))
                    source.ctl_remove_cache(0x10000000, 0x10000004)
                    source.reg_write(arm.UC_ARM_REG_CPSR, 0x10 | nzcv << 28 | q << 27)
                    for register, value in zip(registers, core):
                        source.reg_write(register, value)
                    source.emu_start(0x10000000, 0x10000004, count=1)
                    cpsr = source.reg_read(arm.UC_ARM_REG_CPSR)
                    self.assertEqual(result.core[0], source.reg_read(arm.UC_ARM_REG_R0),
                                     (name, hex(word), a, b, c))
                    self.assertEqual((result.nzcv, result.q_flag), (cpsr >> 28, cpsr >> 27 & 1))
        lines = emit_integer(_instance("801200e1", "smlabb"), TemplateContext.create(9)).lines
        self.assertFalse(any(line.startswith(("mrs", "msr", "cmp", "cset")) for line in lines))

    def test_thumb_integer_forms_match_arm_execution(self) -> None:
        import unicorn
        from unicorn import arm_const as arm
        cases = (
            ("adr", "T16", "03a0"), ("addw", "T32", "0ff20400"), ("subw", "T32", "aff20b00"),
            ("addw", "T32", "01f6ff70"), ("subw", "T32", "a1f6ff70"),
            ("addw", "T32", "0df2e830"), ("subw", "T32", "adf2640d"),
            ("orn", "T32", "61ea0200"), ("orn", "T32", "71eaf200"), ("orn", "T32", "71ea3200"),
            ("orn", "T32", "71f00040"), ("orn", "T32", "61f00100"),
            ("adc", "T32", "41eb0600"), ("adc", "T32", "51eb0600"), ("adc", "T32", "4bf10000"),
            ("sbc", "T32", "62eb0100"), ("sbc", "T32", "71f10004"),
            ("add", "T32", "11eb0200"), ("add", "T32", "01eb0200"), ("orr", "T32", "51ea0200"),
            ("lsl", "T32", "11fa02f0"), ("lsl", "T32", "01fa02f0"), ("mul", "T32", "01fb02f0"),
            ("bfi", "T32", "61f30b10"), ("bfi", "T32", "61f31f00"), ("bfc", "T32", "6ff30b10"),
            ("rev", "T32", "91fa81f0"), ("rev16", "T32", "91fa91f0"),
            ("revsh", "T32", "91fab1f0"), ("rbit", "T32", "91faa1f0"),
            ("smlabb", "T32", "11fb0230"), ("smlabt", "T32", "11fb1230"),
            ("smlatb", "T32", "11fb2230"), ("smlatt", "T32", "11fb3230"),
            ("smulbb", "T32", "11fb02f0"), ("smulbt", "T32", "11fb12f0"),
            ("smultb", "T32", "11fb22f0"), ("smultt", "T32", "11fb32f0"),
            ("smmul", "T32", "51fb02f0"), ("smmla", "T32", "51fb0230"),
            ("sdiv", "T32", "91fbf2f0"), ("udiv", "T32", "b1fbf2f0"),
            ("sdiv", "A32", "11f210e7"), ("udiv", "A32", "11f230e7"),
        )
        values = (0, 1, 0x7FFF, 0x8000, 0xFFFFFFFF, 0x7FFF8000, 0x80007FFF, 0x7FFFFFFF,
                  0x80000000, 0x12345678, 0x40000000, 0xBFFF0001)
        names = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)] + [
            arm.UC_ARM_REG_SP, arm.UC_ARM_REG_LR]
        for name, isa, encoding in cases:
            thumb = isa != "A32"
            source = unicorn.Uc(unicorn.UC_ARCH_ARM,
                                unicorn.UC_MODE_THUMB if thumb else unicorn.UC_MODE_ARM)
            source.mem_map(0x10000000, 4096)
            # The PC-relative forms round down, so run at both halfword offsets.
            for pc in (0x10000100, 0x10000102) if thumb else (0x10000100,):
                for condition in (None, "eq", "ne") if thumb else (None,):
                    instance = _instance(encoding, name, isa=isa, condition=condition)
                    prefix = b"" if condition is None else (
                        b"\x08\xbf" if condition == "eq" else b"\x18\xbf")
                    code = prefix + instance.encoding
                    start = pc - len(prefix)
                    source.mem_write(start, code)
                    source.ctl_remove_cache(0x10000000, 0x10001000)
                    for index in range(16):
                        core = [0x01010101 * i for i in range(15)]
                        core[1] = values[index % 12]
                        core[2] = values[(index * 5 + 4) % 12]
                        core[3] = values[(index * 7 + 3) % 12]
                        q = index & 1
                        # CPSR first: its mode selects the SP and LR bank.
                        source.reg_write(arm.UC_ARM_REG_CPSR,
                                         0x10 | (0x20 if thumb else 0) | index << 28 | q << 27)
                        for register, value in zip(names, core):
                            source.reg_write(register, value)
                        source.emu_start(start | thumb, pc + len(instance.encoding),
                                         count=2 if prefix else 1)
                        cpsr = source.reg_read(arm.UC_ARM_REG_CPSR)
                        result = self._execute(instance, tuple(core), index, guest_pc=pc, q_flag=q)
                        with self.subTest(name=name, encoding=encoding, pc=pc,
                                          condition=condition, index=index):
                            self.assertEqual(tuple(result.core[:15]),
                                             tuple(source.reg_read(r) for r in names))
                            self.assertEqual((result.nzcv, result.q_flag),
                                             (cpsr >> 28, cpsr >> 27 & 1))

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
