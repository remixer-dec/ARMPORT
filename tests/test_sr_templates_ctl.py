from __future__ import annotations

import sys
import signal
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from armport.errors import InputError
from armport.sr_device_oracle import (
    SR_LANDING_ISA_DUAL,
    SR_VECTOR_ISA_A32,
    SrOracleInstance,
    SrOracleLanding,
    encode_oracle_batch,
    SrOraclePage,
)
from armport.sr_qualify import SrQualificationCase
from armport.sr_qualify_ctl import (
    DATA_PAGES,
    LANDING_PAGE,
    control_data_page,
    control_host_pages,
)
from armport.sr_target_exec import (
    NativeTargetExecutor,
    SrMappedPage,
    assemble_template_group,
    build_native_executor,
    assemble_template,
    deterministic_selftest_state,
)
from armport.sr_template_core import TemplateContext, TemplateInstance
from armport.sr_templates_ctl import (
    ControlUnsupported,
    bind_control,
    control_harness_registry,
    control_template,
    control_template_hash,
    harness_binding,
    SR_GUEST_UNDEFINED_BRK,
)
from armport.sr_function import product_registry
from armport.sr_vectors import (
    SR_CONTROL_LANDING_BASE,
    NativeVectorGenerator,
    SrControlVectorProfile,
    SrMemoryVectorProfile,
    SrVectorInstance,
    build_native_vector_generator,
)

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sr_control_spec import expected  # noqa: E402


def _instance(isa: str, hex_bytes: str, family: str) -> TemplateInstance:
    return TemplateInstance(isa, bytes.fromhex(hex_bytes), None, {"base_mnemonic": family})


def _template(isa: str, hex_bytes: str, family: str, pc: int = 0x0001_2000):
    return control_template(_instance(isa, hex_bytes, family), TemplateContext.create(1, guest_pc=pc))


class ValuePartTests(unittest.TestCase):
    def test_immediate_call_sets_exact_link_and_static_target(self) -> None:
        template = _template("A32", "100000eb", "bl")  # bl +0x48
        self.assertEqual(template.kind, "direct_call")
        self.assertEqual(template.static_target, 0x0001_2048)
        self.assertEqual(template.value, ("movz w10, #0x2004", "movk w10, #0x1, lsl #16"))

    def test_interworking_targets_carry_the_thumb_bit(self) -> None:
        arm_to_thumb = _template("A32", "100000fb", "blx")  # H=1
        self.assertEqual(arm_to_thumb.static_target, 0x0001_204B)
        thumb_to_arm = _template("T32", "00f010e8", "blx", pc=0x0001_2002)
        self.assertEqual(thumb_to_arm.static_target, 0x0001_2024)
        self.assertEqual(thumb_to_arm.return_address, 0x0001_2007)

    def test_register_call_copies_target_before_link(self) -> None:
        template = _template("A32", "3eff2fe1", "blx")  # blx lr
        self.assertEqual(template.value[0], "mov w16, w10")
        self.assertTrue(template.value[1].startswith("movz w10"))

    def test_thumb_alu_branch_write_forces_thumb(self) -> None:
        template = _template("T16", "9f46", "mov")  # mov pc, r3
        self.assertEqual(template.value, ("mov w16, w3", "orr w16, w16, #1"))

    def test_arm_alu_write_is_bx_write(self) -> None:
        template = _template("A32", "00f18f90", "add")  # addls pc, pc, r0, lsl #2
        self.assertEqual(template.condition, "ls")
        self.assertEqual(template.value[-1], "add w16, w16, w0, lsl #2")
        self.assertNotIn("orr w16, w16, #1", template.value)

    def test_pop_and_post_indexed_pc_loads(self) -> None:
        pop = _template("A32", "1080bde8", "pop")  # pop {r4, pc}
        self.assertEqual(pop.value[0], "add x12, x28, w27, uxtw")
        self.assertEqual(pop.value[-3:], ("ldr w19, [x12]", "ldr w16, [x12, #4]", "add w27, w27, #8"))
        self.assertIn("and x17, x12, #3", pop.value)
        self.assertIn(".word 0x00012000", pop.value)
        post = _template("A32", "08f09de4", "ldr")  # ldr pc, [sp], #8
        self.assertEqual(post.value, (
            "add x12, x28, w27, uxtw",
            "and x17, x12, #3",
            "cbz x17, .Lsr_alignment_ok_00000001_00012000",
            "brk #32800", ".word 0x00012000",
            ".Lsr_alignment_ok_00000001_00012000:",
            "ldr w16, [x12]", "add w8, w27, #8", "mov w27, w8",
        ))

    def test_pc_relative_slot_jump_adds_the_offset_register(self) -> None:
        jump = _template("A32", "0cf09fe7", "ldr")  # ldr pc, [pc, ip]
        self.assertEqual(jump.kind, "indirect")
        self.assertIn("add w8, w8, w9", jump.value)
        self.assertEqual(jump.value[-1], "ldr w16, [x12]")
        for encoding in ("0cf01fe7", "0cf19fe7"):  # subtracted, shifted
            with self.assertRaises(ControlUnsupported):
                _template("A32", encoding, "ldr")

    def test_branch_to_next_is_elided(self) -> None:
        template = _template("A32", "ffffffea", "b")
        self.assertTrue(template.elided)
        result, pads = harness_binding(template, 3)
        self.assertEqual((result.lines, pads), (("nop",), ()))

    def test_flag_setting_pc_write_is_rejected(self) -> None:
        with self.assertRaises(ControlUnsupported):
            _template("A32", "0ef0b0e1", "movs")  # movs pc, lr


class BindingTests(unittest.TestCase):
    def test_absent_coprocessors_and_udf_emit_architectural_faults(self) -> None:
        registry = product_registry()
        # Register, double-register, data-processing, memory (including
        # writeback/long), and unconditional-space forms; both CP0 and CP1.
        shapes = (
            ("A32", "0201f0ec", "ldcl"),
            ("A32", "020020ed", "stc"),
            ("A32", "100010ee", "mrc"),
            ("A32", "100100ee", "mcr"),
            ("A32", "000000ee", "cdp"),
            ("A32", "000041ec", "mcrr"),
            ("A32", "000051ec", "mrrc"),
            ("A32", "0201f0fc", "ldc2l"),
            ("A32", "100010fe", "mrc2"),
            ("A32", "f000f0e7", "udf"),
            ("T16", "00de", "udf"),
        )
        for isa, raw, family in shapes:
            with self.subTest(isa=isa, raw=raw, family=family):
                result = registry.emit(_instance(isa, raw, family),
                                       TemplateContext.create(1, guest_pc=0x14001000))
                self.assertEqual(result.lines, (f"brk #{SR_GUEST_UNDEFINED_BRK}",
                                                ".word 0x14001000"))
                self.assertIsNone(result.trap_code)

    def test_spin_wait_hints_emit_host_hints(self) -> None:
        registry = product_registry()
        context = TemplateContext.create(1, guest_pc=0x1141A740)
        for raw, family, lines in (
            ("04f020e3", "sev", ("sev",)),
            ("01f020e3", "yield", ("yield",)),
            ("02f02003", "wfe", ("b.ne .Lsr_cond_skip_00000001", "wfe",
                                 ".Lsr_cond_skip_00000001:")),  # wfeeq
        ):
            with self.subTest(family=family):
                result = registry.emit(_instance("A32", raw, family), context)
                self.assertIsNone(result.trap_code)
                self.assertEqual(result.lines, lines)
        wfi = registry.emit(_instance("A32", "03f020e3", "wfi"), context)
        self.assertIsNotNone(wfi.trap_code)

    def test_armv6_barriers(self) -> None:
        for raw, line in (("ba3f07ee", "dmb sy"), ("9a3f07ee", "dsb sy"), ("953f07ee", "isb sy"),
                          ("153f07ee", None),    # instruction cache maintenance is privileged
                          ("bafa07ee", None)):  # PC as the operand
            with self.subTest(raw=raw):
                result = product_registry().emit(_instance("A32", raw, "mcr"),
                                                 TemplateContext.create(1, guest_pc=0x10002000))
                self.assertEqual(result.lines[0] if result.trap_code is None else None, line)

    def test_it_blocks_of_every_length_emit_a_nop(self) -> None:
        for raw in ("08bf", "04bf", "02bf", "01bf", "ccbf", "19bf", "e8bf"):
            with self.subTest(raw=raw):
                result = product_registry().emit(_instance("T16", raw, "it"),
                                                 TemplateContext.create(1, guest_pc=0x10002000))
                self.assertIsNone(result.trap_code)
                self.assertEqual(result.lines, ("nop",))

    def test_other_coprocessors_and_mismatched_forms_fail_closed(self) -> None:
        registry = product_registry()
        for raw, family in (("10021fee", "mrc"), ("0202f0ec", "ldcl"),
                            ("0000a0e1", "mrc"), ("0201f0ec", "stc"),
                            ("0201f00c", "ldcl"), ("0201f01c", "ldcl"),
                            ("1000100e", "mrc"), ("f000f007", "udf"),
                            ("00004fec", "mcrr"), ("000050ec", "mrrc"),
                            ("0201ffed", "ldcl")):
            with self.subTest(raw=raw, family=family):
                result = registry.emit(_instance("A32", raw, family),
                                       TemplateContext.create(1, guest_pc=0x14001000))
                self.assertIsNotNone(result.trap_code)
        tls = registry.emit(_instance("A32", "700f1dee", "mrc"),
                            TemplateContext.create(1, guest_pc=0x14001000))
        self.assertIsNone(tls.trap_code)
        self.assertNotIn(f"brk #{SR_GUEST_UNDEFINED_BRK}", tls.lines)
        thumb_it = TemplateInstance("T16", bytes.fromhex("00de"), "ne", {"base_mnemonic":"udf"})
        self.assertIsNotNone(registry.emit(thumb_it, TemplateContext.create(1)).trap_code)

    def test_conditional_direct_branch_is_one_host_branch(self) -> None:
        template = _template("A32", "0000000a", "b")  # beq
        result = bind_control(template, ("b .Lg_target",), skip_label=".Lskip")
        self.assertEqual(result.lines, ("b.eq .Lg_target",))

    def test_long_conditional_direct_branch_uses_inverted_skip(self) -> None:
        template = _template("A32", "0000000a", "b")  # beq
        result = bind_control(
            template, ("b .Lg_target",), skip_label=".Lskip", long_form=True,
        )
        self.assertEqual(result.lines, ("b.ne .Lskip", "b .Lg_target", ".Lskip:"))

    def test_conditional_value_part_is_skip_wrapped(self) -> None:
        template = _template("A32", "1080bd18", "pop")  # popne {r4, pc}
        result = bind_control(template, ("b sr_dispatch_jump",), skip_label=".Lskip")
        self.assertEqual(result.lines[0], "b.eq .Lskip")
        self.assertEqual(result.lines[-2:], ("b sr_dispatch_jump", ".Lskip:"))

    def test_hash_is_independent_of_instance_identity(self) -> None:
        first = _template("A32", "1080bd18", "pop")
        self.assertEqual(control_template_hash(first), control_template_hash(first))
        harness_a = harness_binding(first, 1)[0].lines
        harness_b = harness_binding(first, 2)[0].lines
        self.assertNotEqual(harness_a, harness_b)

    def test_registry_routes_pc_destination_integer_forms(self) -> None:
        registry = control_harness_registry()
        instance = _instance("A32", "01f080e0", "add")  # add pc, r0, r1
        result = registry.emit(instance, TemplateContext.create(4, guest_pc=0x0001_2000))
        self.assertEqual(result.control_kind, "dispatch")
        self.assertIn("add w16, w0, w1", result.lines)


class NativeHarnessTests(unittest.TestCase):
    """Run harness bytes natively and compare with the independent spec."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory()
        root = Path(cls.temporary.name)
        cls.vectors = NativeVectorGenerator(build_native_vector_generator(root / "v.so"))
        cls.executor = NativeTargetExecutor(build_native_executor(root / "e.so"))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def test_undefined_fault_preserves_state_without_memory_or_writeback(self) -> None:
        registry = product_registry()
        pc = 0x14001000
        # LDCL with writeback: base is deliberately unmapped, but the absent
        # coprocessor faults without touching it, independently of NZCV.
        for raw, family in (("0201f0ec", "ldcl"), ("100010ee", "mrc")):
            code = assemble_template(registry.emit(_instance("A32", raw, family),
                                      TemplateContext.create(1, guest_pc=pc)))
            states = tuple(replace(deterministic_selftest_state(0), nzcv=nzcv)
                           for nzcv in (0, 4))
            results = self.executor.execute(code, states, guest_pc=pc, guest_instruction_size=4)
            self.assertEqual((results[0].outcome, results[1].outcome), (3, 3))
            self.assertEqual((results[1].signal_number, results[1].fault_guest_address,
                              results[1].guest_pc), (signal.SIGILL, pc, pc))
            for state, observed in zip(states, results):
                self.assertEqual(observed.core[:15], state.core)
                self.assertEqual(observed.nzcv, state.nzcv)
                self.assertEqual(observed.fpscr, state.fpscr)
                self.assertEqual(observed.vectors, state.vectors)
                self.assertEqual(observed.memory_delta, ())

    def _check(self, isa: str, hex_bytes: str, family: str, *, pc: int = 0x0001_2000,
               memory_profile=None, control_profile=None) -> set[int]:
        instance = _instance(isa, hex_bytes, family)
        context = TemplateContext.create(9, guest_pc=pc)
        result, pads = harness_binding(control_template(instance, context), 9)
        assembled = assemble_template_group((result,), landing_pads=(pads,))[0]
        case = SrQualificationCase(
            9, pc, 0xA8, 96, instance, instance.form_key, 1, 0,
            memory_vector_profile=memory_profile, control_vector_profile=control_profile,
        )
        pages = tuple(SrOraclePage(address, control_data_page(address), 3) for address in DATA_PAGES)
        code = SrOraclePage(pc & ~0xFFF, bytes(4096), 7)
        host_pages = control_host_pages(case, (code, *pages))
        memory = {
            page.guest_address + offset: value
            for page in host_pages for offset, value in enumerate(page.contents)
        }
        isa_code = {"A32": 1, "T16": 2, "T32": 3}[isa]
        states = self.vectors.generate(
            SrVectorInstance(isa_code, instance.encoding), case.vector_seed, 0, case.vector_count,
            memory_profile=memory_profile, control_profile=control_profile,
        )
        observations = self.executor.execute(
            assembled, states, guest_pc=pc, guest_instruction_size=len(instance.encoding),
            pages=host_pages,
        )
        outcomes = set()
        for state, observation in zip(states, observations):
            reference = expected(case, state, memory)
            outcomes.add(reference["outcome"])
            self.assertEqual(observation.outcome, reference["outcome"])
            if reference["outcome"] == 3:
                self.assertEqual(observation.fault_guest_address, reference["fault"])
            else:
                self.assertEqual(observation.core, reference["core"])
                self.assertEqual(observation.control_target, reference["control_target"])
            self.assertEqual(observation.nzcv, state.nzcv)
        return outcomes

    def test_conditional_immediate_branch(self) -> None:
        self.assertEqual(self._check("A32", "0400001a", "b"), {1, 4})  # bne

    def test_thumb_call_to_arm(self) -> None:
        self.assertEqual(self._check("T32", "00f010e8", "blx", pc=0x0001_2002), {4})

    def test_register_branch_on_landing_slots(self) -> None:
        profile = SrControlVectorProfile("register_target", 14)
        self.assertEqual(self._check("A32", "1eff2f11", "bx", control_profile=profile), {1, 4})

    def test_table_index_branch(self) -> None:
        profile = SrControlVectorProfile("table_index", 3, isa_policy="arm")
        self.assertEqual(self._check("A32", "03f18f90", "add", control_profile=profile), {1, 4})

    def test_thumb_table_branches_preserve_flags_and_use_exact_table_addresses(self) -> None:
        pc = 0x00012002
        state = deterministic_selftest_state(0)
        for family, encoding, table_base, register, index, width in (
            ("tbb", "dfe802f0", pc + 4, 2, 5, 1),
            ("tbh", "d3e814f0", 0x28000001, 4, 3, 2),
        ):
            with self.subTest(family=family):
                instance = TemplateInstance("T32", bytes.fromhex(encoding), "eq",
                                            {"base_mnemonic": family})
                context = TemplateContext.create(1, guest_pc=pc)
                template, pads = harness_binding(control_template(instance, context), 1)
                assembled = assemble_template_group((template,), landing_pads=(pads,))[0]
                address = table_base + width * index
                table = bytearray(4096)
                offset = address & 4095
                table[offset:offset + width] = (0x92).to_bytes(width, "little")
                core = list(state.core)
                core[3] = table_base
                core[register] = index
                states = (replace(state, core=tuple(core), nzcv=5),
                          replace(state, core=tuple(core), nzcv=1))
                taken, skipped = self.executor.execute(
                    assembled, states, guest_pc=pc, guest_instruction_size=4,
                    pages=(SrMappedPage(address & ~4095, bytes(table)),),
                )
                self.assertEqual((taken.outcome, taken.control_target), (4, (pc + 4 + 0x124) | 1))
                self.assertEqual((skipped.outcome, skipped.control_target), (1, 0))
                self.assertEqual((taken.core[:15], skipped.core[:15]), (tuple(core), tuple(core)))
                self.assertEqual((taken.nzcv, skipped.nzcv), (5, 1))

    def test_pop_pc_loads_landing_values_and_faults(self) -> None:
        profile = SrMemoryVectorProfile(13, minimum_alignment=4)
        self.assertEqual(self._check("A32", "f08fbde8", "pop", memory_profile=profile), {3, 4})
        self.assertEqual(self._check("A32", "08f09de4", "ldr", memory_profile=profile), {3, 4})


class ProfileAndOracleContractTests(unittest.TestCase):
    def test_control_profile_values_are_interworking_safe(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            vectors = NativeVectorGenerator(build_native_vector_generator(Path(temporary) / "v.so"))
            instance = SrVectorInstance(SR_VECTOR_ISA_A32, bytes.fromhex("11ff2fe1"))
            register = vectors.generate(
                instance, 1, 0, 64, control_profile=SrControlVectorProfile("register_target", 1),
            )
            values = {state.core[1] for state in register}
            summed = vectors.generate(
                instance, 1, 0, 128,
                control_profile=SrControlVectorProfile("sum_target", 2, 5),
            )
        self.assertEqual(len(values), 32)
        self.assertTrue(all(value & 3 in {0, 1} for value in values))
        self.assertTrue(all(
            SR_CONTROL_LANDING_BASE <= value & ~1 < SR_CONTROL_LANDING_BASE + 64 for value in values
        ))
        sums = {(state.core[2] + state.core[5]) & 0xFFFFFFFF for state in summed}
        self.assertTrue(all(value & 3 in {0, 1} for value in sums))
        self.assertTrue(all(
            SR_CONTROL_LANDING_BASE <= value & ~1 < SR_CONTROL_LANDING_BASE + 64 for value in sums
        ))

    def test_data_pages_hold_only_landing_values(self) -> None:
        for address in DATA_PAGES:
            page = control_data_page(address)
            words = {int.from_bytes(page[offset:offset + 4], "little") for offset in range(0, 4096, 4)}
            self.assertEqual(len(words), 32)
            self.assertTrue(all(word & ~1 in range(LANDING_PAGE, LANDING_PAGE + 64, 4) for word in words))

    def test_landing_owner_and_dual_alignment(self) -> None:
        landing = SrOracleLanding(0x2BFF_F004, SR_LANDING_ISA_DUAL, 4, 7)
        self.assertEqual(landing.size, 4)
        with self.assertRaisesRegex(InputError, "address"):
            SrOracleLanding(0x2BFF_F002, SR_LANDING_ISA_DUAL, 4)
        batch = encode_oracle_batch(
            (SrOracleInstance(7, 0x0001_2000, SR_VECTOR_ISA_A32, bytes.fromhex("1eff2fe1"), 1, 1,
                              control_profile_kind=4, control_register_a=14, control_isa_policy=2),),
            (SrOraclePage(0x2BFF_F000, bytes(4096), 5),),
            landings=(landing,),
        )
        instance = batch[64:104]
        self.assertEqual((instance[22], instance[23]), (4, 14))
        self.assertEqual(int.from_bytes(instance[36:40], "little"), 0xFF | (2 << 8))
        landing_record = batch[64 + 40 + 16:64 + 40 + 32]
        self.assertEqual(int.from_bytes(landing_record[12:16], "little"), 7)

    def test_memory_and_control_profiles_are_exclusive(self) -> None:
        with self.assertRaisesRegex(InputError, "exclusive"):
            SrOracleInstance(1, 0x0001_2000, SR_VECTOR_ISA_A32, bytes.fromhex("1eff2fe1"), 1, 1,
                             memory_profile_kind=1, memory_base_register=1,
                             control_profile_kind=4, control_register_a=14)


if __name__ == "__main__":
    unittest.main()
