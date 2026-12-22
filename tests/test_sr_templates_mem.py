from __future__ import annotations

import tempfile
import signal
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

from armport.sr_target_exec import (
    NativeTargetExecutor,
    SrExecutionState,
    SrMappedPage,
    assemble_template,
    assemble_template_group,
    build_native_executor,
    deterministic_selftest_state,
)
from armport.sr_instruction_optimizer import optimize_instruction
from armport.sr_range_optimizer import count_instructions
from armport.sr_template_core import TemplateContext, TemplateInstance
from armport.sr_template_lint import lint_template_text
from armport.sr_template_lint import assemble_template_batch
from armport.sr_templates_mem import emit_memory, memory_template_registry, pair_block_transfers, pair_stack_transfers
from armport.sr_templates_fp import emit_fp
from armport.sr_memory_alignment import memory_alignment_guard, structure_memory_alignment


def _instance(encoding: str, mnemonic: str, *, isa: str = "A32",
              condition: str | None = None) -> TemplateInstance:
    return TemplateInstance(
        isa, bytes.fromhex(encoding), condition,
        {"isa": isa, "base_mnemonic": mnemonic}, "fixture.so",
    )


class SrMemoryTemplateTests(unittest.TestCase):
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
        *,
        page: bytes | None = None,
        address: int = 0x0002_0000,
        exclusive_address: int | None = None,
        exclusive_value: int = 0,
        exclusive_width: int = 0,
        exclusive_valid: int = 0,
        tpidruro: int = 0,
        generator=emit_memory,
    ):
        emitted = generator(instance, TemplateContext.create(7, guest_pc=0x10001000))
        self.assertIsNone(emitted.trap_code)
        self.assertFalse(lint_template_text(emitted))
        base = deterministic_selftest_state(1)
        state = SrExecutionState(
            core, 0xA, base.fpscr, base.q_flag, base.ge_bits, base.vectors,
            tpidruro=tpidruro,
            exclusive_address=address if exclusive_address is None else exclusive_address,
            exclusive_value=exclusive_value,
            exclusive_width=exclusive_width,
            exclusive_valid=exclusive_valid,
        )
        pages = () if page is None else (SrMappedPage(address, page, writable=True),)
        return self.executor.execute(
            assemble_template(emitted), (state,), guest_pc=0x10001000,
            guest_instruction_size=len(instance.encoding), pages=pages,
        )[0]

    def test_mandatory_alignment_faults_precede_all_guest_memory_side_effects(self) -> None:
        cases = (("000a92ed", "vldr", emit_fp), ("000a82ed", "vstr", emit_fp),
                 ("000b92ed", "vldr", emit_fp), ("000b82ed", "vstr", emit_fp),
                 ("020ab2ec", "vldmia", emit_fp), ("020aa2ec", "vstmia", emit_fp),
                 ("d000c2e1", "ldrd", emit_memory), ("f000c2e1", "strd", emit_memory),
                 ("0300b2e8", "ldm", emit_memory), ("0300a2e8", "stm", emit_memory),
                 ("9f0f92e1", "ldrex", emit_memory), ("903f82e1", "strex", emit_memory))
        for encoding, mnemonic, generator in cases:
            for offset in (1, 2, 3):
                with self.subTest(mnemonic=mnemonic, offset=offset):
                    core = [0x11223344] * 15
                    core[2] = 0x20000 + offset
                    result = self._execute(_instance(encoding, mnemonic), tuple(core),
                                           page=bytes(4096), generator=generator)
                    self.assertEqual((result.outcome, result.signal_number, result.fault_guest_address),
                                     (3, signal.SIGBUS, core[2]))
                    self.assertEqual(result.core[:15], tuple(core))
                    self.assertEqual(result.nzcv, 0xA)
                    self.assertEqual(result.memory_delta, ())

    def test_single_stack_transfer_preserves_frozen_scalar_form(self):
        for isa, push, pop in (("A32", "04202de5", "04309de4"),
                               ("T32", "4df8042d", "5df8043b")):
            with self.subTest(isa=isa):
                core = [0] * 15
                core[2], core[13] = 0x12345678, 0x20010
                stored = self._execute(_instance(push, "str", isa=isa), tuple(core), page=bytes(4096))
                self.assertEqual(stored.core[13], 0x2000c)
                value = bytes.fromhex("78563412")
                self.assertEqual(stored.memory_delta, tuple((0x2000c+i, b) for i, b in enumerate(value)))
                core[13] = 0x2000c
                loaded = self._execute(_instance(pop, "ldr", isa=isa), tuple(core),
                                       page=bytes(12) + value + bytes(4096-16))
                self.assertEqual((loaded.core[3], loaded.core[13]), (core[2], 0x20010))
        # The multi-register opcode is not a scalar STR in the frozen census.
        context = TemplateContext.create(7, guest_pc=0x10001000)
        self.assertIsNotNone(emit_memory(_instance("0c002de9", "str"), context).trap_code)

    def test_vfp_word_alignment_allows_half_aligned_double_and_conditional_skip(self) -> None:
        core = [0] * 15
        core[2] = 0x20004
        aligned = self._execute(_instance("000b92ed", "vldr"), tuple(core), page=bytes(4096), generator=emit_fp)
        self.assertEqual(aligned.outcome, 1)  # VFP double transfer requires four, not eight.
        core[2] = 0x20001
        skipped = self._execute(_instance("000a920d", "vldr"), tuple(core), page=bytes(4096), generator=emit_fp)
        self.assertEqual(skipped.outcome, 1)  # EQ is false for the initial Z=0.
        thumb = self._execute(_instance("92ed000a", "vldr", isa="T32"), tuple(core), page=bytes(4096), generator=emit_fp)
        self.assertEqual((thumb.signal_number, thumb.fault_guest_address), (signal.SIGBUS, core[2]))

    def test_neon_encoded_hints_require_alignment_and_decode_32_bytes(self) -> None:
        core = [0] * 15
        core[2] = 0x20001
        unhinted = self._execute(_instance("8f0a62f4", "vld1"), tuple(core), page=bytes(4096), generator=emit_fp)
        self.assertEqual(unhinted.outcome, 1)
        core[2] = 0x20008
        hinted = self._execute(_instance("af0a62f4", "vld1"), tuple(core), page=bytes(4096), generator=emit_fp)
        self.assertEqual((hinted.signal_number, hinted.fault_guest_address), (signal.SIGBUS, core[2]))
        self.assertEqual(structure_memory_alignment(bytes.fromhex('bd6222f4'),'A32','vld1'),32)
        context = TemplateContext.create(1)
        self.assertEqual(memory_alignment_guard(1, context), ())
        with self.assertRaises(ValueError):
            memory_alignment_guard(3, context)
        with self.assertRaises(ValueError):
            structure_memory_alignment(bytes.fromhex("bd6222f4"), "A32", "vst1")

    def test_scalar_preindex_load_and_postindex_store_execute(self) -> None:
        address = 0x0002_0000
        contents = bytearray(4096)
        contents[4:8] = (0x78563412).to_bytes(4, "little")
        core = [0] * 15
        core[1] = address
        loaded = self._execute(
            _instance("0400b1e5", "ldr"), tuple(core), page=bytes(contents), address=address
        )
        self.assertEqual((loaded.core[0], loaded.core[1], loaded.nzcv), (0x78563412, address + 4, 0xA))

        core[2], core[3], core[4] = 0x11223344, address + 8, 2
        stored = self._execute(
            _instance("042143e6", "strb"), tuple(core), page=bytes(contents), address=address
        )
        self.assertEqual((stored.core[3], stored.nzcv), (address, 0xA))
        self.assertIn((address + 8, 0x44), stored.memory_delta)

    def test_literal_load_reads_guest_image_and_thumb_aligns_pc(self) -> None:
        guest_pc = 0x10001002
        page_address = 0x10001000
        contents = bytearray(4096)
        contents[8:12] = (0xA1B2C3D4).to_bytes(4, "little")
        instance = _instance("0148", "ldr", isa="T16")
        emitted = emit_memory(instance, TemplateContext.create(8, guest_pc=guest_pc))
        core = tuple([0] * 15)
        base = deterministic_selftest_state(2)
        state = SrExecutionState(core, 3, base.fpscr, 0, 0, base.vectors)
        observed = self.executor.execute(
            assemble_template(emitted), (state,), guest_pc=guest_pc,
            guest_instruction_size=2,
            pages=(SrMappedPage(page_address, bytes(contents)),),
        )[0]
        self.assertEqual((observed.core[0], observed.nzcv), (0xA1B2C3D4, 3))

    def test_literal_load_construction_is_thread_isolated_and_fail_closed(self) -> None:
        affected = _instance("700a9fe5", "ldr")
        context = TemplateContext.create(23690, guest_pc=0x00137848)
        barrier = threading.Barrier(2)

        def emit_many(_: int):
            barrier.wait()
            return tuple(emit_memory(affected, context) for _ in range(250))

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = tuple(pool.map(emit_many, range(2)))
        self.assertTrue(all(
            result.trap_code is None
            for thread_results in results
            for result in thread_results
        ))

        near_miss = _instance("700a9fe5", "str")
        self.assertEqual(
            emit_memory(near_miss, context).trap_code,
            "SR_UNSUPPORTED_INSTANCE",
        )

    def test_double_and_multiple_forms_assemble_with_aliases(self) -> None:
        cases = (
            _instance("d840c6e1", "ldrd"),
            _instance("05402de9", "push"),
            _instance("0a00b7e8", "ldm"),
            _instance("09b5", "push", isa="T16"),
            _instance("09bc", "pop", isa="T16"),
        )
        results = tuple(
            emit_memory(case, TemplateContext.create(index + 20))
            for index, case in enumerate(cases)
        )
        self.assertTrue(all(result.trap_code is None for result in results))
        self.assertTrue(all(not lint_template_text(result) for result in results))
        self.assertEqual(len(assemble_template_group(results)), len(results))

    def test_paired_block_transfers_keep_exact_fault_state(self):
        from armport.sr_qualify import compare_observations
        from tests.test_sr_guest_optimizations import assemble_arm

        cases = (
            ('stmia r12!, {r0-r10}', 'stm', emit_memory, 12, 0),
            ('ldmia r12!, {r0-r10}', 'ldm', emit_memory, 12, 0),
            ('ldmia r3, {r0-r10}', 'ldm', emit_memory, 3, 0),
            ('push {r0-r11,lr}', 'push', emit_memory, 13, 52),
            ('pop {r0-r11,lr}', 'pop', emit_memory, 13, 0),
            ('vpush {d3-d13}', 'vpush', emit_fp, 13, 88),
            ('vpop {d3-d13}', 'vpop', emit_fp, 13, 0),
        )
        data = bytes(range(256)) * 16
        for source, mnemonic, emit, base, bias in cases:
            instance = _instance(assemble_arm([source]).hex(), mnemonic)

            def paired(instance, context):
                result = emit(instance, context)
                lines = pair_block_transfers(result, context.decode(instance), context)
                self.assertTrue(any(line.startswith(('ldp ', 'stp ')) for line in lines))
                return replace(result, lines=lines)

            for address, page, signal_kind, fault in (
                    (0x20004, data, 0, None),
                    (0x20004, None, signal.SIGSEGV, 0x20004),
                    (0x20ff8, data, signal.SIGSEGV, 0x21000),
                    (0x20003, data, signal.SIGBUS, 0x20003)):
                with self.subTest(source=source, address=address, signal=signal_kind):
                    core = [0x11110000 + index for index in range(15)]
                    core[base] = address + bias
                    original = self._execute(instance, tuple(core), page=page, generator=emit)
                    actual = self._execute(instance, tuple(core), page=page, generator=paired)
                    self.assertEqual(compare_observations(original, actual), ())
                    self.assertEqual(actual.signal_number, signal_kind)
                    if fault is not None:
                        self.assertEqual(actual.fault_guest_address, fault)

        context = TemplateContext.create(7, guest_pc=0x10001000)
        for source, mnemonic, emit in (
                ('ldmia r12!, {r0-r8}', 'ldm', emit_memory),
                ('vpush {s0-s15}', 'vpush', emit_fp),
                ('vpop {d0-d8}', 'vpop', emit_fp)):
            instance = _instance(assemble_arm([source]).hex(), mnemonic)
            result = emit(instance, context)
            self.assertEqual(pair_block_transfers(result, context.decode(instance), context), result.lines)

    def test_short_stack_pairing_preserves_scalar_fault_order_and_arm_state(self) -> None:
        import unicorn
        from unicorn import arm_const as arm

        guest_pc, page_address = 0x10001000, 0x20000
        pages = [SrMappedPage(page_address + i * 4096, bytes(range(256)) * 16)
                 for i in range(2)]
        context = TemplateContext.create(guest_pc, guest_pc=guest_pc)
        arm_regs = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
        arm_regs += [arm.UC_ARM_REG_SP, arm.UC_ARM_REG_LR]
        # The two PUSH encodings are the mesh and ground-height canaries.
        for encoding, mnemonic, count in (("f0482de9", "push", 6), ("f04f2de9", "push", 9),
                                          ("f04fbde8", "pop", 9)):
            with self.subTest(encoding=encoding):
                instance = _instance(encoding, mnemonic)
                decoded = context.decode(instance)
                scalar = emit_memory(instance, context)
                paired = replace(scalar, lines=pair_stack_transfers(scalar, decoded, context))
                op = "stp " if mnemonic == "push" else "ldp "
                self.assertEqual(sum(line.startswith(op) for line in paired.lines), count // 2)
                self.assertFalse(lint_template_text(paired))
                before, after = (optimize_instruction(result.lines)[0] for result in (scalar, paired))
                branch = next(i for i, line in enumerate(after) if line.startswith("tbz w11, #12,"))
                fast = after.index(after[branch].split()[-1] + ":")
                self.assertLess(count_instructions((*after[:branch + 1], *after[fast + 1:])),
                                count_instructions(before))
                old = assemble_template(replace(scalar, lines=before))
                new = assemble_template(replace(paired, lines=after))
                for start, mapped in ((page_address + 4, pages), (page_address + 0xffc, pages),
                                      (page_address + 0xffc, pages[:1]), (page_address + 1, pages),
                                      (page_address + 4, [])):
                    state = deterministic_selftest_state(3)
                    regs = list(state.core)
                    regs[13] = start + (4 * count if mnemonic == "push" else 0)
                    state = replace(state, core=tuple(regs))
                    expected, actual = (self.executor.execute(code, [state], guest_pc=guest_pc,
                        guest_instruction_size=4, pages=mapped)[0] for code in (old, new))
                    self.assertEqual(actual, expected)
                    if start & 3 or len(mapped) < 2:
                        self.assertEqual(actual.core[13], regs[13])  # SP writeback is still pending.
                        self.assertEqual(actual.signal_number, signal.SIGBUS if start & 3 else signal.SIGSEGV)
                        continue

                    reference = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
                    reference.mem_map(guest_pc, 4096)
                    reference.mem_write(guest_pc, instance.encoding)
                    reference.reg_write(arm.UC_ARM_REG_CPSR, 0x10 | state.nzcv << 28)
                    for register, value in zip(arm_regs, regs):
                        reference.reg_write(register, value)
                    for page in mapped:
                        reference.mem_map(page.guest_address, 4096)
                        reference.mem_write(page.guest_address, page.contents)
                    reference.emu_start(guest_pc, guest_pc + 4, count=1)
                    self.assertEqual(actual.core[:15], tuple(reference.reg_read(r) for r in arm_regs))
                    self.assertEqual(actual.nzcv, reference.reg_read(arm.UC_ARM_REG_CPSR) >> 28)
                    expected_delta = tuple((page.guest_address + offset, value) for page in mapped
                        for offset, value in enumerate(reference.mem_read(page.guest_address, 4096))
                        if value != page.contents[offset])
                    self.assertEqual(actual.memory_delta, expected_delta)

    def test_short_stack_pairing_leaves_return_and_non_stack_transfers_alone(self) -> None:
        context = TemplateContext.create(7, guest_pc=0x10001000)
        for encoding, mnemonic in (("f08fbde8", "pop"), ("ff03a2e8", "stm"),
                                   ("f0402de9", "push"), ("f0482d09", "push")):
            instance = _instance(encoding, mnemonic)
            scalar = emit_memory(instance, context)
            self.assertEqual(pair_stack_transfers(scalar, context.decode(instance), context), scalar.lines)

    def test_exclusive_success_and_compare_failure(self) -> None:
        address = 0x0002_0000
        contents = bytearray(4096)
        contents[:4] = (7).to_bytes(4, "little")
        core = [0] * 15
        core[1], core[3] = address, 11
        loaded = self._execute(
            _instance("9f0f91e1", "ldrex"), tuple(core),
            page=bytes(contents), address=address,
        )
        self.assertEqual((loaded.core[0], loaded.nzcv), (7, 0xA))

        stored = self._execute(
            _instance("932f81e1", "strex"), tuple(core),
            page=bytes(contents), address=address, exclusive_value=7,
            exclusive_width=4, exclusive_valid=1,
        )
        self.assertEqual((stored.core[2], stored.nzcv), (0, 0xA))
        self.assertEqual(dict(stored.memory_delta).get(address), 11)

        failed = self._execute(
            _instance("932f81e1", "strex"), tuple(core),
            page=bytes(contents), address=address, exclusive_value=8,
            exclusive_width=4, exclusive_valid=1,
        )
        self.assertEqual((failed.core[2], failed.nzcv), (1, 0xA))
        self.assertFalse(failed.memory_delta)

        core[1] = 0x01000000
        unmapped = self._execute(_instance("932f81e1", "strex"), tuple(core))
        self.assertEqual((unmapped.outcome, unmapped.signal_number), (3, 11))
        self.assertEqual(unmapped.fault_guest_address, 0x01000000)

    def test_exclusive_forms_transfer_every_width_in_both_isas(self) -> None:
        address = 0x0002_0000
        contents = bytes(range(0x81, 0x91)) + bytes(4080)
        # r0/r5 <- [r1]; r0 = status, stored values r2/r7, address [r1, #offset]
        loads = (("ldrex", "T32", "51e8020f", 8, 4), ("ldrexb", "T32", "d1e84f0f", 0, 1),
                 ("ldrexh", "T32", "d1e85f0f", 0, 2), ("ldrexd", "T32", "d1e87f05", 0, 8),
                 ("ldrexd", "A32", "9f4fb1e1", 0, 8))
        stores = (("strex", "T32", "41e80220", 8, 4), ("strexb", "T32", "c1e8402f", 0, 1),
                  ("strexh", "T32", "c1e8502f", 0, 2), ("strexd", "T32", "c1e87027", 0, 8),
                  ("strexd", "A32", "920fa1e1", 0, 8))
        core = [0] * 15
        core[1], core[2], core[3], core[7] = address, 0xA1B2C3D4, 0x55667788, 0x11223344
        for name, isa, encoding, offset, width in loads:
            with self.subTest(name=name, isa=isa):
                loaded = self._execute(_instance(encoding, name, isa=isa), tuple(core),
                                       page=contents)
                expected = int.from_bytes(contents[offset:offset + width], "little")
                low, high = (0, 5) if isa == "T32" else (4, 5)
                self.assertEqual(loaded.core[low], expected & 0xFFFFFFFF)
                if width == 8:
                    self.assertEqual(loaded.core[high], expected >> 32)
                self.assertEqual(loaded.nzcv, 0xA)
        for name, isa, encoding, offset, width in stores:
            value = core[2]
            if width == 8:
                value |= core[7 if isa == "T32" else 3] << 32
            stored = (value & (1 << 8 * width) - 1).to_bytes(width, "little")
            observed = int.from_bytes(contents[offset:offset + width], "little")
            for state, status in (((observed, width, 1), 0), ((observed ^ 1, width, 1), 1),
                                  ((observed, width, 0), 1)):
                with self.subTest(name=name, isa=isa, state=state):
                    result = self._execute(
                        _instance(encoding, name, isa=isa), tuple(core), page=contents,
                        exclusive_address=address + offset, exclusive_value=state[0],
                        exclusive_width=state[1], exclusive_valid=state[2])
                    self.assertEqual((result.core[0], result.nzcv), (status, 0xA))
                    self.assertEqual(dict(result.memory_delta), {} if status else {
                        address + offset + index: byte for index, byte in enumerate(stored)
                        if contents[offset + index] != byte})

    def test_conditional_thumb_exclusives_are_skipped(self) -> None:
        core = [0x20000] * 15
        for encoding, name in (("51e8020f", "ldrex"), ("41e80220", "strex")):
            for condition, runs in (("ne", True), ("eq", False)):  # the entry NZCV has Z clear
                instance = _instance(encoding, name, isa="T32", condition=condition)
                result = self._execute(instance, tuple(core), page=bytes(4096))
                self.assertEqual(result.core[0] != core[0], runs, (name, condition))

    def test_store_exclusive_retry_keeps_address_separate_from_status(self) -> None:
        cases = (
            _instance("932f81e1", "strex"),
            _instance("923fa1e1", "strexd"),
            _instance("932fc1e1", "strexb"),
            _instance("932fe1e1", "strexh"),
        )
        for index, case in enumerate(cases):
            with self.subTest(mnemonic=case.form_key["base_mnemonic"]):
                emitted = emit_memory(case, TemplateContext.create(80 + index))
                store = next(line for line in emitted.lines if line.startswith("stlx"))
                self.assertTrue(store.startswith(("stlxr w16", "stlxrb w16", "stlxrh w16")))
                self.assertIn("[x12]", store)
                self.assertTrue(any(line.startswith("cbnz w16,") for line in emitted.lines))
                self.assertFalse(any(line.startswith("stlxr w12") for line in emitted.lines))

        malformed = emit_memory(
            _instance("832f81e1", "strex"), TemplateContext.create(84)
        )
        self.assertEqual(malformed.trap_code, "SR_UNSUPPORTED_INSTANCE")

    def test_barrier_tpidruro_and_svc_lowering(self) -> None:
        cases = (
            _instance("5bf07ff5", "dmb"),
            _instance("704f1dee", "mrc"),
            _instance("230100ef", "svc"),
        )
        results = tuple(
            emit_memory(case, TemplateContext.create(index + 30))
            for index, case in enumerate(cases)
        )
        self.assertTrue(all(result.trap_code is None for result in results))
        self.assertIn("dmb ish", results[0].lines)
        self.assertIn("ldr w4, [x15, #16]", results[1].lines)
        self.assertIn("bl sr_svc", results[2].lines)
        # SVC intentionally retains its runtime helper relocation. The generic
        # construction assembler admits it; direct instruction execution does
        # not pretend that the HLE runtime is already linked.
        assemble_template_batch(results)
        self.assertEqual(len(assemble_template_group(results[:2])), 2)

        core = tuple([0] * 15)
        observed = self._execute(
            _instance("704f1dee", "mrc"), core, tpidruro=0x12345678
        )
        self.assertEqual((observed.core[4], observed.nzcv), (0x12345678, 0xA))

    def test_control_destinations_and_near_misses_fail_closed(self) -> None:
        context = TemplateContext.create(40)
        ldr_pc = emit_memory(_instance("00f091e5", "ldr"), context)
        wrong_family = emit_memory(_instance("0400b1e5", "str"), context)
        wrong_mrc = emit_memory(_instance("700f1fee", "mrc"), context)
        self.assertEqual(ldr_pc.trap_code, "SR_UNSUPPORTED_INSTANCE")
        self.assertEqual(wrong_family.trap_code, "SR_UNSUPPORTED_INSTANCE")
        self.assertEqual(wrong_mrc.trap_code, "SR_UNSUPPORTED_INSTANCE")

    def test_registry_routes_known_and_unknown_families(self) -> None:
        registry = memory_template_registry()
        context = TemplateContext.create(50)
        self.assertIsNone(registry.emit(_instance("0400b1e5", "ldr"), context).trap_code)
        self.assertEqual(
            registry.emit(_instance("0000a0e1", "nop"), context).trap_code,
            "SR_UNSUPPORTED_INSTANCE",
        )


if __name__ == "__main__":
    unittest.main()
