from __future__ import annotations

import tempfile
import unittest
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
from armport.sr_template_core import TemplateContext, TemplateInstance
from armport.sr_template_lint import lint_template_text
from armport.sr_template_lint import assemble_template_batch
from armport.sr_templates_mem import emit_memory, memory_template_registry


def _instance(encoding: str, mnemonic: str, *, isa: str = "A32") -> TemplateInstance:
    return TemplateInstance(
        isa, bytes.fromhex(encoding), None,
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
        exclusive_value: int = 0,
        exclusive_width: int = 0,
        exclusive_valid: int = 0,
        tpidruro: int = 0,
    ):
        emitted = emit_memory(instance, TemplateContext.create(7, guest_pc=0x10001000))
        self.assertIsNone(emitted.trap_code)
        self.assertFalse(lint_template_text(emitted))
        base = deterministic_selftest_state(1)
        state = SrExecutionState(
            core, 0xA, base.fpscr, base.q_flag, base.ge_bits, base.vectors,
            tpidruro=tpidruro,
            exclusive_address=address,
            exclusive_value=exclusive_value,
            exclusive_width=exclusive_width,
            exclusive_valid=exclusive_valid,
        )
        pages = () if page is None else (SrMappedPage(address, page, writable=True),)
        return self.executor.execute(
            assemble_template(emitted), (state,), guest_pc=0x10001000,
            guest_instruction_size=len(instance.encoding), pages=pages,
        )[0]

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
