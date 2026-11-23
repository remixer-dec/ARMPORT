from __future__ import annotations

import unittest

from unicorn import UC_ARCH_ARM, UC_MODE_ARM, Uc
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_SP

from armport import sr_verify_fn as fn
from armport.errors import InputError
from tools.sr_function_worker_canary import FUNCTION_PAGE, HEAP, SENTINEL, STACK, batch, exclusive_write_canaries


class SrFunctionExclusiveTests(unittest.TestCase):
    def test_exclusive_store_cache_scope_covers_both_isas_and_all_widths(self):
        sentinel = fn.SrFunctionIntercept(SENTINEL, 1, fn.SR_FUNCTION_INTERCEPT_SENTINEL, SENTINEL)
        # ARMv7 STREX and ARMv8 STLEX, with byte, halfword, word and doubleword operands.
        arm_words = (0xe1830f92, 0xe1c30f92, 0xe1e30f92, 0xe1a40f92,
                     0xe1830e92, 0xe1c30e92, 0xe1e30e92, 0xe1a40e92)
        thumb_words = ("43e80020", "c3e8402f", "c3e8502f", "c4e87023",
                       "c3e8e02f", "c3e8c02f", "c3e8d02f", "c4e8f023")
        for code in (*[word.to_bytes(4, "little") for word in arm_words],
                     *[bytes.fromhex(word) for word in thumb_words]):
            with self.subTest(code=code.hex()):
                self.assertTrue(fn.function_batch_may_store_exclusively(batch(7, code, (sentinel,))))
        # The first halfword alone can end an executable page.
        split = bytes(4094) + bytes.fromhex("c3e8")
        self.assertTrue(fn.function_batch_may_store_exclusively(batch(7, split, (sentinel,))))
        for code in ("9f3f92e11eff2fe1", "001eff2fe1", "00920f83e1"):
            self.assertFalse(fn.function_batch_may_store_exclusively(batch(7, bytes.fromhex(code), (sentinel,))))

    def test_exclusive_canaries_require_repaired_worker_before_cache_lookup(self):
        client = object.__new__(fn.SrFunctionHttpClient)
        client.cache_read_policy = "reuse"
        for name, raw, _ in exclusive_write_canaries():
            for capability in (None, 0, True, "1"):
                with self.subTest(case=name, capability=capability):
                    client.capabilities = {"function_nonfaulting_writes_version": capability}
                    with self.assertRaisesRegex(InputError, "exclusive stores require an updated worker"):
                        client._execute_once(raw, run_label=name)
        legacy = fn.function_result_cache_key("input", "worker")
        self.assertEqual(legacy, fn.function_result_cache_key("input", "worker", exclusive_stores=False))
        self.assertNotEqual(legacy, fn.function_result_cache_key("input", "worker", exclusive_stores=True))

    def test_writable_executable_mappings_require_repaired_worker_even_without_static_strex(self):
        sentinel = fn.SrFunctionIntercept(SENTINEL, 1, fn.SR_FUNCTION_INTERCEPT_SENTINEL, SENTINEL)
        raw = bytearray(batch(7, bytes.fromhex("1eff2fe1"), (sentinel,)))
        header = fn._INPUT_HEADER.unpack_from(raw)
        for offset in range(header[18], header[19], fn.SR_FUNCTION_PAGE_BYTES):
            address, size, flags, content = fn._PAGE.unpack_from(raw, offset)
            if address == FUNCTION_PAGE:
                fn._PAGE.pack_into(raw, offset, address, size, flags | fn.SR_FUNCTION_PAGE_WRITE, content)
        self.assertTrue(fn.function_batch_may_store_exclusively(raw))

    def test_canary_instructions_store_once_per_exclusive_sequence(self):
        for label, raw, _ in exclusive_write_canaries():
            with self.subTest(case=label):
                header = fn._INPUT_HEADER.unpack_from(raw)
                code = next(raw[offset:offset + size]
                            for address, size, _, offset in fn._function_batch_pages(raw, header)
                            if address == FUNCTION_PAGE)
                emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                for address in (FUNCTION_PAGE, HEAP, STACK, SENTINEL):
                    emulator.mem_map(address, 4096)
                emulator.mem_write(FUNCTION_PAGE, code)
                emulator.mem_write(HEAP, b"\x20\x30\x40\x50")
                emulator.reg_write(UC_ARM_REG_SP, STACK + 4080)
                emulator.reg_write(UC_ARM_REG_LR, SENTINEL)
                if label == "strex-thumb":
                    svc = fn._INTERCEPT.unpack_from(raw, header[19] + fn.SR_FUNCTION_INTERCEPT_BYTES)[0]
                    self.assertEqual(code[svc - FUNCTION_PAGE:svc - FUNCTION_PAGE + 2], b"\x00\xdf")
                    emulator.emu_start(FUNCTION_PAGE | 1, svc, count=20)
                    self.assertEqual(emulator.reg_read(UC_ARM_REG_R0), 0)
                    self.assertEqual(bytes(emulator.mem_read(HEAP, 4)), b"\x21\x30\x40\x50")
                    emulator.emu_start((svc + 2) | 1, SENTINEL, count=20)
                    expected = b"\x20\x30\x40\x50"
                else:
                    emulator.emu_start(FUNCTION_PAGE, SENTINEL, count=20)
                    expected = b"\x21\x30\x40\x50"
                    self.assertEqual(bytes(emulator.mem_read(STACK + 4076, 4)), expected)
                self.assertEqual(emulator.reg_read(UC_ARM_REG_R0), 0)
                self.assertEqual(bytes(emulator.mem_read(HEAP, 4)), expected)
