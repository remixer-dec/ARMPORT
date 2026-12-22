"""Check unwind/frame correspondence against independently executed ARM code."""
import tempfile
import unittest
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R4, UC_ARM_REG_LR, UC_ARM_REG_SP

from armport.extract import _recover_ehabi_a32_stack_frame_states
from armport.extract_decode import _decode_reachable
from armport.extract_elf import _load_dependencies
from armport.extract_frames import CompactCoreFrame, compact_core_frame, a32_stack_frame_matches
from armport.extract_isa import _entry_mode_proof
from armport.extract_models import _Symbol
from tests.helpers import write_arm_elf


def raw_words(*words):
    return b''.join(word.to_bytes(4, 'little') for word in words)


class ExtractFrameTests(unittest.TestCase):
    def test_compact_frames_decode_offsets_masks_and_implicit_finish(self):
        cases = (
            (0x80028400, 12, (14,)),
            (0x8008845F, 36, (4, 5, 6, 7, 8, 10, 14)),
            (0x8002A2B0, 12, (4, 5, 6)),
            (0x80B108AB, 0, (3, 4, 5, 6, 7, 14)),
            (0x80A8B0B0, 0, (4, 14)),
            (0x800001A8, 12, (4, 14)),
        )
        for word, local, registers in cases:
            with self.subTest(word=hex(word)):
                self.assertEqual(compact_core_frame(word), CompactCoreFrame(local, registers))

    def test_compact_frames_reject_unsupported_and_malformed_operations(self):
        for word in (0x8102A8B0, 0x8040A8B0, 0x8097A8B0, 0x80C8A8B0,
                     0x808000B0, 0x808200B0, 0x808800B0, 0x80B100B0,
                     0x80B110B0, 0x80A8A8B0, 0x80A800B0, 0x80B0A8B0,
                     0x80B0B0B0, 0x80B0B080):
            with self.subTest(word=hex(word)):
                self.assertIsNone(compact_core_frame(word))

    def test_varied_allocated_frames_execute_and_restore_registers_and_sp(self):
        for entry in (0x1000, 0x1800):
            for registers, local in (((14,), 12), ((4, 14), 36), ((4, 6, 10, 14), 256)):
                with self.subTest(entry=entry, registers=registers, local=local):
                    mask = sum(1 << r for r in registers)
                    immediate = local if local < 256 else 0xC01
                    # Unrelated instructions may precede and interleave frame setup.
                    body = raw_words(0xE3500000, 0xE92D0000 | mask, 0xE1A01000,
                        0xE24DD000 | immediate, 0xE2800007,
                        0xE28DD000 | immediate, 0xE8BD0000 | (mask ^ (1 << 14)) | (1 << 15))
                    frame = CompactCoreFrame(local, registers)
                    self.assertTrue(a32_stack_frame_matches(body, entry, frame, {}))
                    emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                    emulator.mem_map(0x1000, 0x4000)
                    emulator.mem_write(entry, body)
                    emulator.reg_write(UC_ARM_REG_SP, 0x4800)
                    emulator.reg_write(UC_ARM_REG_LR, 0x4000)
                    emulator.reg_write(UC_ARM_REG_R0, 13)
                    emulator.reg_write(UC_ARM_REG_R4, 0x1234)
                    emulator.emu_start(entry, 0x4000, count=100)
                    self.assertEqual(emulator.reg_read(UC_ARM_REG_R0), 20)
                    self.assertEqual(emulator.reg_read(UC_ARM_REG_R4), 0x1234)
                    self.assertEqual(emulator.reg_read(UC_ARM_REG_SP), 0x4800)

    def test_single_lr_save_and_no_lr_leaf_frames(self):
        self.assertTrue(a32_stack_frame_matches(raw_words(
            0xE52DE004, 0xE24DD00C, 0xE2800001, 0xE28DD00C, 0xE49DF004),
            0x1000, CompactCoreFrame(12, (14,)), {}))
        self.assertTrue(a32_stack_frame_matches(raw_words(
            0xE92D0070, 0xE24DD00C, 0xE2800001, 0xE28DD00C, 0xE8BD0070, 0xE12FFF1E),
            0x1000, CompactCoreFrame(12, (4, 5, 6)), {}))

    def test_conditional_paths_calls_and_balanced_known_tail(self):
        frame = CompactCoreFrame(12, (4, 14))
        body = raw_words(0xE92D4010, 0xE24DD00C, 0xE3500000, 0x0A000000,
            0xEB000100, 0xE28DD00C, 0xE8BD4010, 0xEA000000)
        self.assertTrue(a32_stack_frame_matches(body, 0x1000, frame, {0x1024: False}))
        self.assertFalse(a32_stack_frame_matches(body, 0x1000, frame, {0x1024: True}))
        self.assertFalse(a32_stack_frame_matches(body, 0x1000, frame, {}))

    def test_frame_near_misses_fail_closed(self):
        common = [0xE92D4010, 0xE24DD00C, 0xE2800001, 0xE28DD00C, 0xE8BD8010]
        frame = CompactCoreFrame(12, (4, 14))
        cases = []
        for index, replacement in ((0, 0xE92D4030), (1, 0xE24DD008),
                (2, 0xE1A0D000), (2, 0xE12FFF13), (2, 0xE7F000F0),
                (3, 0xE28DD008), (3, 0x128DD00C), (4, 0xE8BD8030)):
            words = common.copy(); words[index] = replacement
            cases.append(raw_words(*words))
        # Branch bypasses allocation; unreachable matching epilogue cannot prove it.
        cases.extend((raw_words(0xEA000002, *common), raw_words(*common[:-1]),
            raw_words(common[0], 0x0A000000, common[1], *common[2:])))
        for body in cases:
            with self.subTest(body=body.hex()):
                self.assertFalse(a32_stack_frame_matches(body, 0x1000, frame, {}))

    def test_recovery_requires_exact_unwind_entry_and_preserves_ordinary_decode(self):
        body = raw_words(0xE52DE004, 0xE24DD00C, 0xE2800001, 0xE28DD00C, 0xE49DF004)
        cs, arm, types = _load_dependencies()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'frame.o'
            write_arm_elf(path, text=body)
            with path.open('rb') as stream:
                elf = types[0](stream)
                for anchor, word, conflicts, expected in (
                    (0, 0x80028400, (), 1), (4, 0x80028400, (), 0),
                    (0, 0x80018400, (), 0), (0, 0x80028400, ('conflict',), 0),
                ):
                    symbol = _Symbol('hidden', 1, 0, len(body), None, False,
                        identity_source='hidden', seed_sources=('arm_exidx',), state_conflicts=conflicts)
                    count = _recover_ehabi_a32_stack_frame_states(elf=elf,
                        candidates={(1, 0): symbol}, ranged=[symbol], compact_unwind_words={(1, anchor): word})
                    self.assertEqual(count, expected)
                    if not expected:
                        self.assertIsNone(symbol.thumb)
                        continue
                    proof = _entry_mode_proof(symbol, [])
                    self.assertEqual(proof['selected_mode'], 'arm')
                    self.assertFalse(proof['decoder_used_to_choose_mode'])
                    decoded = _decode_reachable(elf=elf, symbol=symbol, mappings=[], relocations={},
                        address_relocations={}, address_names={}, capstone=cs, arm_const=arm,
                        executable_sections=[(1, 0, len(body), '.text')], symbol_by_address={})
                    self.assertIsNone(decoded.error)


if __name__ == '__main__':
    unittest.main()
