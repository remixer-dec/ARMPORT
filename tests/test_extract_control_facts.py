import tempfile
import unittest
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP

from armport.extract_decode import _decode_reachable
from armport.extract_elf import _load_dependencies
from armport.extract_control_facts import a32_control_facts
from armport.extract_models import _RelocationEvidence, _Symbol
from armport.extract_frames import CompactCoreFrame, a32_stack_frame_matches
from armport.extract_unwind_frames import compact_unwind_layout, a32_unwind_layout_matches
from tests.helpers import write_arm_elf


def call_fixture(start=0x1000, slot=0x8000, base=4, index=3):
    words = [0xE92D4000 | (1 << base), 0xE59F001C | (base << 12),
        0xE08F0000 | (base << 12) | base, 0xE3500000, 0x0A000001,
        0xE2800001, 0xE8BD8000 | (1 << base), 0xE59F0008 | (index << 12),
        0xE1A0E00F, 0xE790F000 | (base << 16) | index,
        (slot - 32 - start - 16) & 0xFFFFFFFF, 32]
    return b''.join(word.to_bytes(4, 'little') for word in words)


def import_relocation(slot, symbol='__stack_chk_fail'):
    return _RelocationEvidence(slot, 21, 'R_ARM_GLOB_DAT', symbol, 0, 'STT_FUNC',
        None, 2, '.got', 0)


class ExtractControlFactTests(unittest.TestCase):
    def test_stack_spill_survives_only_an_exact_disjoint_libc_write(self):
        def fixture(register=4):
            return [0xE92D4000 | (1 << register), 0xE24DD010,
                0xE59F0024 | (register << 12), 0xE58D0004 | (register << 12),
                0xE28D0008, 0xE3A01000, 0xE3A02008,
                0xE59F3014, 0xE5933000, 0xE12FFF33,
                0xE59D0004 | (register << 12), 0xE1A0E00F,
                0xE590F000 | (register << 16), 0x8000, 0x9000]
        relocations = {0x8000: import_relocation(0x8000),
            0x9000: import_relocation(0x9000, 'memset')}
        # Independent ARM implementation of memset, including its return value.
        helper = b''.join(x.to_bytes(4, 'little') for x in (
            0xE1A0C000, 0xE3520000, 0x0A000002, 0xE4C01001,
            0xE2522001, 0x1AFFFFFC, 0xE1A0000C, 0xE12FFF1E))
        for start, register in ((0x1000, 4), (0x3000, 7)):
            raw = b''.join(x.to_bytes(4, 'little') for x in fixture(register))
            facts = a32_control_facts(raw, start, relocations)
            self.assertIsNotNone(facts)
            self.assertEqual(facts.imports[start+48]['slot_address'], 0x8000)
            emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            emulator.mem_map(0x1000, 0xC000)
            emulator.mem_write(start, raw)
            emulator.mem_write(0x6000, helper)
            emulator.mem_write(0x8000, (0xA000).to_bytes(4, 'little'))
            emulator.mem_write(0x9000, (0x6000).to_bytes(4, 'little'))
            emulator.reg_write(UC_ARM_REG_SP, 0xC800)
            emulator.emu_start(start, 0xA000, count=100)
            self.assertEqual(emulator.reg_read(UC_ARM_REG_PC), 0xA000)
            self.assertEqual(bytes(emulator.mem_read(0xC800-24+4, 4)), (0x8000).to_bytes(4, 'little'))

        for index, replacement, symbol in ((4, 0xE28D0004, 'memset'),
                (4, 0xE1A00005, 'memset'), (6, 0xE1A02005, 'memset'),
                (3, 0xE5CD4004, 'memset'), (5, 0xE5CD1005, 'memset'),
                (10, 0xE1A04000, 'memset'),
                (4, 0xE28D0008, 'unknown_writer')):
            candidate = fixture()
            candidate[index] = replacement
            other = {**relocations, 0x9000: import_relocation(0x9000, symbol)}
            facts = a32_control_facts(b''.join(x.to_bytes(4, 'little') for x in candidate), 0x1000, other)
            self.assertFalse(facts and 0x1030 in facts.imports, (index, hex(replacement), symbol))

    def test_reallocated_stack_bytes_and_unknown_stores_cannot_supply_call_targets(self):
        for middle in ((0xE1A00000, 0xE1A00000),  # unchanged live spill
                (0xE28DD010, 0xE24DD010),  # deallocate/reallocate
                (0xE8BD2000, 0xE1A00000),  # unsupported POP into SP
                (0xE5851000, 0xE1A00000),  # unknown aliasing word store
                (0xE1CD10B3, 0xE1A00000)):  # halfword overlaps spill at +4
            store = 0xE58D4008 if middle[0] == 0xE8BD2000 else 0xE58D4004
            source = (0xE92D4010, 0xE59F4018, 0xE24DD010, store,
                *middle, 0xE59D4004, 0xE1A0E00F, 0xE594F000, 0x8000)
            body = b''.join(x.to_bytes(4, 'little') for x in source)
            facts = a32_control_facts(body, 0x1000, {0x8000: import_relocation(0x8000)})
            self.assertEqual(bool(facts and facts.imports), middle == (0xE1A00000, 0xE1A00000))

    def test_varied_relocated_call_targets_match_original_arm_execution(self):
        for start, slot, base, index in ((0x1000, 0x8000, 4, 3), (0x3000, 0x9000, 7, 12)):
            with self.subTest(start=start, slot=slot, base=base):
                body = call_fixture(start, slot, base, index)
                facts = a32_control_facts(body, start, {slot: import_relocation(slot)})
                self.assertIsNotNone(facts)
                self.assertEqual(facts.imports[start + 36]['symbol'], '__stack_chk_fail')
                self.assertEqual(facts.imports[start + 36]['slot_address'], slot)
                for argument, stop in ((0, 0xA000), (1, 0xB000)):
                    emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                    emulator.mem_map(0x1000, 0xC000)
                    emulator.mem_write(start, body)
                    emulator.mem_write(slot, (0xA000).to_bytes(4, 'little'))
                    emulator.reg_write(UC_ARM_REG_SP, 0xC800)
                    emulator.reg_write(UC_ARM_REG_LR, 0xB000)
                    emulator.reg_write(UC_ARM_REG_R0, argument)
                    emulator.emu_start(start, stop, count=100)
                    self.assertEqual(emulator.reg_read(UC_ARM_REG_PC), stop)
                    self.assertEqual(emulator.reg_read(UC_ARM_REG_SP), 0xC800 if argument else 0xC7F8)

    def test_unknown_relocation_clobbers_and_link_bypass_do_not_prove_a_call(self):
        body, start, slot = call_fixture(), 0x1000, 0x8000
        for relocations, roots, replacement in (({}, (), None),
                ({slot: import_relocation(slot)}, (start + 36,), None),
                ({slot: import_relocation(slot)}, (), (8, 0xE1A04000)),
                ({slot: import_relocation(slot)}, (), (8, 0x11A04000)),
                ({slot: import_relocation(slot)}, (), (8, 0xE12FFF15))):
            with self.subTest(roots=roots, replacement=replacement):
                raw = bytearray(body)
                if replacement:
                    offset, word = replacement
                    raw[offset:offset + 4] = word.to_bytes(4, 'little')
                facts = a32_control_facts(bytes(raw), start, relocations, roots=roots)
                self.assertFalse(facts and facts.imports)

    def test_all_incoming_paths_must_agree_on_the_call_slot(self):
        # An additional root cannot inherit the GOT base produced at entry.
        start, slot = 0x1000, 0x8000
        facts = a32_control_facts(call_fixture(), start,
            {slot: import_relocation(slot)}, roots=(start + 28,))
        self.assertFalse(facts and facts.imports)

    def test_loaded_import_register_call_and_stack_frame_keep_exact_target_proof(self):
        start, slot = 0x1000, 0x8000
        raw = bytearray(call_fixture())
        raw[32:40] = (0xE7943003).to_bytes(4, 'little') + (0xE12FFF33).to_bytes(4, 'little')
        facts = a32_control_facts(bytes(raw), start, {slot: import_relocation(slot)})
        self.assertIsNotNone(facts)
        self.assertEqual(facts.imports[start+36]['slot_address'], slot)
        self.assertEqual(facts.noreturn_calls, frozenset((start+36,)))
        emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        emulator.mem_map(0x1000, 0xC000)
        emulator.mem_write(start, bytes(raw))
        emulator.mem_write(slot, (0xA000).to_bytes(4, 'little'))
        emulator.reg_write(UC_ARM_REG_SP, 0xC800)
        emulator.reg_write(UC_ARM_REG_R0, 0)
        emulator.emu_start(start, 0xA000, count=100)
        self.assertEqual(emulator.reg_read(UC_ARM_REG_PC), 0xA000)
        self.assertTrue(a32_stack_frame_matches(bytes(raw), start, CompactCoreFrame(0, (4, 14)), {}, facts))
        # A new entry at BLX cannot inherit the loaded target value.
        joined = a32_control_facts(bytes(raw), start, {slot: import_relocation(slot)}, roots=(start+36,))
        self.assertFalse(joined and joined.imports)

    def test_shifted_call_target_and_end_of_extent_nonreturning_call(self):
        for shift in (1, 2, 3, 7, 31):
            raw = bytearray(call_fixture())
            raw[36:40] = (0xE794F003 | (shift << 7)).to_bytes(4, 'little')
            # Keep the effective slot fixed for the varied LSL amounts.
            base = (0x8000 - ((32 << shift) & 0xFFFFFFFF)) & 0xFFFFFFFF
            raw[40:44] = ((base - 0x1010) & 0xFFFFFFFF).to_bytes(4, 'little')
            facts = a32_control_facts(bytes(raw), 0x1000, {0x8000: import_relocation(0x8000)})
            self.assertEqual(facts.imports[0x1024]['slot_address'], 0x8000)
            emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            emulator.mem_map(0x1000, 0xC000)
            emulator.mem_write(0x1000, bytes(raw))
            emulator.mem_write(0x8000, (0xA000).to_bytes(4, 'little'))
            emulator.reg_write(UC_ARM_REG_SP, 0xC800)
            emulator.reg_write(UC_ARM_REG_R0, 0)
            emulator.emu_start(0x1000, 0xA000, count=100)
            self.assertEqual(emulator.reg_read(UC_ARM_REG_PC), 0xA000)
        # Literal precedes the terminal call; continuation is outside the extent.
        body = b''.join(x.to_bytes(4, 'little') for x in (
            0xEA000000, 0x8000, 0xE51F400C, 0xE1A0E00F, 0xE594F000))
        facts = a32_control_facts(body, 0, {0x8000: import_relocation(0x8000)})
        self.assertEqual(facts.noreturn_calls, frozenset((16,)))
        cs, arm, types = _load_dependencies()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'terminal.o'
            write_arm_elf(path, text=body)
            with path.open('rb') as stream:
                for name in ('__stack_chk_fail', 'memcpy'):
                    decoded = _decode_reachable(elf=types[0](stream),
                        symbol=_Symbol('entry', 1, 0, len(body), False, False), mappings=[],
                        relocations={}, address_relocations={0x8000: import_relocation(0x8000, name)},
                        address_names={}, capstone=cs, arm_const=arm,
                        executable_sections=[(1, 0, len(body), '.text')], symbol_by_address={})
                    self.assertEqual(decoded.error is None, name=='__stack_chk_fail')

    def test_conditional_nonreturning_call_keeps_untaken_frame_path(self):
        body = b''.join(x.to_bytes(4, 'little') for x in (
            0xE92D4010, 0xE59F3010, 0xE79F3003, 0xE3500000,
            0x012FFF33, 0xE28DD004, 0xE12FFF1E, 0x8000-0x1010))
        facts = a32_control_facts(body, 0x1000, {0x8000: import_relocation(0x8000)})
        self.assertIn(0x1010, facts.noreturn_calls)
        self.assertFalse(a32_stack_frame_matches(body, 0x1000, CompactCoreFrame(0, (4, 14)), {}, facts))
        self.assertFalse(a32_unwind_layout_matches(body, 0x1000,
            compact_unwind_layout((0xA8, 0xB0, 0xB0)), {}, facts))
        emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        emulator.mem_map(0x1000, 0x8000)
        emulator.mem_write(0x1000, body)
        emulator.mem_write(0x8000, (0x7000).to_bytes(4, 'little'))
        emulator.reg_write(UC_ARM_REG_SP, 0x5800)
        emulator.reg_write(UC_ARM_REG_LR, 0x4000)
        emulator.reg_write(UC_ARM_REG_R0, 1)
        emulator.emu_start(0x1000, 0x4000, count=30)
        self.assertEqual(emulator.reg_read(UC_ARM_REG_SP), 0x57FC)

    def test_decoder_admits_only_relocation_proved_nonreturning_continuations(self):
        cs, arm, types = _load_dependencies()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'indirect-import.o'
            body = call_fixture(start=0)
            write_arm_elf(path, text=body)
            with path.open('rb') as stream:
                elf = types[0](stream)
                for symbol in ('__stack_chk_fail', '__assert', 'memcpy', '__stack_chk_fail_hook'):
                    decoded = _decode_reachable(elf=elf, symbol=_Symbol('entry', 1, 0, len(body), False, False),
                        mappings=[], relocations={}, address_relocations={0x8000: import_relocation(0x8000, symbol)},
                        address_names={}, capstone=cs, arm_const=arm,
                        executable_sections=[(1, 0, len(body), '.text')], symbol_by_address={})
                    with self.subTest(symbol=symbol):
                        if symbol in ('__stack_chk_fail', '__assert'):
                            self.assertIsNone(decoded.error)
                            self.assertEqual(decoded.evidence['control_exit_summary']['noreturn_instruction_offsets'], [36])
                            self.assertEqual(sum(e.size for e in decoded.entries if e.kind == 'data'), 8)
                        else:
                            self.assertIsNotNone(decoded.error)


if __name__ == '__main__':
    unittest.main()
