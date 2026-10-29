import unittest

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn import arm_const as ua

from armport.extract_unwind_frames import (
    UnwindLayout, compact_unwind_layout, a32_unwind_layout_matches, linked_compact_unwind_programs,
)
from armport.extract_control_facts import a32_control_facts


def words(*items):
    return b''.join(x.to_bytes(4, 'little') for x in items)


class UnwindFrameTests(unittest.TestCase):
    def test_dynamic_allocations_restore_the_independent_frame_anchor(self):
        layout = compact_unwind_layout((0x9B, 0x47, 0xAF))
        # One path has no dynamic allocation; the other can allocate repeatedly.
        source = (0xE92D4FF0, 0xE28DB020, 0xE24DD014, 0xE3510000,
            0x0A000003, 0xE04DD000, 0xE58D2004, 0xE2511001, 0x1AFFFFFB,
            0xE24BD020, 0xE8BD8FF0)
        body = words(*source)
        for address in (0x1000, 0x1800):
            self.assertTrue(a32_unwind_layout_matches(body, address, layout, {}))
            for size in (0, 8, 24, 1024):
                for repeats in (0, 1, 3):
                    with self.subTest(address=address, size=size, repeats=repeats):
                        emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                        emulator.mem_map(0x1000, 0x9000)
                        emulator.mem_write(address, body)
                        emulator.reg_write(ua.UC_ARM_REG_SP, 0x9800)
                        emulator.reg_write(ua.UC_ARM_REG_LR, 0x4000)
                        emulator.reg_write(ua.UC_ARM_REG_R0, size)
                        emulator.reg_write(ua.UC_ARM_REG_R1, repeats)
                        originals = {getattr(ua, f'UC_ARM_REG_R{r}'): 0x100 + r for r in range(4, 12)}
                        for register, value in originals.items():
                            emulator.reg_write(register, value)
                        emulator.emu_start(address, 0x4000, count=100)
                        self.assertEqual(emulator.reg_read(ua.UC_ARM_REG_PC), 0x4000)
                        self.assertEqual(emulator.reg_read(ua.UC_ARM_REG_SP), 0x9800)
                        for register, value in originals.items():
                            self.assertEqual(emulator.reg_read(register), value)

        for index, replacement in ((5, 0xE08DD000),  # dynamic ADD
                (5, 0xE04DD100),  # shifted dynamic SUB
                (5, 0x104DD000),  # conditional allocation
                (5, 0xE1A0D000),  # arbitrary stack replacement
                (6, 0xE58D2014),  # possible overwrite of the saved frame
                (6, 0xE3A0B000),  # clobbered frame pointer
                (9, 0xE28DD014)):  # no anchored restore
            candidate = list(source)
            candidate[index] = replacement
            self.assertFalse(a32_unwind_layout_matches(words(*candidate), 0x1000, layout, {}))
        # Allocating before establishing the selected frame is unsupported.
        candidate = list(source)
        candidate[1], candidate[5] = candidate[5], candidate[1]
        self.assertFalse(a32_unwind_layout_matches(words(*candidate), 0x1000, layout, {}))

    def test_layouts_cover_vfp_frame_pointer_outer_padding_and_empty_leaf(self):
        self.assertEqual(compact_unwind_layout((0xB0,)*3), UnwindLayout((), 0))
        layout = compact_unwind_layout((2, 0xC9, 0x80, 0xA8, 0xB0, 0xB0))
        self.assertEqual(layout, UnwindLayout(((-16, 'd', 8), (-8, 'r', 4), (-4, 'r', 14)), -28))
        layout = compact_unwind_layout((0x9B, 0x57, 0xC9, 0x87, 0xAF, 0xB0))
        self.assertEqual((layout.stack_pointer, layout.frame_register, layout.frame_offset), (None, 11, -4))
        self.assertEqual(compact_unwind_layout((0x16, 0xAB, 3)).stack_pointer, -128)
        self.assertEqual(compact_unwind_layout((0xB2, 0xAA, 1, 0xA8, 0xB0)).stack_pointer, -1204)
        for ops in ((0xC9,), (0xC8, 0xFF), (0xB3, 0x80), (0x9D, 0xA8),
                    (0x9F, 0xA8), (1, 0x9B, 0xA8), (0xA8, 0xA8),
                    (0x80, 0), (0x88, 0), (0xB0, 0xA8), (0x40, 0xA8), (0xB2,),
                    (), (0xB2, 0x80), (0xB2, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F)):
            with self.subTest(operations=ops):
                self.assertIsNone(compact_unwind_layout(ops))

    def test_varied_vfp_and_frame_pointer_source_frames_execute_independently(self):
        fixtures = (
            ((2, 0xC9, 0x80, 0xA8, 0xB0),
             (0xE92D4010, 0xED2D8B02, 0xE24DD00C, 0xEEB08B40,
              0xE3A04001, 0xE28DD00C, 0xECBD8B02, 0xE8BD8010)),
            ((0x9B, 0x57, 0xC9, 0x87, 0xAF, 0xB0),
             (0xE92D4FF0, 0xED2D8B10, 0xE28DB060, 0xE24DD05C, 0xEEB08B40,
              0xE24BD060, 0xECBD8B10, 0xE8BD8FF0)),
            ((0x16, 0xAB, 3),
             (0xE24DD010, 0xE92D40F0, 0xE24DD05C, 0xE3A04001,
              0xE28DD05C, 0xE8BD40F0, 0xE28DD010, 0xE12FFF1E)),
        )
        for operations, source in fixtures:
            layout, body = compact_unwind_layout(operations), words(*source)
            for address in (0x1000, 0x1800):
                with self.subTest(operations=operations, address=address):
                    self.assertTrue(a32_unwind_layout_matches(body, address, layout, {}))
                    emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                    emulator.mem_map(0x1000, 0x5000)
                    emulator.reg_write(ua.UC_ARM_REG_C1_C0_2, 0xF << 20)
                    emulator.reg_write(ua.UC_ARM_REG_FPEXC, 1 << 30)
                    emulator.mem_write(address, body)
                    emulator.reg_write(ua.UC_ARM_REG_SP, 0x5800)
                    emulator.reg_write(ua.UC_ARM_REG_LR, 0x4000)
                    originals = {getattr(ua, f'UC_ARM_REG_R{r}'): 0x100 + r for r in range(4, 12)}
                    originals.update({getattr(ua, f'UC_ARM_REG_D{r}'): 0x1234567800000000 + r for r in range(8, 16)})
                    for register, value in originals.items():
                        emulator.reg_write(register, value)
                    emulator.emu_start(address, 0x4000, count=100)
                    self.assertEqual(emulator.reg_read(ua.UC_ARM_REG_SP), 0x5800)
                    for register, value in originals.items():
                        self.assertEqual(emulator.reg_read(register), value)

    def test_wrong_vfp_saves_frame_offsets_and_unbalanced_paths_fail_closed(self):
        source = [0xE92D4010, 0xED2D8B02, 0xE24DD00C, 0xEEB08B40,
            0xE28DD00C, 0xECBD8B02, 0xE8BD8010]
        layout = compact_unwind_layout((2, 0xC9, 0x80, 0xA8, 0xB0))
        for index, replacement in ((0, 0xE92D4030), (1, 0xED2D9B02),
                (2, 0xE24DD008), (3, 0xE1A0D000), (3, 0xE58D000C), (4, 0x128DD00C),
                (5, 0xECBD9B02), (6, 0xE8BD8030)):
            candidate = source.copy(); candidate[index] = replacement
            self.assertFalse(a32_unwind_layout_matches(words(*candidate), 0x1000, layout, {}))
        self.assertFalse(a32_unwind_layout_matches(words(0xEA000001, *source), 0x1000, layout, {}))
        fp = compact_unwind_layout((0x9B, 0x47, 0xAF))
        self.assertFalse(a32_unwind_layout_matches(words(0xE92D4FF0, 0xE28DB01C,
            0xE24DD034, 0xE24BD020, 0xE8BD8FF0), 0x1000, fp, {}))

    def test_empty_frame_checks_all_paths_and_callee_preservation(self):
        layout = compact_unwind_layout((0xB0,)*3)
        self.assertTrue(a32_unwind_layout_matches(words(0xE12FFF1E), 0x1000, layout, {}))
        self.assertTrue(a32_unwind_layout_matches(words(0xE3500000, 0x0A000000,
            0xE2800001, 0xE12FFF1E), 0x1000, layout, {}))
        for source in ((0xE3A04001, 0xE12FFF1E), (0xEEB08B40, 0xE12FFF1E),
                       (0xE24DD004, 0xE12FFF1E), (0xE12FFF13,), (0xEB000100, 0xE12FFF1E)):
            self.assertFalse(a32_unwind_layout_matches(words(*source), 0x1000, layout, {}))
        # A volatile LR selected as VSP cannot retain a frame pointer across BL.
        volatile = compact_unwind_layout((0x9E, 0xA8, 0xB0))
        self.assertFalse(a32_unwind_layout_matches(words(0xE92D4010, 0xE28DE000,
            0xEB000100, 0xE8BD8010), 0x1000, volatile, {}))

    def test_linked_extab_programs_are_exact_bounded_and_conflict_checked(self):
        class Section(dict):
            def __init__(self, name, address, body, link=0, flags=2):
                super().__init__(sh_addr=address, sh_size=len(body), sh_link=link,
                    sh_flags=flags, sh_type='SHT_PROGBITS')
                self.name, self.body = name, body
            def data(self):
                return self.body
        class Elf:
            header = dict(e_type='ET_DYN')
            def __init__(self, sections):
                self.sections = sections
            def iter_sections(self):
                return iter(self.sections)
        def entry(function, place, table):
            return words((function-place) & 0x7FFFFFFF, (table-place-4) & 0x7FFFFFFF)
        table = Section('.ARM.extab', 0x3000, words(0x81019B57, 0xC987AFB0))
        exidx = Section('.ARM.exidx', 0x2000, entry(0x1000, 0x2000, 0x3000), link=1)
        executable = [(1, 0x1000, 0x1100, '.text')]
        self.assertEqual(linked_compact_unwind_programs(Elf([exidx, table]), executable),
            {(1, 0x1000): (0x9B, 0x57, 0xC9, 0x87, 0xAF, 0xB0)})
        for bad_table in (Section('.ARM.extab', 0x3000, words(0x81029B57, 0xC987AFB0)),
                          Section('.ARM.extab', 0x3000, words(0x83019B57, 0xC987AFB0)),
                          Section('.text', 0x3000, table.body, flags=6)):
            self.assertEqual(linked_compact_unwind_programs(Elf([exidx, bad_table]), executable), {})
        duplicate = Section('.ARM.exidx', 0x2100, words((0x1000-0x2100) & 0x7FFFFFFF, 0x80B0B0B0), link=1)
        self.assertEqual(linked_compact_unwind_programs(Elf([exidx, table, duplicate]), executable), {})
        cantunwind = Section('.ARM.exidx', 0x2100, words((0x1000-0x2100) & 0x7FFFFFFF, 1), link=1)
        for sections in ([exidx, table, cantunwind], [cantunwind, exidx, table]):
            self.assertEqual(linked_compact_unwind_programs(Elf(sections), executable), {})

    def test_bounded_switch_frame_checks_guard_joins_and_original_arm_paths(self):
        body = words(0xE3500001, 0x908FF100, 0xEA000005,
            0xEA000000, 0xEA000001, 0xE3A0000A, 0xE12FFF1E,
            0xE3A00014, 0xE12FFF1E, 0xE3A0001E, 0xE12FFF1E)
        facts = a32_control_facts(body, 0x1000, {})
        self.assertIsNotNone(facts)
        layout = compact_unwind_layout((0xB0,)*3)
        self.assertTrue(a32_unwind_layout_matches(body, 0x1000, layout, {}, facts))
        for argument, expected in ((0, 10), (1, 20), (2, 30), (0xFFFFFFFF, 30)):
            emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            emulator.mem_map(0x1000, 0x1000)
            emulator.mem_write(0x1000, body)
            emulator.reg_write(ua.UC_ARM_REG_R0, argument)
            emulator.reg_write(ua.UC_ARM_REG_LR, 0x1800)
            emulator.emu_start(0x1000, 0x1800, count=30)
            self.assertEqual(emulator.reg_read(ua.UC_ARM_REG_R0), expected)
        self.assertIsNone(a32_control_facts(body, 0x1000, {}, roots=(0x1004,)))
        self.assertIsNone(a32_control_facts(words(0xEA000000) + body, 0xFFC, {}))


if __name__ == '__main__':
    unittest.main()
