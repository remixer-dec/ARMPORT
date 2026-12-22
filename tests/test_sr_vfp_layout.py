"""VFP scalar-lanes layout (SR_SIZE_WASTE_OPTIMIZERS #12, sr_vfp_layout)."""
from __future__ import annotations

import random
import unittest

from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc, arm64_const

from armport.sr_target_exec import assemble_template
from armport.sr_template_core import TemplateResult
from armport.sr_vfp_layout import (
    MOVED, PACKED, SCALAR_LANES, VfpLayoutRefused, available_home_copies, classify, closed_labels,
    comparable_view, fold_homes, guest_view, host_image, map_line, map_lines, map_recipe,
    map_recipe_rows, propagate_home_copies, scalar_lanes)

MEMORY, CODE = 0x100000, 0x10000
_MASK128 = (1 << 128) - 1


def _assemble(lines):
    assembled = assemble_template(TemplateResult(lines=tuple(lines)))
    return bytes(assembled.code[:assembled.template_size])


def run(lines, vectors, seed=0):
    """Execute ``lines`` from a 512-byte v0-v31 image; (x0-x30, v0-v31, memory)."""
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(CODE, 0x4000)
    emulator.mem_map(MEMORY, 0x1000)
    emulator.mem_write(MEMORY, bytes((i * 29 + 3 + seed) & 0xff for i in range(0x1000)))
    code = _assemble(lines)
    emulator.mem_write(CODE, code)
    for n in range(31):
        emulator.reg_write(getattr(arm64_const, f'UC_ARM64_REG_X{n}'),
                           (0x9e3779b97f4a7c15 * (n + 1 + seed)) & ((1 << 64) - 1))
    for register in (4, 12, 28):
        emulator.reg_write(getattr(arm64_const, f'UC_ARM64_REG_X{register}'), MEMORY + 0x100)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X8, 0x40)
    for n in range(32):
        emulator.reg_write(getattr(arm64_const, f'UC_ARM64_REG_Q{n}'),
                           int.from_bytes(vectors[16 * n:16 * n + 16], 'little'))
    emulator.emu_start(CODE, CODE + len(code))
    gprs = tuple(emulator.reg_read(getattr(arm64_const, f'UC_ARM64_REG_X{n}')) for n in range(31))
    image = b''.join((emulator.reg_read(getattr(arm64_const, f'UC_ARM64_REG_Q{n}')) & _MASK128)
                     .to_bytes(16, 'little') for n in range(32))
    return gprs, image, bytes(emulator.mem_read(MEMORY, 0x1000)), emulator.reg_read(
        arm64_const.UC_ARM64_REG_NZCV)


def random_vectors(seed):
    generator = random.Random(seed)
    return bytes(generator.randrange(256) for _ in range(512))


def compare_layouts(test, packed, scalar, *, scratch=True, seeds=range(4)):
    """``scalar`` on the host image behaves like ``packed`` on the guest view."""
    for seed in seeds:
        state = random_vectors(seed)
        host = host_image(state[:256]) + state[256:]
        expected = run(packed, state, seed)
        actual = run(scalar, host, seed)
        test.assertEqual(actual[0], expected[0], 'x0-x30')
        test.assertEqual(actual[2], expected[2], 'memory')
        test.assertEqual(actual[3], expected[3], 'nzcv')
        test.assertEqual(comparable_view(guest_view(actual[1][:256]), SCALAR_LANES),
                         comparable_view(expected[1][:256], SCALAR_LANES), 'q0-q7')
        if scratch:
            test.assertEqual(actual[1][256:], expected[1][256:], 'v16-v31')


def forms():
    """Every census form shape over guest homes v0-v7 and each lane."""
    lines = []
    for vector in range(8):
        for lane in range(4):
            lines += [f'mov s17, v{vector}.s[{lane}]', f'mov v{vector}.s[{lane}], v16.s[0]',
                      f'ld1 {{v{vector}.s}}[{lane}], [x12]', f'st1 {{v{vector}.s}}[{lane}], [x4]',
                      f'mov w0, v{vector}.s[{lane}]', f'mov v{vector}.s[{lane}], w9',
                      f'mov v{vector}.s[{lane}], v{(vector + 1) % 8}.s[{3 - lane}]',
                      f'mov v16.s[{lane}], v{vector}.s[{lane}]']
        for half in range(2):
            lines += [f'mov d16, v{vector}.d[{half}]', f'mov v{vector}.d[{half}], v16.d[0]',
                      f'ld1 {{v{vector}.d}}[{half}], [x12]', f'st1 {{v{vector}.d}}[{half}], [x12]',
                      f'mov x11, v{vector}.d[{half}]', f'mov v{vector}.d[{half}], x13',
                      f'mov v{vector}.d[{half}], v{(vector + 3) % 8}.d[{1 - half}]']
        lines += [f'fmul s20, s21, s{vector}', f'fmul s17, s{vector}, s16',
                  f'str s{vector}, [x4, #120]', f'str d{vector}, [x4, #8]',
                  f'str s{vector}, [x28, w8, uxtw]', f'str d{vector}, [x28, w8, uxtw]',
                  f'fcmpe s{vector}, s16', f'fcmp s16, s{vector}', f'fcmpe s{vector}, #0.0',
                  f'fadd d17, d{vector}, d16', f'fcmpe d16, d{vector}', f'fmov w11, s{vector}',
                  f'fmov x11, d{vector}', f'fcvt d16, s{vector}', f'fcvt s16, d{vector}',
                  f'fcvtzs w11, d{vector}', f'scvtf s16, s{vector}', f'ldr q{vector}, [x12, #32]',
                  f'str q{vector}, [x12, #32]', f'ldr q{vector}, [x12]', f'fmov s{vector}, s16',
                  f'movi v{vector}.2d, #0', f'dup v16.4s, v{vector}.s[2]',
                  f'fmla v{vector}.4s, v16.4s, v17.4s', f'fmov v{vector}.d[1], x11',
                  f'tbl v16.16b, {{v{vector}.16b}}, v17.16b', f'mov v{vector}.16b, v16.16b',
                  f'mov v16.8b, v{vector}.8b']
    for first in range(0, 8, 2):
        lines += [f'ldp q{first}, q{first + 1}, [x12, #0]', f'stp q{first}, q{first + 1}, [x12, #0]',
                  f'ld1 {{v{first}.4s, v{first + 1}.4s}}, [x12]',
                  f'st1 {{v{first}.4s-v{first + 1}.4s}}, [x12]',
                  f'ldp d{first}, d{first + 1}, [x12]', f'stp s{first}, s{first + 1}, [x12, #8]']
    return lines


class LineMapping(unittest.TestCase):
    def test_lane_forms_move_with_their_homes(self):
        cases = {
            'mov s17, v2.s[3]': ('mov s17, v10.s[0]',),
            'mov v2.s[3], v16.s[0]': ('mov v10.s[0], v16.s[0]',),
            'mov s17, v3.s[1]': ('mov s17, v11.s[0]',),
            'mov v3.s[2], v19.s[0]': ('mov v12.s[0], v19.s[0]',),
            'ld1 {v3.s}[3], [x12]': ('ld1 {v13.s}[0], [x12]',),
            'st1 {v2.s}[1], [x4]': ('st1 {v8.s}[0], [x4]',),
            'mov w0, v3.s[3]': ('mov w0, v13.s[0]',),
            'mov v3.s[3], w0': ('mov v13.s[0], w0',),
            'mov v3.s[3], v3.s[2]': ('mov v13.s[0], v12.s[0]',),
            'mov v4.s[0], v3.s[3]': ('mov v4.s[0], v13.s[0]',),
            'mov v2.s[1], v0.s[0]': ('mov v8.s[0], v0.s[0]',),
        }
        for line, expected in cases.items():
            with self.subTest(line=line):
                self.assertEqual(map_line(line), expected)
                self.assertEqual(classify(line), 'native')

    def test_lane_zero_and_other_homes_stay(self):
        for line in ('mov s16, v2.s[0]', 'mov v3.s[0], v17.s[0]', 'fmul s20, s21, s3',
                     'fcmpe s2, #0.0', 'str s3, [x4, #8]', 'mov v4.d[0], v16.d[0]',
                     'mov s17, v1.s[3]', 'fadd d17, d1, d16', 'ldp q4, q5, [x12]',
                     'mov w0, v2.s[0]', 'ld1 {v3.s}[0], [x12]', 'dup v16.4s, v2.s[0]', 'nop',
                     '.Lsr_skip:', '.word 0x10001000', 'b .Lg_00001000', 'brk #32800'):
            with self.subTest(line=line):
                self.assertEqual(map_line(line), (line,))
                self.assertEqual(classify(line), 'unchanged')

    def test_split_double_views_move_between_their_homes(self):
        cases = {
            'mov d16, v3.d[0]': ('zip1 v16.2s, v3.2s, v11.2s',),
            'mov d16, v3.d[1]': ('zip1 v16.2s, v12.2s, v13.2s',),
            'ld1 {v2.d}[0], [x12]': ('ldp s2, s8, [x12]',),
            'st1 {v3.d}[1], [x12]': ('stp s12, s13, [x12]',),
        }
        for line, expected in cases.items():
            with self.subTest(line=line):
                self.assertEqual(map_line(line), expected)
                self.assertEqual(classify(line), 'native')
        cases = {
            'mov v3.d[1], v16.d[0]': ('mov v12.s[0], v16.s[0]', 'mov v13.s[0], v16.s[1]'),
            'mov v2.d[0], v20.d[0]': ('mov v2.s[0], v20.s[0]', 'mov v8.s[0], v20.s[1]'),
        }
        for line, expected in cases.items():
            with self.subTest(line=line):
                self.assertEqual(map_line(line), expected)
                self.assertEqual(classify(line), 'expanded')

    def test_other_forms_run_on_the_packed_lanes(self):
        cases = {
            'mov d1, v3.d[1]': ('mov v3.s[2], v12.s[0]', 'mov v3.s[3], v13.s[0]',
                                'mov d1, v3.d[1]'),
            'mov v3.d[1], v2.d[0]': ('mov v2.s[1], v8.s[0]', 'mov v3.d[1], v2.d[0]',
                                     'mov v12.s[0], v3.s[2]', 'mov v13.s[0], v3.s[3]'),
            'str d2, [x4, #8]': ('mov v2.s[1], v8.s[0]', 'str d2, [x4, #8]'),
            'fadd d17, d2, d16': ('mov v2.s[1], v8.s[0]', 'fadd d17, d2, d16'),
            'fmov s2, s16': ('fmov s2, s16', 'mov v8.s[0], v2.s[1]', 'mov v9.s[0], v2.s[2]',
                             'mov v10.s[0], v2.s[3]'),
        }
        for line, expected in cases.items():
            with self.subTest(line=line):
                self.assertEqual(map_line(line), expected)
                self.assertEqual(classify(line), 'wrapped')

    def test_refusals(self):
        for line, reason in (('mov v8.s[0], v16.s[0]', 'guest d16-d31'),
                             ('fadd d16, d17, d20', None), ('ldr q9, [x12]', 'guest d16-d31'),
                             ('.inst 0x1e204000', 'raw instruction word'),
                             ('ld1 {v2.1q}[0], [x12]', 'unclassified vector operand')):
            with self.subTest(line=line):
                if reason is None:
                    self.assertEqual(map_line(line), (line,))
                    continue
                with self.assertRaises(VfpLayoutRefused) as raised:
                    map_line(line)
                self.assertEqual(raised.exception.reason, reason)

    def test_refusal_survives_pickling(self):
        import pickle
        refusal = pickle.loads(pickle.dumps(VfpLayoutRefused('guest d16-d31', 'ldr q9, [x12]')))
        self.assertEqual((refusal.reason, refusal.line), ('guest d16-d31', 'ldr q9, [x12]'))
        self.assertIn('guest d16-d31', str(refusal))


class Images(unittest.TestCase):
    def test_guest_view_and_host_image(self):
        view = bytes(range(256))
        host = host_image(view)
        for (vector, lane), home in MOVED.items():
            self.assertEqual(host[16 * home:16 * home + 4], view[16 * vector + 4 * lane:][:4])
        self.assertEqual(guest_view(host), comparable_view(view, SCALAR_LANES))
        self.assertEqual(guest_view(host)[128:], bytes(128))
        self.assertEqual(host_image(view, PACKED), view)
        self.assertEqual(guest_view(view, PACKED), view)
        with self.assertRaises(Exception):
            guest_view(b'\0' * 255)


class Execution(unittest.TestCase):
    """Packed lines on the guest view against mapped lines on the host image."""

    def test_every_form_matches_the_packed_layout(self):
        mapped = 0
        for line in forms():
            with self.subTest(line=line):
                lines, changed = map_lines((line,))
                mapped += changed
                compare_layouts(self, (line,), lines, seeds=range(2))
        self.assertGreater(mapped, 100)

    def test_bodies_with_labels_and_branches(self):
        body = ('mov s16, v2.s[3]', 'fcmpe s16, #0.0', 'b.le .Lskip', 'mov s17, v3.s[1]',
                'fadd s18, s16, s17', 'mov v2.s[1], v18.s[0]', 'mov d19, v3.d[1]',
                'fadd d19, d19, d19', 'mov v3.d[0], v19.d[0]', '.Lskip:', 'mov w0, v2.s[1]',
                'str d3, [x4, #16]')
        lines, changed = map_lines(body)
        self.assertTrue(changed)
        compare_layouts(self, body, lines, seeds=range(6))


class Folds(unittest.TestCase):
    def test_scalar_ops_read_and_write_homes_directly(self):
        body = ('mov s16, v2.s[3]', 'mov s17, v3.s[0]', 'fmul s18, s16, s17',
                'mov v2.s[1], v18.s[0]')
        lines, changed = scalar_lanes(body)
        self.assertTrue(changed)
        self.assertEqual(lines, ('fmul s8, s10, s3',))
        compare_layouts(self, body, lines, scratch=False)
        for body, expected in ((('movi d16, #0', 'mov v3.s[2], v16.s[0]'), ('movi d12, #0',)),
                               (('movi d16, #0', 'mov v2.s[0], v16.s[0]'), ('movi d2, #0',))):
            lines, changed = scalar_lanes(body)
            self.assertEqual(lines, expected)
            compare_layouts(self, body, lines, scratch=False)

    def test_folds_need_dead_scratch_and_unchanged_homes(self):
        cases = [
            # s16 stays live into the store.
            ('mov s16, v2.s[3]', 'fadd s17, s16, s16', 'mov v2.s[1], v17.s[0]', 'str s16, [x4]'),
            # The home changes before the second read.
            ('mov s16, v2.s[3]', 'fadd s17, s16, s16', 'mov v2.s[3], v17.s[0]',
             'fadd s18, s16, s16', 'mov v3.s[1], v18.s[0]'),
            # A label splits the straight line.
            ('mov s16, v3.s[2]', '.Lin:', 'fneg s17, s16', 'mov v3.s[3], v17.s[0]'),
            # A lane-preserving insert into a non-whole home.
            ('fadd s17, s0, s1', 'mov v1.s[0], v17.s[0]'),
            # A partial write keeps the old scratch lanes.
            ('mov s16, v2.s[1]', 'mov v16.s[1], v0.s[0]', 'str d16, [x4]'),
        ]
        for body in cases:
            with self.subTest(body=body):
                lines, _ = scalar_lanes(body)
                compare_layouts(self, body, lines, scratch=False)
        # Every read of s16 can name the home, so the extract goes.
        self.assertEqual(scalar_lanes(cases[0])[0], ('fadd s8, s10, s10', 'str s10, [x4]'))
        self.assertIn('mov s16, v12.s[0]', scalar_lanes(cases[2])[0])
        self.assertNotIn('fadd s1, s0, s1', scalar_lanes(cases[3])[0])
        self.assertIn('mov s16, v8.s[0]', scalar_lanes(cases[4])[0])

    def test_region_members_keep_scratch(self):
        body = ('mov s16, v2.s[3]', 'fadd s17, s16, s16', 'mov v2.s[1], v17.s[0]')
        # Scratch may stay live into the next member: nothing folds.
        self.assertEqual(fold_homes(map_lines(body)[0], independent=False)[0],
                         ('mov s16, v10.s[0]', 'fadd s17, s16, s16', 'mov v8.s[0], v17.s[0]'))
        self.assertEqual(scalar_lanes(body, optimize=False)[0], map_lines(body)[0])

    def test_folded_bodies_match_on_random_forms(self):
        generator = random.Random(7)
        operations = ('fadd', 'fsub', 'fmul', 'fdiv', 'fnmul')
        for trial in range(60):
            body = []
            for _ in range(generator.randrange(1, 4)):
                left, right = generator.randrange(32), generator.randrange(32)
                result = generator.randrange(16, 32)
                body += [f'mov s16, v{left // 4}.s[{left % 4}]',
                         f'mov s17, v{right // 4}.s[{right % 4}]',
                         f'{generator.choice(operations)} s{result}, s16, s17']
                target = generator.randrange(32)
                body.append(f'mov v{target // 4}.s[{target % 4}], v{result}.s[0]')
            with self.subTest(trial=trial, body=body):
                lines, _ = scalar_lanes(body)
                compare_layouts(self, body, lines, scratch=False, seeds=range(2))


class RegionCopies(unittest.TestCase):
    """Scratch copies of whole homes across the labels of a function's hot text."""

    def test_only_privately_reached_labels_are_closed(self):
        text = ['.La:', 'mov s16, v8.s[0]', 'cbz x0, .Lb', 'adr x1, .Lc', '.Lb:', 'b .Lc',
                '.Lc:', '.Ld:', 'fadd s17, s16, s16', 'entry:', '.Le:']
        self.assertEqual(closed_labels(text, ['b .Ld'], {'.Le'}), {'.La', '.Lb'})

    def test_copies_meet_at_joins_and_reset_at_open_labels(self):
        text = ['mov s16, v8.s[0]', 'cbz x0, .Ljoin', 'mov s17, v9.s[0]', '.Ljoin:',
                'fmul s18, s16, s16', '.Lopen:', 'fmul s19, s16, s16', 'fadd s8, s8, s8',
                'fmul s20, s16, s16']
        state = available_home_copies(text, frozenset({'.Ljoin'}))
        self.assertEqual(state[4], {(16, 8)})
        self.assertEqual(state[6], frozenset())
        state = available_home_copies(text, frozenset({'.Ljoin', '.Lopen'}))
        self.assertEqual(state[6], {(16, 8)})
        self.assertEqual(state[8], frozenset())

    def test_reads_move_to_homes_and_repeated_copies_disappear(self):
        text = ['ldr s16, [x4]', 'mov v13.s[0], v16.s[0]', '.Lnext:', 'str s16, [x4, #8]',
                'mov v13.s[0], v16.s[0]', 'fadd s17, s16, s13', 'fmov s2, s17', 'fmov s2, s17']
        everything = set(range(len(text)))
        self.assertEqual(propagate_home_copies(text, everything, {'.Lnext'}),
                         ['ldr s16, [x4]', 'mov v13.s[0], v16.s[0]', '.Lnext:',
                          'str s13, [x4, #8]', None, 'fadd s17, s13, s13', 'fmov s2, s17', None])
        self.assertEqual(propagate_home_copies(text, {3}, {'.Lnext'}),
                         [*text[:3], 'str s13, [x4, #8]', *text[4:]])
        # Without the closed label, lines 3-4 see nothing; line 5 follows line 4's copy.
        self.assertEqual(propagate_home_copies(text, everything, set())[3:6],
                         [text[3], text[4], 'fadd s17, s13, s13'])

    def test_propagated_texts_match_the_packed_layout(self):
        generator = random.Random(12)
        homes = [(2, 0), (2, 1), (2, 2), (2, 3), (3, 0), (3, 1), (3, 2), (3, 3), (0, 1), (5, 2)]
        for trial in range(80):
            members = generator.randrange(2, 6)
            text = []
            for member in range(members):
                text.append(f'.Lm{member}:')
                for _ in range(generator.randrange(1, 5)):
                    vector, lane = generator.choice(homes)
                    scratch, other = generator.randrange(16, 20), generator.randrange(16, 20)
                    choice = generator.randrange(7)
                    if choice == 0:
                        text.append(f'mov s{scratch}, v{vector}.s[{lane}]')
                    elif choice == 1:
                        text.append(f'ldr s{scratch}, [x4, #{4 * generator.randrange(16)}]')
                    elif choice == 2:
                        op = generator.choice(('fadd', 'fmul', 'fsub'))
                        text.append(f'{op} s{scratch}, s{other}, s{generator.randrange(16, 20)}')
                    elif choice == 3:
                        text.append(f'mov v{vector}.s[{lane}], v{scratch}.s[0]')
                    elif choice == 4:
                        text.append(f'str s{scratch}, [x4, #{64 + 4 * generator.randrange(16)}]')
                    elif choice == 5 and member + 1 < members:
                        target = generator.randrange(member + 1, members)
                        text += [f'fcmp s{scratch}, s{other}', f'b.gt .Lm{target}']
                    elif member + 1 < members:
                        target = generator.randrange(member + 1, members)
                        text.append(f'tbnz w{generator.randrange(19, 23)}, #{generator.randrange(32)}, .Lm{target}')
            mapped = list(map_lines(text)[0])
            closed = closed_labels(mapped, (), set())
            propagated = [line for line in propagate_home_copies(mapped, set(range(len(mapped))), closed)
                          if line is not None]
            folded = fold_homes(propagated)[0]
            with self.subTest(trial=trial, text=text):
                compare_layouts(self, text, folded, scratch=False, seeds=range(2))


class Recipes(unittest.TestCase):
    def test_recipes_move_with_homes(self):
        self.assertEqual(map_recipe(('lane', 2, 's', 3)), ('lane', 10, 's', 0))
        self.assertEqual(map_recipe(('lane', 2, 's', 0)), ('lane', 2, 's', 0))
        self.assertEqual(map_recipe(('lane', 4, 'd', 1)), ('lane', 4, 'd', 1))
        self.assertIsNone(map_recipe(('lane', 3, 'd', 0)))
        self.assertIsNone(map_recipe(('lane', 9, 's', 0)))
        self.assertEqual(map_recipe(('word', 19, 4)), ('word', 19, 4))
        self.assertIsNone(map_recipe_rows([((48, ('lane', 2, 'd', 1)),)]))
        self.assertEqual(map_recipe_rows([((48, ['lane', 3, 's', 2]),)]),
                         (((48, ('lane', 12, 's', 0)),),))


if __name__ == '__main__':
    unittest.main()


import struct  # noqa: E402

import tests.test_sr_function as function_tests  # noqa: E402
from tests.test_sr_size_rewrites import SizeOptionExecution  # noqa: E402

BASE = function_tests.BASE


class EmittedPrograms(unittest.TestCase):
    """Whole A32 owners emitted in each layout against A32 Unicorn."""

    assemble = function_tests.CoalescedReturnExecutionTests.assemble
    target = function_tests.CoalescedReturnExecutionTests.target
    emit = SizeOptionExecution.emit

    PROGRAMS = {
        'singles': ['vldr s9, [r0]', 'vldr s13, [r0, #4]', 'vadd.f32 s10, s9, s13',
                    'vmul.f32 s15, s10, s9', 'vmla.f32 s11, s12, s14', 'vsub.f32 s8, s15, s11',
                    'vstr s8, [r1]', 'vstr s15, [r1, #4]', 'vmov r0, s10', 'vmov s14, r2',
                    'vneg.f32 s12, s14', 'vstr s12, [r1, #8]', 'vcmp.f32 s9, s13',
                    'vmrs APSR_nzcv, fpscr', 'movgt r3, #1', 'vabs.f32 s1, s11',
                    'vdiv.f32 s14, s1, s15', 'vstr s14, [r1, #12]', 'bx lr'],
        'doubles': ['vldr d4, [r0]', 'vldr d5, [r0, #8]', 'vadd.f64 d6, d4, d5',
                    'vmov r2, r3, d6', 'vstr d6, [r1]', 'vmov.f64 d7, d4', 'vstr d7, [r1, #8]',
                    'vmov s9, r0', 'vcvt.f64.f32 d5, s9', 'vstr d5, [r1, #16]',
                    'vcvt.f32.f64 s13, d6', 'vstr s13, [r1, #24]', 'vmov d4, r2, r3',
                    'vmul.f64 d7, d4, d6', 'vstr d7, [r1, #32]', 'bx lr'],
        'blocks': ['vldmia r0, {d4-d7}', 'vadd.f32 s9, s9, s14', 'vstmia r1, {s8-s15}',
                   'vldmia r0!, {s10-s13}', 'vstmdb r1!, {d5-d6}', 'vpush {d4-d9}',
                   'vmov.f32 s11, #1.5', 'vpop {d4-d9}', 'vstr s11, [r1, #64]', 'bx lr'],
        'conditional': ['vpush {d8-d9}', 'vldr s13, [r0]', 'cmp r2, #0', 'vmovne.f32 s9, s13',
                        'vaddeq.f32 s10, s9, s1', 'vldrgt s12, [r0, #8]', 'vstr s9, [r1]',
                        'vstr s10, [r1, #4]', 'vstr s12, [r1, #8]', 'vmov.f32 s16, s9',
                        'vpop {d8-d9}', 'vmov r0, r1, d5', 'bx lr'],
        'lanes': ['vld1.32 {d5[1]}, [r0:32]', 'vst1.32 {d6[0]}, [r1:32]', 'vmov.32 r3, d7[1]',
                  'vmov.32 d4[1], r2', 'vstmia r1, {d4-d7}', 'bx lr'],
        # Fills and copies between adjacent floats and words (cross-pc-pairs).
        'pairs': ['vstr s15, [r1, #16]', 'vstr s15, [r1, #20]', 'vldr s9, [r0]',
                  'vldr s13, [r0, #4]', 'vldr s1, [r0, #8]', 'vmov.f32 s2, s9', 'vldr s3, [r0, #12]',
                  'vadd.f32 s10, s9, s13', 'vstr s10, [r1]', 'vstr s13, [r1, #4]', 'ldr r2, [r0, #16]',
                  'ldr r3, [r0, #20]', 'str r3, [r1, #24]', 'str r2, [r1, #28]',
                  'vldr s2, [r0, #24]', 'vldr s3, [r0, #28]', 'vadd.f32 s4, s2, s3', 'bx lr'],
        # FLinearColor(FColor): a write-through region through s15 (DMTest).
        'table': ['ldrb r12, [r1, #2]', 'add r12, r0, r12, lsl #2', 'vldr s15, [r12]',
                  'vstr s15, [r1, #16]', 'ldrb r12, [r1, #1]', 'add r12, r0, r12, lsl #2',
                  'vldr s15, [r12]', 'vstr s15, [r1, #20]', 'ldrb r12, [r1]',
                  'add r12, r0, r12, lsl #2', 'vldr s15, [r12]', 'vstr s15, [r1, #24]',
                  'ldrb r3, [r1, #3]', 'vmov s14, r3', 'vcvt.f32.u32 s14, s14',
                  'vldr s15, [r0, #4]', 'vmul.f32 s15, s14, s15', 'vstr s15, [r1, #28]', 'bx lr'],
    }

    def floats(self, seed):
        values = [1.0 + 0.25 * ((seed * 7 + i * 13) % 37) * (-1) ** i for i in range(32)]
        words = list(struct.unpack('<32I', struct.pack('<32f', *values)))
        doubles = struct.unpack('<16Q', struct.pack('<16d', *values[:16]))
        data = struct.pack('<32I', *words) + struct.pack('<16Q', *doubles)
        return [(0x8c00, data + bytes(0x200 - len(data)))]

    def run_both(self, owner, text, symbols, layout, inputs, memory):
        from unicorn import UC_ARCH_ARM, UC_MODE_ARM, arm_const
        from armport.sr_contract import get_sr_contract
        source = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        source.mem_map(BASE, 0x100000)
        source.mem_map(0x8000, 0x1000)
        for pc in owner.pcs:
            source.mem_write(BASE + pc.rva, pc.encoding)
        target = self.target(text)
        target.mem_map(0xa0000, 0x1000)
        target.reg_write(arm64_const.UC_ARM64_REG_X15, 0xa0000)
        for address, data in memory:
            source.mem_write(address, data)
            target.mem_write(address, data)
        source.reg_write(arm_const.UC_ARM_REG_CPSR, 0xa << 28 | 0x10)
        target.reg_write(arm64_const.UC_ARM64_REG_NZCV, 0xa << 28)
        source.reg_write(arm_const.UC_ARM_REG_SP, 0x8f00)
        source.reg_write(arm_const.UC_ARM_REG_LR, BASE + 0x800)
        source.reg_write(arm_const.UC_ARM_REG_C1_C0_2,
                         source.reg_read(arm_const.UC_ARM_REG_C1_C0_2) | (0xf << 20))
        source.reg_write(arm_const.UC_ARM_REG_FPEXC, 0x40000000)
        core = get_sr_contract()['register_map']['guest_core']
        host = lambda i: getattr(arm64_const, 'UC_ARM64_REG_' + core[f'r{i}'].replace('w', 'X'))
        target.reg_write(arm64_const.UC_ARM64_REG_X10, BASE + 0x800)
        target.reg_write(arm64_const.UC_ARM64_REG_X30, symbols['finish'])
        for i in range(13):
            source.reg_write(getattr(arm_const, f'UC_ARM_REG_R{i}'), inputs[i])
            target.reg_write(host(i), inputs[i])
        view = b''.join(struct.pack('<f', 0.5 + 0.125 * n) for n in range(64))
        mask = (1 << 64) - 1
        hosted = host_image(view, layout)
        for n in range(16):
            value = int.from_bytes(view[16 * n:16 * n + 16], 'little')
            source.reg_write(getattr(arm_const, f'UC_ARM_REG_D{2 * n}'), value & mask)
            source.reg_write(getattr(arm_const, f'UC_ARM_REG_D{2 * n + 1}'), value >> 64)
            target.reg_write(getattr(arm64_const, f'UC_ARM64_REG_Q{n}'),
                             int.from_bytes(hosted[16 * n:16 * n + 16], 'little'))
        source.emu_start(BASE + 0x1400, BASE + 0x800, count=5000)
        target.emu_start(symbols[f'sr_f_{BASE + 0x1400:08x}'], symbols['finish'], count=30000)
        self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_PC), symbols['finish'])
        for i in range(13):
            self.assertEqual(target.reg_read(host(i)),
                             source.reg_read(getattr(arm_const, f'UC_ARM_REG_R{i}')), f'r{i}')
        expected = b''.join((source.reg_read(getattr(arm_const, f'UC_ARM_REG_D{2 * n}'))
                             | source.reg_read(getattr(arm_const, f'UC_ARM_REG_D{2 * n + 1}')) << 64)
                            .to_bytes(16, 'little') for n in range(16))
        actual = b''.join((target.reg_read(getattr(arm64_const, f'UC_ARM64_REG_Q{n}')) & _MASK128)
                          .to_bytes(16, 'little') for n in range(16))
        self.assertEqual(comparable_view(guest_view(actual, layout), layout),
                         comparable_view(expected, layout), 'q0-q15')
        self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_NZCV),
                         source.reg_read(arm_const.UC_ARM_REG_CPSR) & 0xf0000000)
        self.assertEqual(bytes(target.mem_read(0x8000, 0x1000)), bytes(source.mem_read(0x8000, 0x1000)))

    def test_programs_match_arm_in_both_layouts(self):
        sizes = {}
        for name, program in self.PROGRAMS.items():
            for layout in (PACKED, SCALAR_LANES):
                with self.subTest(program=name, layout=layout):
                    facts = {'vfp_layout': layout}
                    owner, emitted, text, symbols = self.emit(
                        program, ('scratch-temporaries', 'cross-pc-pairs'), facts=facts)
                    rules = {rule for record in emitted.records
                             for rule in record.get('engine_lowering', {}).get('rules', ())}
                    self.assertEqual('vfp-scalar-lane' in rules, layout == SCALAR_LANES)
                    if name == 'pairs':
                        # Most members here hold only their transfer; a pair
                        # never leaves the second PC without a host instruction.
                        self.assertGreaterEqual(emitted.counters['cross_pc_pairs'], 1)
                    sizes[name, layout] = len(text)
                    for seed in range(3):
                        self.run_both(owner, text, symbols, layout,
                                      [0x8c00, 0x8d80, seed, 0, 5, 6, 7, 8, 9, 10, 11, 12, 13],
                                      self.floats(seed))
        self.assertLess(sizes['singles', SCALAR_LANES], sizes['singles', PACKED])

    def random_program(self, generator):
        homes = [*range(8, 16), *range(8, 16), 0, 3, 5, 6, 17, 20]
        pick = lambda: generator.choice(homes)
        program, labels = [], []
        for step in range(generator.randrange(8, 24)):
            choice = generator.randrange(10)
            if labels and generator.randrange(4) == 0:
                program.append(f'{labels.pop()}:')
            if choice in (0, 1):
                # Runs of adjacent words feed cross-pc-pairs.
                op, base, at = ('vldr', 'r0', 4 * generator.randrange(8)) if choice == 0 else (
                    'vstr', 'r1', 4 * generator.randrange(8))
                for offset in range(at, at + 4 * generator.randrange(1, 4), 4):
                    program.append(f'{op} s{pick()}, [{base}, #{offset}]')
            elif choice in (2, 3):
                op = generator.choice(('vadd', 'vsub', 'vmul'))
                program.append(f'{op}.f32 s{pick()}, s{pick()}, s{pick()}')
            elif choice == 4:
                program.append(f'{generator.choice(("vmov", "vneg", "vabs"))}.f32 s{pick()}, s{pick()}')
            elif choice == 5:
                program += [f'vcmp.f32 s{pick()}, s{pick()}', 'vmrs APSR_nzcv, fpscr',
                            f'vmov{generator.choice(("gt", "le", "eq"))}.f32 s{pick()}, s{pick()}']
            elif choice == 6:
                program += [f'vmov r{generator.choice((2, 3))}, s{pick()}', f'vmov s{pick()}, r2']
            elif choice == 7 and len(labels) < 3:
                label = f'.Lr{step}'
                program += [f'cmp r2, #{generator.randrange(8)}', f'bgt {label}']
                labels.append(label)
            else:
                program.append(f'vmla.f32 s{pick()}, s{pick()}, s{pick()}')
        program += [f'{label}:' for label in reversed(labels)]
        return program + ['bx lr']

    def test_random_programs_match_arm_in_both_layouts(self):
        generator = random.Random(1215)
        folds = pairs = 0
        for trial in range(24):
            program = self.random_program(generator)
            for layout in (PACKED, SCALAR_LANES):
                with self.subTest(trial=trial, layout=layout, program=program):
                    owner, emitted, text, symbols = self.emit(
                        program, ('scratch-temporaries', 'cross-pc-pairs'),
                        facts={'vfp_layout': layout})
                    folds += emitted.counters['vfp_layout_region_folds']
                    pairs += emitted.counters['cross_pc_pairs']
                    for seed in range(2):
                        self.run_both(owner, text, symbols, layout,
                                      [0x8c00, 0x8d80, seed + 3 * trial % 7, 0, 5, 6, 7, 8, 9,
                                       10, 11, 12, 13], self.floats(seed + trial))
        self.assertGreater(folds, 0)
        self.assertGreater(pairs, 0)

    def test_write_through_region_members_read_whole_homes(self):
        sizes = {}
        for layout in (PACKED, SCALAR_LANES):
            owner, emitted, text, symbols = self.emit(self.PROGRAMS['table'], ('scratch-temporaries',),
                                                      facts={'vfp_layout': layout})
            sizes[layout] = len(text)
        self.assertGreater(emitted.counters['vfp_layout_region_folds'], 0)
        self.assertIn('ldr s13, [x12]', emitted.text)
        self.assertIn('str s13, [x5, #16]', emitted.text)
        self.assertLess(sizes[SCALAR_LANES], sizes[PACKED])


import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402
from types import SimpleNamespace  # noqa: E402

from elftools.elf.elffile import ELFFile  # noqa: E402

import tests.test_sr_verify_struct as verify_tests  # noqa: E402
from armport.sr_engine_lowering import lowering_contract  # noqa: E402
from tests.test_sr_guest_optimizations import assemble_arm  # noqa: E402

LAYOUT_OPTIONS = ('scratch-temporaries', 'vfp-scalar-lanes')


class StructuralAudit(unittest.TestCase):
    _product_fixture = verify_tests.SrStructuralVerifierTests._product_fixture

    def audit(self, root, owner, emitted, entries, options, layout, reentrant=False):
        from armport.sr_verify_struct import _InstructionMapContract, _verify_structural_function
        context = (SimpleNamespace(name='fixture', image_base=0x10000000), root, root,
                   {owner.function_id: owner}, None, _InstructionMapContract('embedded', None),
                   {owner.function_id: entries}, {row['symbol'] for row in entries}, {},
                   dict(version='region-v2', contract=lowering_contract('region-v2')),
                   False, None, {'decision': 'PROVED'}, None, False, reentrant,
                   frozenset(options), None, layout)
        return _verify_structural_function((emitted.symbol, emitted.records), context)[0]

    def fixture(self, root, program, facts, start=0x1000):
        raw = assemble_arm(program)
        words = [int.from_bytes(raw[i:i + 4], 'little') for i in range(0, len(raw), 4)]
        functions = root / 'functions'
        functions.mkdir(exist_ok=True)
        owner, emitted, _, obj, entries, _ = self._product_fixture(
            functions, start, words, {start + len(raw) - 4}, engine_lowering_version='region-v2',
            range_optimizer_version='v2', guest_facts=facts)
        return raw, owner, emitted, obj, entries

    def test_b2_accepts_the_declared_layout_only(self):
        for name, program in EmittedPrograms.PROGRAMS.items():
            with self.subTest(program=name), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                _, owner, emitted, _, entries = self.fixture(
                    root, program, {'size_options': LAYOUT_OPTIONS[:1],
                                    'vfp_layout': SCALAR_LANES})
                self.assertIn('vfp-scalar-lane', {rule for record in emitted.records for rule in
                                                  record.get('engine_lowering', {}).get('rules', ())})
                accepted = self.audit(root, owner, emitted, entries, LAYOUT_OPTIONS, SCALAR_LANES)
                self.assertEqual(accepted.total, 0, accepted.first)
                packed = self.audit(root, owner, emitted, entries, LAYOUT_OPTIONS, PACKED)
                self.assertGreater(packed.counts['vfp_layout'], 0)
                undeclared = self.audit(root, owner, emitted, entries, LAYOUT_OPTIONS[:1],
                                        SCALAR_LANES)
                self.assertGreater(undeclared.counts['size_rule'], 0)

    def test_reentrant_regions_keep_exact_mapped_recipes(self):
        from dataclasses import replace
        from armport.sr_engine_remat import reentry_groups
        from armport.sr_target_exec import (NativeTargetExecutor, SrMappedPage,
                                            build_native_executor, deterministic_selftest_state)
        from armport.sr_verify_reentry import check_region
        program = ['vldr s9, [r0]', 'vldr s13, [r0, #4]', 'vadd.f32 s10, s9, s13',
                   'vstr s10, [r0, #8]', 'vmul.f32 s15, s10, s9', 'vstr s15, [r0, #12]', 'bx lr']
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            facts = {'reentrant_regions': True, 'vfp_layout': SCALAR_LANES}
            raw, owner, emitted, obj, entries = self.fixture(root, program, facts)
            members, = reentry_groups(emitted.records)
            homes = {recipe[1][1] for member in members
                     for recipe in member['engine_reentry']['recipes'] if recipe[1][0] == 'lane'}
            self.assertTrue(homes)
            self.assertLessEqual(homes, {8, 9, 10, 11, 12, 13, 2, 3})
            accepted = self.audit(root, owner, emitted, entries, LAYOUT_OPTIONS, SCALAR_LANES,
                                  reentrant=True)
            self.assertEqual(accepted.total, 0, accepted.first)
            with obj.open('rb') as stream:
                text = ELFFile(stream).get_section_by_name('.text').data()
            state = deterministic_selftest_state(35)
            states = [replace(state, core=(base, *state.core[1:]),
                              vectors=b''.join(struct.pack('<f', 1.5 + n) for n in range(64)))
                      for base in (0x28000000, 0x28000080)]
            executor = NativeTargetExecutor(build_native_executor(root / 'exec.so'))
            pages = (SrMappedPage(0x28000000, bytes(range(256)) * 16),)
            self.assertEqual(check_region(executor, members, text, raw[:-4], states, pages,
                                          vfp_layout=SCALAR_LANES),
                             dict(decision='PASS', numerator=6, denominator=6, reasons={}))
            # The packed view of the same image is wrong for the moved homes.
            self.assertEqual(check_region(executor, members, text, raw[:-4], states, pages)['decision'],
                             'FAIL')

    def test_split_double_views_keep_regions_out_of_reentry(self):
        program = ['vldr d5, [r0]', 'vadd.f64 d6, d5, d5', 'vstr d6, [r0, #8]',
                   'vmul.f64 d4, d6, d5', 'vstr d4, [r0, #16]', 'bx lr']
        from armport.sr_engine_remat import reentry_groups
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for layout in (PACKED, SCALAR_LANES):
                facts = {'reentrant_regions': True, 'vfp_layout': layout}
                _, owner, emitted, _, entries = self.fixture(root, program, facts,
                                                             start=0x1000 if layout == PACKED else 0x2000)
                groups = tuple(reentry_groups(emitted.records))
                if layout == SCALAR_LANES:
                    for members in groups:
                        for member in members:
                            for _, recipe in member['engine_reentry']['recipes']:
                                self.assertIsNotNone(map_recipe(recipe))
                audit = self.audit(root, owner, emitted, entries, LAYOUT_OPTIONS, layout,
                                   reentrant=True)
                self.assertEqual(audit.total, 0, audit.first)


import platform  # noqa: E402

_RUNNER_FIXTURE = '''
.arch armv8-a
.text
.p2align 2
.macro sr_frame
    nop
    stp x29, x30, [sp, #-32]!
    mov x29, sp
    str w10, [x29, #16]
.endm
.macro sr_return
    ldp x29, x30, [sp], #32
    ret
.endm
// Guest s10 = s9 + s13; s15 = s14; then a fault with \\fault.
.macro body_packed fault
    sr_frame
    mov s16, v2.s[1]
    mov s17, v3.s[1]
    fadd s18, s16, s17
    mov v2.s[2], v18.s[0]
    mov v3.s[3], v3.s[2]
    .if \\fault
    mov w8, #0x10
    ldr w0, [x28, w8, uxtw]
    .endif
    sr_return
.endm
.macro body_scalar fault
    sr_frame
    fadd s9, s8, s11
    mov v13.s[0], v12.s[0]
    .if \\fault
    mov w8, #0x10
    ldr w0, [x28, w8, uxtw]
    .endif
    sr_return
.endm
.global packed_return
packed_return: body_packed 0
.global scalar_return
scalar_return: body_scalar 0
.global packed_fault
packed_fault: body_packed 1
.global scalar_fault
scalar_fault: body_scalar 1
'''


@unittest.skipUnless(platform.machine() == 'aarch64', 'native AArch64 host required')
class FunctionRunner(unittest.TestCase):
    """The native runner publishes the packed guest view of either layout."""

    @classmethod
    def setUpClass(cls):
        import ctypes
        import shutil
        import subprocess
        from armport.sr_target_fn import NativeFunctionTargetRunner, build_native_function_target
        cls._temporary = tempfile.TemporaryDirectory(prefix='armport-vfp-layout-')
        root = Path(cls._temporary.name)
        runner = root / 'runner.so'
        build_native_function_target(runner)
        cls.runner = NativeFunctionTargetRunner(runner)
        source = root / 'fixture.S'
        source.write_text(_RUNNER_FIXTURE)
        product = root / 'fixture.so'
        subprocess.run([shutil.which('gcc'), '-shared', '-fPIC', '-nostdlib', '-march=armv8-a',
                        '-Wl,-Bsymbolic,--build-id=none', str(source), '-o', str(product)],
                       check=True, capture_output=True, text=True)
        cls.product = ctypes.CDLL(str(product))

    @classmethod
    def tearDownClass(cls):
        cls._temporary.cleanup()

    def entry(self, name):
        import ctypes
        return int(ctypes.cast(getattr(self.product, name), ctypes.c_void_p).value)

    def test_return_and_fault_states_are_guest_views(self):
        from tools.sr_function_worker_canary import canaries
        raw = canaries()[0][1]
        for ending in ('return', 'fault'):
            with self.subTest(ending=ending):
                packed = self.runner.execute(raw, function_entry=self.entry(f'packed_{ending}'),
                                             intercepts=(), vfp_layout=PACKED)
                scalar = self.runner.execute(raw, function_entry=self.entry(f'scalar_{ending}'),
                                             intercepts=(), vfp_layout=SCALAR_LANES)
                self.assertEqual((packed.status, scalar.status), (0, 0))
                self.assertEqual(packed.vector_runs, scalar.vector_runs)
                for left, right in zip(packed.results, scalar.results, strict=True):
                    self.assertEqual(right.final.vectors[128:], bytes(128))
                    self.assertEqual(comparable_view(left.final.vectors, SCALAR_LANES),
                                     right.final.vectors)
                    self.assertEqual(left.final.core, right.final.core)
                    self.assertEqual(left.final.outcome, right.final.outcome)
                    # The fixture computed s10 from s9 and s13.
                    view = right.final.vectors
                    self.assertNotEqual(view[40:44], bytes(4))
                # A packed reading of the scalar image disagrees.
                wrong = self.runner.execute(raw, function_entry=self.entry(f'scalar_{ending}'),
                                            intercepts=(), vfp_layout=PACKED)
                self.assertNotEqual([item.final.vectors[:128] for item in wrong.results],
                                    [item.final.vectors[:128] for item in scalar.results])

    def test_layout_follows_the_image_entry(self):
        self.runner.register_vfp_layout(self.entry('scalar_return'), self.entry('scalar_fault'),
                                        SCALAR_LANES)
        self.assertEqual(self.runner.vfp_layout_at(self.entry('scalar_fault')), SCALAR_LANES)
        self.assertEqual(self.runner.vfp_layout_at(self.entry('packed_return')), PACKED)


from contextlib import ExitStack  # noqa: E402
from unittest.mock import patch  # noqa: E402


class LibraryLayout(unittest.TestCase):
    """emit_library declares the layout, or emits packed and says why."""

    FUNCTIONS = (
        ['vmov s9, r0', 'vmov s13, r1', 'vadd.f32 s10, s9, s13', 'vmov r0, s10', 'bx lr'],
        ['vmov s14, r0', 'vneg.f32 s15, s14', 'vmov r0, s15', 'bx lr'],
    )
    D16 = ['vmov d16, r0, r1', 'vmov r0, r1, d16', 'bx lr']

    def emit(self, directory, functions, *, workers=1, gate=None, cache=None, name='out',
             carry_over=None, runtime_baseline_dir=None):
        from armport import sr_function
        from armport.sr_decode import decode
        from armport.sr_emission_options import EmissionOptions
        from armport.sr_program import _Function, _Pc
        from armport.sr_template_core import TemplateInstance
        owners, census = [], {}
        for ordinal, program in enumerate(functions):
            start = 0x1000 * (ordinal + 1)
            raw = assemble_arm(program)
            pcs = [_Pc(start + offset, 'A32', 4, raw[offset:offset + 4], None, 'owned_packet')
                   for offset in range(0, len(raw), 4)]
            owners.append(_Function(ordinal, f'fixture-{ordinal}', 'original-symbol', start, 'arm',
                                    pcs, [(start, 'arm', 'primary_function_entry')],
                                    returns={start + len(raw) - 4}))
            for pc in pcs:
                census[('A32', pc.encoding.hex(), None)] = TemplateInstance(
                    'A32', pc.encoding, None,
                    {'base_mnemonic': decode('A32', pc.encoding, 0x10000000 + pc.rva).mnemonic})
        artifact = directory / 'fixture-input'
        artifact.write_bytes(b'frozen fixture')
        library = sr_function.EmitLibrary('fixture', artifact, artifact, artifact, 0x10000000)
        policy = EmissionOptions(engine_lowering_version='region-v2',
                                 guest_optimizations=('vfp-scalar-lanes', 'scratch-temporaries'))
        with ExitStack() as stack:
            stack.enter_context(patch.object(sr_function, 'load_library_functions',
                                             return_value=(owners, {}, {})))
            stack.enter_context(patch.object(sr_function, 'load_census_templates',
                                             return_value=census))
            stack.enter_context(patch.object(sr_function, 'attach_landing_pads',
                                             return_value=SimpleNamespace(summary=lambda: {})))
            stack.enter_context(patch('armport.sr_vfp_layout.library_gate', return_value=gate))
            from armport.sr_work_cache import BoundedWorkCache
            stack.enter_context(patch(
                'armport.sr_static_stage_cache.BoundedWorkCache',
                side_effect=lambda path, **_: BoundedWorkCache(path, reserve_bytes=0)))
            summary = sr_function.emit_library(library, directory / name, workers=1,
                                               emission_workers=workers, options=policy,
                                               static_cache_root=cache, carry_over=carry_over,
                                               runtime_baseline_dir=runtime_baseline_dir)
        return summary, directory / name / library.name

    def test_preserved_baseline_owner_is_recorded_as_packed(self):
        from dataclasses import replace

        def preserve(items, _baseline, function_dir=None, progress=None):
            text = items[0].text + 'ldr s8, [x12]\n'
            return [replace(items[0], text=text, imports=None), *items[1:]], {'preserved_owners': 1}

        with tempfile.TemporaryDirectory() as temporary, \
                patch('armport.sr_runtime_owner_baseline.preserve_runtime_owners', preserve):
            directory = Path(temporary)
            summary, _ = self.emit(directory, self.FUNCTIONS, cache=directory / 'cache',
                                   runtime_baseline_dir=directory / 'baseline')
        self.assertEqual(summary['runtime_baseline_preservation'], {'preserved_owners': 1})
        self.assertEqual(summary['vfp_layout']['packed_owners'], ['fixture-0'])

    def test_carry_over_reemits_only_functions_the_change_can_affect(self):
        from armport import sr_function
        from armport.sr_emission_cache import FunctionEmissionCache
        stores = ['vstr s15, [r1, #16]', 'vstr s15, [r1, #20]', 'bx lr']
        functions = (*self.FUNCTIONS, stores)
        bindings = []
        bind = FunctionEmissionCache.__init__

        def earlier(cache, *args, **kwargs):
            bind(cache, *args, **kwargs)
            bindings.append(cache.binding)

        def later(cache, *args, **kwargs):
            # Another translator: the same store, a different source identity.
            bind(cache, *args, **kwargs)
            cache.binding = {**cache.binding, 'source': 'later-translator'}

        emit = sr_function.FunctionEmitter.emit
        emitted = []

        def counted(emitter):
            emitted.append(emitter.function.ordinal)
            return emit(emitter)

        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            cache = directory / 'cache'
            with patch.object(FunctionEmissionCache, '__init__', earlier):
                _, first = self.emit(directory, functions, cache=cache)
            change = dict(binding=bindings[0], affected='cross-pc-store-pairs-first')
            runs = (('carried', dict(sample_percent=0, current=True), [2]),
                    # The determinism emission: affected and sampled owners afresh.
                    ('fresh', dict(sample_percent=100, current=False), [0, 1, 2]),
                    # The carried owners were published under the later binding.
                    ('cached', dict(sample_percent=0, current=True), []))
            for name, settings, expected in runs:
                with self.subTest(name), patch.object(FunctionEmissionCache, '__init__', later), \
                        patch.object(sr_function.FunctionEmitter, 'emit', counted):
                    emitted.clear()
                    summary, output = self.emit(directory, functions, cache=cache, name=name,
                                                carry_over={**change, **settings})
                    self.assertEqual(summary['decision'], 'PASS')
                    self.assertEqual(sorted(emitted), expected)
                    for path in (first / 'functions').glob('*.s'):
                        self.assertEqual(path.read_bytes(),
                                         (output / 'functions' / path.name).read_bytes())
            with self.assertRaisesRegex(Exception, 'differs beyond the translator source'):
                with patch.object(FunctionEmissionCache, '__init__', later):
                    self.emit(directory, functions, cache=cache, name='other', carry_over={
                        **change, 'binding': {**bindings[0], 'parameters': {}}})

    def test_carry_over_reemits_thumb_and_strexd_functions(self):
        from armport.sr_function import CARRY_OVER_CHANGES
        may_change = CARRY_OVER_CHANGES['thumb-it-integer-exclusives']
        arm, thumb = {'isa': 'A32'}, {'isa': 'T16'}
        self.assertTrue(may_change('ret', {}, [arm, thumb]))
        self.assertTrue(may_change('nop\n\tbrk #1\n\t.word 0x7\n', {}, [arm]))
        self.assertTrue(may_change('  stlxr w16, x5, [x12]\n', {}, [arm]))
        self.assertFalse(may_change('brk #10\nstlxr w16, w5, [x12]\n', {}, [arm]))

    def test_layout_is_declared_with_its_changed_pcs(self):
        with tempfile.TemporaryDirectory() as temporary:
            summary, output = self.emit(Path(temporary), self.FUNCTIONS)
            self.assertEqual(summary['decision'], 'PASS')
            layout = summary['vfp_layout']
            self.assertEqual((layout['layout'], layout['version']),
                             (SCALAR_LANES, 'vfp-scalar-lanes-v1'))
            self.assertGreater(layout['changed_pcs'], 0)
            text = ''.join(path.read_text() for path in (output / 'functions').glob('*.s'))
            self.assertNotRegex(text, r'v2\.s\[[123]\]|v3\.s\[[123]\]')

    def test_d16_use_emits_the_whole_library_packed(self):
        for workers in (1, 2):
            with self.subTest(workers=workers), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                cache = directory / 'cache'
                summary, output = self.emit(directory, (*self.FUNCTIONS, self.D16),
                                            workers=workers, cache=cache)
                self.assertEqual(summary['decision'], 'PASS')
                layout = summary['vfp_layout']
                self.assertEqual(layout['layout'], PACKED)
                self.assertIn('guest d16-d31', layout['refused'])
                self.assertEqual(layout['changed_pcs'], 0)
                text = ''.join(path.read_text() for path in (output / 'functions').glob('*.s'))
                self.assertRegex(text, r'v2\.s\[[123]\]|v3\.s\[[123]\]')
                # The refusal and the packed owners were published: the next run
                # restores them without emitting.
                from armport import sr_function
                with patch.object(sr_function.FunctionEmitter, 'emit',
                                  side_effect=AssertionError('emitted')):
                    again, replay = self.emit(directory, (*self.FUNCTIONS, self.D16),
                                              workers=workers, cache=cache, name='again')
                self.assertEqual(again['vfp_layout'], layout)
                for path in (output / 'functions').glob('*.s'):
                    self.assertEqual(path.read_bytes(), (replay / 'functions' / path.name).read_bytes())
                # A scalar library sharing the cache root is unaffected.
                clean, _ = self.emit(directory, self.FUNCTIONS, workers=workers, cache=cache,
                                     name='clean')
                self.assertEqual(clean['vfp_layout']['layout'], SCALAR_LANES)

    def test_attribute_gate_keeps_the_library_packed(self):
        with tempfile.TemporaryDirectory() as temporary:
            summary, _ = self.emit(Path(temporary), self.FUNCTIONS, gate='Tag_ABI_VFP_args=1')
            self.assertEqual(summary['vfp_layout'], {'layout': PACKED,
                                                     'refused': 'Tag_ABI_VFP_args=1',
                                                     'changed_pcs': 0})
