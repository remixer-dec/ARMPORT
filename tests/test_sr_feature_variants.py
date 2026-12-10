"""FlagM feature-variant rules: exhaustive proofs and the instance matcher.

docs/SR_EXTERNAL_IDEAS_PLAN_20261211.md §4 (F2). Each rule's baseline and
variant words run natively over the rule's whole input domain; the matcher
admits an instance only where those preconditions are proved.
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

from armport.errors import InputError
from armport.sr_feature_variants import (
    FEATURE_FLAGM, FEATURE_IDENTITY, MRS_X14, RULES, Edit, branch_targets, find_edits,
    identity, render_table)

R1, R2 = RULES
TST = 0x6a01001f          # tst w0, w1
ANDS_IMM = 0x72001c63     # ands w3, w3, #0xff
LSR_31 = 0x531f7cac       # lsr w12, w5, #31        (one bit)
UBFX_1 = 0xd3471cac       # ubfx x12, x5, #7, #1    (one bit)
UBFX_2 = 0x530720ac       # ubfx w12, w5, #7, #2    (two bits)
MOV_X14 = 0xd280002e      # mov x14, #1
ADD = 0x8b020020          # add x0, x1, x2
NOP = 0xd503201f


def _text(*words: int) -> bytes:
    return struct.pack('<%dI' % len(words), *words)


def _flagm() -> bool:
    try:
        return 'flagm' in Path('/proc/cpuinfo').read_text().split()
    except OSError:
        return False


@unittest.skipUnless(os.uname().machine == 'aarch64' and shutil.which('cc') and _flagm(),
                     'requires a native AArch64 compiler and a FlagM CPU')
class RuleProofs(unittest.TestCase):
    """Baseline ≡ variant on every input satisfying the rule's preconditions:
    final NZCV, x12, x13 and x14. The near misses show each precondition is
    needed, so the matcher must prove it."""

    @classmethod
    def setUpClass(cls):
        cls._directory = tempfile.TemporaryDirectory()
        root = Path(cls._directory.name)
        lines = ['    .text']
        for index, rule in enumerate(RULES):
            for side, words in (('base', rule.baseline), ('variant', rule.variant)):
                lines += [f'    .global run_{side}_{index}', f'run_{side}_{index}:',
                          # x0 = entry NZCV, x1 = x14, x2 = x12, x3 = out[4]
                          '    msr nzcv, x0', '    mov x14, x1', '    mov x12, x2',
                          '    mov x13, #0x5a5a',
                          *(f'    .inst 0x{word:08x}' for word in words),
                          '    mrs x4, nzcv', '    stp x4, x13, [x3]', '    stp x12, x14, [x3, #16]',
                          '    ret']
        (root/'rules.S').write_text('\n'.join(lines) + '\n')
        (root/'main.c').write_text(r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
typedef void run(uint64_t, uint64_t, uint64_t, uint64_t *);
extern run run_base_0, run_variant_0, run_base_1, run_variant_1;
static run *const base[] = {run_base_0, run_base_1}, *const variant[] = {run_variant_0, run_variant_1};
int main(int argc, char **argv) {
    int rule = atoi(argv[1]);
    uint64_t entry = strtoull(argv[2], 0, 0), x14 = strtoull(argv[3], 0, 0), x12 = strtoull(argv[4], 0, 0);
    uint64_t a[4], b[4];
    for (uint64_t n = 0; n < 16; ++n) {          /* entry flags: n masked by `entry` */
        if ((n << 28) & ~entry) continue;
        for (uint64_t f = 0; f < 16; ++f) {      /* x14 flags */
            for (uint64_t c = 0; c <= x12; ++c) {
                base[rule](n << 28, (f << 28) | x14, c, a);
                variant[rule](n << 28, (f << 28) | x14, c, b);
                for (int i = 0; i < 4; ++i)
                    if (a[i] != b[i]) { printf("differs\n"); return 1; }
            }
        }
    }
    printf("equal\n");
    return 0;
}
''')
        cls.binary = root/'proof'
        subprocess.run(['cc', '-O1', '-march=armv8.4-a', str(root/'main.c'), str(root/'rules.S'),
                        '-o', str(cls.binary)], check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        cls._directory.cleanup()

    def run_domain(self, rule: int, entry: int, x14_extra: int, x12_max: int) -> str:
        result = subprocess.run([str(self.binary), str(rule), hex(entry), hex(x14_extra), str(x12_max)],
                                capture_output=True, text=True, timeout=30)
        return result.stdout.strip()

    def test_keep_cv_holds_for_every_entry_and_mrs_value(self):
        self.assertEqual(self.run_domain(0, 0xf0000000, 0, 0), 'equal')

    def test_keep_cv_needs_x14_from_mrs(self):
        self.assertEqual(self.run_domain(0, 0xf0000000, 1, 0), 'differs')

    def test_set_c_holds_after_ands_class_flags_and_one_bit(self):
        # ANDS-class operations leave C = V = 0; N and Z are free.
        self.assertEqual(self.run_domain(1, 0xc0000000, 0, 1), 'equal')

    def test_set_c_needs_clear_carry_and_one_bit(self):
        self.assertEqual(self.run_domain(1, 0xe0000000, 0, 1), 'differs')   # C set on entry
        self.assertEqual(self.run_domain(1, 0xc0000000, 0, 2), 'differs')   # x12 = 2


class Matcher(unittest.TestCase):
    def test_finds_both_rules_across_neutral_instructions(self):
        text = _text(NOP, MRS_X14, ADD, *R1.baseline, NOP, MRS_X14, LSR_31, TST, *R2.baseline,
                     NOP, MRS_X14, UBFX_1, ANDS_IMM, *R2.baseline)
        edits, rejected = find_edits(text, [(0, len(text))], set())
        self.assertEqual([(edit.offset, edit.rule) for edit in edits],
                         [(12, R1.name), (40, R2.name), (72, R2.name)])
        self.assertEqual(rejected, {})
        self.assertTrue(all(edit.expected == RULES[edit.rule != R1.name].baseline for edit in edits))

    def test_x14_write_between_definition_and_window_rejects(self):
        text = _text(NOP, MRS_X14, MOV_X14, *R1.baseline)
        self.assertEqual(find_edits(text, [(0, len(text))], set()),
                         ([], {'x14-definition-unproved': 1}))

    def test_definition_outside_the_extent_rejects(self):
        # The definition is in the previous PC's range: another path may
        # enter this PC's first word.
        text = _text(NOP, MRS_X14, NOP, *R1.baseline)
        self.assertEqual(find_edits(text, [(0, 8), (8, len(text))], {8})[0], [])

    def test_window_on_an_extent_first_word_is_never_edited(self):
        text = _text(MRS_X14, *R1.baseline)
        edits, _ = find_edits(text, [(0, 4), (4, len(text))], {4})
        self.assertEqual(edits, [])

    def test_guard_or_branch_target_inside_rejects(self):
        text = _text(NOP, MRS_X14, NOP, *R1.baseline)
        for barrier in (8, 12, 16):     # a guard word, the window's first and second words
            self.assertEqual(find_edits(text, [(0, len(text))], {barrier}),
                             ([], {'entered-between-definition-and-window': 1}), barrier)
        # A barrier at the definition itself is fine: it passes the definition.
        self.assertEqual(len(find_edits(text, [(0, len(text))], {4})[0]), 1)

    def test_branch_targets_decode_every_direct_form(self):
        text = _text(0x14000002, NOP, 0x34000040, 0x10000040, 0x36000040, NOP, NOP, NOP)
        # B +8 at 0, CBZ +8 at 8, ADR +8 at 12, TBZ +8 at 16
        self.assertEqual(branch_targets(text), {8, 16, 20, 24})

    def test_set_c_needs_a_single_bit_and_ands_class_flags(self):
        for setup, reason in (((MRS_X14, UBFX_2, TST), 'x12-definition-unproved'),
                              ((MRS_X14, LSR_31, ADD), 'flags-not-from-ands')):
            text = _text(NOP, *setup, *R2.baseline)
            self.assertEqual(find_edits(text, [(0, len(text))], set()), ([], {reason: 1}))

    def test_extent_outside_text_fails_closed(self):
        with self.assertRaises(InputError):
            find_edits(_text(NOP), [(0, 8)], set())


class Table(unittest.TestCase):
    def test_identity_and_rendered_table(self):
        edits = [Edit(12, R1.baseline, R1.variant, R1.name)]
        self.assertEqual(identity(edits)[0].variant, R1.baseline)
        source = render_table([('libA.so', 64, edits), ('libB.so', 64, [])], FEATURE_FLAGM)
        self.assertIn('"libA.so", {SR_FV_ABI, 0x1u, 64u, 1u, edits_0}', source)
        self.assertNotIn('libB.so', source)
        self.assertIn('0x%08xu' % R1.variant[0], source)
        empty = render_table([], FEATURE_IDENTITY)
        self.assertIn('{0, {0, 0, 0, 0, 0}}', empty)

    @unittest.skipUnless(shutil.which('cc'), 'requires a C compiler')
    def test_rendered_table_compiles_and_answers_lookups(self):
        import ctypes
        root = Path(__file__).resolve().parents[1]
        edits = [Edit(12, R1.baseline, R1.variant, R1.name), Edit(40, R2.baseline, R2.variant, R2.name)]
        with tempfile.TemporaryDirectory() as directory:
            source, library = Path(directory)/'table.c', Path(directory)/'libflagbooster.so'
            source.write_text(render_table([('libA.so', 64, edits)], FEATURE_FLAGM))
            subprocess.run(['cc', '-std=c11', '-O2', '-fPIC', '-shared', '-fvisibility=hidden', '-Wall',
                            '-Wextra', '-Werror', '-I' + str(root/'native/sr_runtime'), str(source),
                            '-o', str(library)], check=True, capture_output=True)

            class Table(ctypes.Structure):
                _fields_ = [('abi', ctypes.c_uint32), ('feature', ctypes.c_uint32),
                            ('text_size', ctypes.c_uint32), ('edit_count', ctypes.c_uint32),
                            ('edits', ctypes.POINTER(ctypes.c_uint32 * 10))]
            loaded = ctypes.CDLL(str(library))
            loaded.sr_fv_table.restype = ctypes.POINTER(Table)
            table = loaded.sr_fv_table(b'libA.so').contents
            self.assertEqual((loaded.sr_fv_abi(), table.abi, table.feature, table.text_size, table.edit_count),
                             (1, 1, FEATURE_FLAGM, 64, 2))
            second = table.edits[1]
            self.assertEqual((second[0], second[1], tuple(second[2:6]), tuple(second[6:10])),
                             (40, 4, R2.baseline, R2.variant))
            self.assertFalse(loaded.sr_fv_table(b'libB.so'))

    def test_overlapping_edits_fail_closed(self):
        edits = [Edit(12, R1.baseline, R1.variant, R1.name), Edit(16, R1.baseline, R1.variant, R1.name)]
        with self.assertRaises(InputError):
            render_table([('libA.so', 64, edits)], FEATURE_FLAGM)


if __name__ == '__main__':
    unittest.main()
