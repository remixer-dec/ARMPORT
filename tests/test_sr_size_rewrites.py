"""Size options (docs/SR_SIZE_WASTE_OPTIMIZERS.md): properties, rewrites, A32 parity, B2."""
from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from unicorn import UcError
from unicorn import arm64_const

import tests.test_sr_function as function_tests
import tests.test_sr_verify_struct as verify_tests
from armport.errors import InputError
from armport.sr_contract import get_sr_contract
from armport.sr_decode import decode
from armport.sr_emission_options import EmissionOptions
from armport.sr_engine_lowering import lowering_contract
from armport.sr_emitter import FunctionEmitter
from armport.sr_function import product_registry
from armport.sr_program import EmitLibrary, _Resolver
from armport.sr_guest_optimizations import (DEFAULT_OPTIMIZATIONS, OPTIMIZATIONS,
                                            OPTION_PROPERTIES, option_disclaimers)
from armport.sr_size_rewrites import (LDAR_RULE, MAPPED_TRAP_RULE, PAIRED_WORD_RULE,
                                      SCRATCH_TEMPORARY_RULE, SHARED_RETURN_RULE,
                                      TRUSTED_RETURN_RULE, apply_body_rules, pair_cross_pc_transfers,
                                      ends_without_fallthrough, expand_shared_return,
                                      share_return_tails,
                                      ldar_alignment_checks, mapped_alignment_traps,
                                      paired_word_transfers, scratch_temporaries)
from tests.test_sr_guest_optimizations import assemble_arm

BASE = function_tests.BASE
SAFE_SIZE = ('unreachable-fall-off-traps', 'paired-word-transfers', 'mapped-alignment-traps',
             'scratch-temporaries', 'shared-return-tails', 'cross-pc-pairs')
# Three conditional or plain returns with one restore shape.
MULTI_RETURN = ['push {r4, lr}', 'cmp r0, #0', 'popeq {r4, pc}', 'add r0, r0, #1', 'cmp r0, #5',
                'popgt {r4, pc}', 'mov r0, #7', 'pop {r4, pc}']
MULTI_RETURN_PCS = {0x1408, 0x1414, 0x141c}


def guard(guest, label='.Lok'):
    return ('and x17, x12, #3', f'cbz x17, {label}', 'brk #32800', f'.word 0x{guest:08x}',
            f'{label}:')


class OptionProperties(unittest.TestCase):
    def test_defaults_are_exactly_the_exact_mod_safe_options(self):
        self.assertEqual(OPTIMIZATIONS, frozenset(OPTION_PROPERTIES))
        for name, item in OPTION_PROPERTIES.items():
            with self.subTest(name=name):
                self.assertIn(item.mods, {'safe', 'limits', 'breaking'})
                self.assertIn(item.arch, {'armv8.0', 'pre-lse2'})
                expected = item.mods != 'breaking' and item.arch == 'armv8.0' and item.hold is None
                self.assertEqual(name in DEFAULT_OPTIMIZATIONS, expected)
                if item.mods != 'safe' or item.arch != 'armv8.0':
                    self.assertTrue(item.disclaimer)
        for name in ('trusted-returns', 'image-words', 'writable-got-words'):
            self.assertEqual(OPTION_PROPERTIES[name].mods, 'breaking')
            self.assertNotIn(name, DEFAULT_OPTIMIZATIONS)
        self.assertEqual(OPTION_PROPERTIES['ldar-alignment-checks'].arch, 'pre-lse2')
        self.assertNotIn('ldar-alignment-checks', DEFAULT_OPTIMIZATIONS)
        self.assertNotIn('dead-guest-writes', DEFAULT_OPTIMIZATIONS)
        self.assertTrue(set(SAFE_SIZE) <= DEFAULT_OPTIMIZATIONS)

    def test_requirements_and_disclaimers(self):
        options = EmissionOptions(engine_lowering_version='region-v2',
                                  guest_optimizations=('writable-got-words',))
        with self.assertRaisesRegex(InputError, 'writable-got-words needs image-words'):
            options.validate()
        EmissionOptions(engine_lowering_version='region-v2',
                        guest_optimizations=('writable-got-words', 'image-words')).validate()
        notes = option_disclaimers({'trusted-returns', 'paired-word-transfers',
                                    'ldar-alignment-checks'})
        self.assertEqual(set(notes), {'trusted-returns', 'ldar-alignment-checks'})
        self.assertEqual(notes['ldar-alignment-checks']['arch'], 'pre-lse2')
        self.assertEqual(notes['trusted-returns']['mods'], 'breaking')


class BodyRewrites(unittest.TestCase):
    def test_ldar_replaces_only_a_check_of_the_exact_accessed_word(self):
        for access, expected in (('ldr w1, [x12]', 'ldar w1, [x12]'),
                                 ('str w2, [x12]', 'stlr w2, [x12]'),
                                 ('str wzr, [x12]', 'stlr wzr, [x12]')):
            lines, changed = ldar_alignment_checks((*guard(0x10001000), access, 'ldr w3, [x12, #4]'))
            self.assertTrue(changed)
            self.assertEqual(lines, (expected, 'ldr w3, [x12, #4]'))
        near = (
            (*guard(1), 'ldr w1, [x12, #4]'),                  # offset access
            (*guard(1), 'ldr x1, [x12]'),                      # doubleword
            (*guard(1), 'ldrh w1, [x12]'),                     # other size
            (*guard(1), 'ldr w1, [x13]'),                      # other address
            ('and x17, x12, #7', *guard(1)[1:], 'ldr w1, [x12]'),
            ('b .Lok', *guard(1), 'ldr w1, [x12]'),            # label has another entry
            (*guard(1)[:4], '.Lother:', 'ldr w1, [x12]'),      # check skips elsewhere
        )
        for lines in near:
            with self.subTest(lines=lines):
                self.assertEqual(ldar_alignment_checks(lines), (tuple(lines), False))

    FP_LDAR = (
        (('ldr s16, [x12]', 'mov v3.s[3], v16.s[0]'),
         ('ldar w17, [x12]', 'fmov s16, w17', 'mov v3.s[3], v16.s[0]')),
        (('ldr s16, [x12, #0]',), ('ldar w17, [x12]', 'fmov s16, w17')),
        (('mov s16, v3.s[2]', 'str s16, [x12]'),
         ('mov s16, v3.s[2]', 'fmov w17, s16', 'stlr w17, [x12]')),
        (('mov v16.s[0], v0.s[1]', 'str s16, [x12, #0]'),
         ('mov v16.s[0], v0.s[1]', 'fmov w17, s16', 'stlr w17, [x12]')),
        (('str s19, [x12]',), ('fmov w17, s19', 'stlr w17, [x12]')),
        (('ld1 {v2.s}[1], [x12]',), ('ldar w17, [x12]', 'mov v2.s[1], w17')),
        (('st1 {v1.s}[3], [x12]',), ('mov w17, v1.s[3]', 'stlr w17, [x12]')),
        # The common integer form: the call reads only x16, which the load writes.
        (('ldr w16, [x12]', 'bl sr_dispatch_call'), ('ldar w16, [x12]', 'bl sr_dispatch_call')),
    )

    def test_ldar_moves_single_precision_words_through_the_check_register(self):
        for access, expected in self.FP_LDAR:
            with self.subTest(access=access):
                self.assertEqual(ldar_alignment_checks((*guard(0x10001000), *access, 'nop')),
                                 ((*expected, 'nop'), True))
        # Promoted region members check through x16.
        promoted = ('and x16, x12, #3', 'cbz x16, .Lok', *guard(1)[2:])
        for access, expected in ((('ldr s17, [x12]',), ('ldar w16, [x12]', 'fmov s17, w16')),
                                 (('ldr w1, [x12]',), ('ldar w1, [x12]',))):
            self.assertEqual(ldar_alignment_checks((*promoted, *access)), (expected, True))
        near = (
            (*guard(1), 'ldr d16, [x12]'),                     # LDAR X needs 8 bytes
            (*guard(1), 'str d16, [x12]'),
            (*guard(1), 'ld1 {v2.d}[1], [x12]'),
            (*guard(1), 'ldr s16, [x12, #4]'),                 # other address
            (*guard(1), 'mov s16, v3.s[2]', 'str s17, [x12]'),  # extract of another register
            (*guard(1), 'mov s16, v3.s[2]', 'ldr s16, [x12]'),
            ('and x17, x12, #7', *guard(1)[1:], 'ldr s16, [x12]'),
            ('and x16, x12, #3', *guard(1)[1:], 'ldr s16, [x12]'),  # checks another register
            (*guard(1), 'ldr s16, [x12]', 'add w0, w17, #1'),    # reads the zero check value
            (*guard(1), 'ldr s16, [x12]', 'cbz x17, .Lx', 'nop', '.Lx:'),
            (*promoted, 'ldr s16, [x12]', 'bl sr_dispatch_call'),  # helper input x16
            (*promoted, 'str w1, [x12]', 'b sr_dispatch_jump'),
            (*promoted, 'ldr s16, [x12]', 'brk #5'),
            ('.Lloop:', *guard(1), 'ldr s16, [x12]', 'b .Lloop'),  # loops back over the check
        )
        for lines in near:
            with self.subTest(lines=lines):
                self.assertEqual(ldar_alignment_checks(lines), (tuple(lines), False))
        # x17 leaves dead through calls (veneer scratch), guest branches, RET and the end.
        for tail in (('bl sr_dispatch_call',), ('b .Lg_00001000',), ('ret',),
                     ('cbz w1, .Lg_00001000', 'nop'), ('movz w17, #1', 'add w0, w17, #1')):
            with self.subTest(tail=tail):
                self.assertTrue(ldar_alignment_checks((*guard(1), 'ldr s16, [x12]', *tail))[1])

    FP_FOLDS = (
        (('fmov s16, w17', 'mov v3.s[3], v16.s[0]'), ('mov v3.s[3], w17',)),
        (('fmov s20, wzr', 'mov v1.s[0], v20.s[0]'), ('mov v1.s[0], wzr',)),
        (('fmov d16, x11', 'mov v2.d[1], v16.d[0]'), ('mov v2.d[1], x11',)),
        (('mov s16, v3.s[2]', 'fmov w17, s16'), ('mov w17, v3.s[2]',)),
        (('mov v16.s[0], v0.s[1]', 'fmov w5, s16'), ('mov w5, v0.s[1]',)),
        (('mov d18, v2.d[1]', 'fmov x4, d18'), ('mov x4, v2.d[1]',)),
    )

    def test_fp_scratch_moves_fold_into_lane_transfers(self):
        for before, after in self.FP_FOLDS:
            with self.subTest(before=before):
                self.assertEqual(scratch_temporaries((*before, 'nop')), ((*after, 'nop'), True))
        near = (
            ('fmov s16, w17', 'mov v3.s[3], v16.s[0]', 'str s16, [x12]'),  # still read
            ('fmov s16, w17', 'mov v3.s[3], v16.s[0]', 'mov v16.s[1], w5', 'str d16, [x12]'),
            ('fmov s16, w17', 'mov v16.s[3], v16.s[0]'),
            ('fmov s3, w17', 'mov v1.s[3], v3.s[0]'),         # guest home, not scratch
            ('fmov d16, x11', 'mov v2.s[1], v16.s[0]'),       # width mismatch
            ('mov s16, v3.s[2]', 'fmov w17, s16', 'fadd s17, s16, s16'),
            ('mov s16, v3.s[2]', 'fmov x17, d16'),
        )
        for lines in near:
            with self.subTest(lines=lines):
                self.assertEqual(scratch_temporaries(lines), (lines, False))
        # Region members may carry FP scratch into the next PC.
        self.assertFalse(scratch_temporaries(self.FP_FOLDS[0][0], independent=False)[1])

    def test_fp_ldar_and_lane_folds_execute_like_the_original(self):
        from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc
        from armport.sr_target_exec import assemble_template
        from armport.sr_template_core import TemplateResult
        memory, code = 0x100000, 0x10000

        def run(lines, dead):
            emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            emulator.mem_map(code, 0x1000)
            emulator.mem_map(memory, 0x1000)
            emulator.mem_write(memory, bytes((i * 29 + 3) & 0xff for i in range(0x1000)))
            assembled = assemble_template(TemplateResult(lines=tuple(lines)))
            data = bytes(assembled.code[:assembled.template_size])
            emulator.mem_write(code, data)
            for n in range(31):
                emulator.reg_write(getattr(arm64_const, f'UC_ARM64_REG_X{n}'),
                                   (0x9e3779b97f4a7c15 * (n + 1)) & ((1 << 64) - 1))
            for n in range(32):
                emulator.reg_write(getattr(arm64_const, f'UC_ARM64_REG_Q{n}'),
                                   (0x0123456789abcdef0f1e2d3c4b5a6978 * (n + 3)) & ((1 << 128) - 1))
            emulator.reg_write(arm64_const.UC_ARM64_REG_X12, memory + 0x40)
            emulator.emu_start(code, code + len(data))
            return ([emulator.reg_read(getattr(arm64_const, f'UC_ARM64_REG_X{n}'))
                     for n in range(31) if n not in dead],
                    [emulator.reg_read(getattr(arm64_const, f'UC_ARM64_REG_Q{n}'))
                     for n in range(32) if n + 32 not in dead],
                    bytes(emulator.mem_read(memory, 0x1000)))

        for access, _ in self.FP_LDAR[:-1]:
            before = (*guard(0x10001000), *access)
            after = apply_body_rules(before, 0x10001000, {LDAR_RULE, SCRATCH_TEMPORARY_RULE},
                                     cold=True)[0]
            with self.subTest(access=access):
                self.assertLess(len(after), len(before))
                # The check register held zero; the FP scratch of a fold is dead.
                dead = {17} | ({48} if 'v16' not in ' '.join(after) else set())
                self.assertEqual(run(before, dead), run(after, dead))
        for before, after in self.FP_FOLDS:
            scratch = int(before[0].split()[1].strip(',')[1:].split('.')[0])
            with self.subTest(before=before):
                self.assertEqual(run(before, {32 + scratch}), run(after, {32 + scratch}))

    def test_pairs_keep_sequential_meaning(self):
        cases = {
            ('ldr w1, [x12]', 'ldr w2, [x12, #4]'): ('ldp w1, w2, [x12]',),
            ('str w19, [x12, #8]', 'str w10, [x12, #12]'): ('stp w19, w10, [x12, #8]',),
            ('str wzr, [x6, #-256]', 'str wzr, [x6, #-252]'): ('stp wzr, wzr, [x6, #-256]',),
            ('ldr x1, [x12, #8]', 'ldr x2, [x12, #16]'): ('ldp x1, x2, [x12, #8]',),
            ('ldr w1, [x12, #252]', 'ldr w2, [x12, #256]'): ('ldp w1, w2, [x12, #252]',),
            # The second destination may be the base: it is read before either write.
            ('ldr w1, [x12]', 'ldr w12, [x12, #4]'): ('ldp w1, w12, [x12]',),
            # Three in a row pair greedily from the first.
            ('ldr w1, [x8]', 'ldr w2, [x8, #4]', 'ldr w3, [x8, #8]'):
                ('ldp w1, w2, [x8]', 'ldr w3, [x8, #8]'),
        }
        for lines, expected in cases.items():
            with self.subTest(lines=lines):
                self.assertEqual(paired_word_transfers(lines), (expected, True))
        near = (
            ('ldr w12, [x12]', 'ldr w2, [x12, #4]'),          # first load moves the base
            ('ldr w1, [x12]', 'ldr w1, [x12, #4]'),           # same destination
            ('ldr w1, [x12, #4]', 'ldr w2, [x12]'),           # descending
            ('ldr w1, [x12]', 'ldr w2, [x12, #8]'),           # gap
            ('ldr w1, [x12, #2]', 'ldr w2, [x12, #6]'),       # unscaled offset
            ('ldr w1, [x12, #256]', 'ldr w2, [x12, #260]'),   # out of LDP range
            ('ldr w1, [x12, #-260]', 'ldr w2, [x12, #-256]'),
            ('ldr w1, [x12]', 'str w2, [x12, #4]'),           # mixed direction
            ('ldr w1, [x12]', 'ldr x2, [x12, #4]'),           # mixed size
            ('ldr w1, [x12]', 'ldr w2, [x13, #4]'),           # other base
            ('ldr w17, [x29, #16]', 'ldr w16, [x29, #20]'),   # host frame
            ('str w1, [sp]', 'str w2, [sp, #4]'),
            ('ldr w1, [x12]', '.Lx:', 'ldr w2, [x12, #4]'),  # a label between
            ('ldr w1, [x28, w8, uxtw]', 'ldr w2, [x28, w9, uxtw]'),
        )
        for lines in near:
            with self.subTest(lines=lines):
                self.assertEqual(paired_word_transfers(lines), (tuple(lines), False))

    def test_mapped_traps_drop_only_this_pcs_word(self):
        own, other = guard(0x10001000), guard(0x10002000, '.Lok2')
        lines, changed = mapped_alignment_traps((*own, *other), 0x10001000)
        self.assertTrue(changed)
        self.assertEqual(lines, (*own[:2], 'brk #32802', own[4], *other))
        self.assertEqual(mapped_alignment_traps(other, 0x10001000), (tuple(other), False))
        # Order: LDAR consumes the check first, so no trap is left to map.
        body = (*own, 'ldr w1, [x12]', 'ldr w2, [x12, #4]')
        rules = {LDAR_RULE, PAIRED_WORD_RULE, MAPPED_TRAP_RULE}
        self.assertEqual(apply_body_rules(body, 0x10001000, rules, cold=True),
                         (('ldar w1, [x12]', 'ldr w2, [x12, #4]'), (LDAR_RULE,)))
        # Hot bodies keep the cheaper check: LDAR/STLR are cold-copy rules.
        self.assertEqual(apply_body_rules(body, 0x10001000, rules),
                         ((*own[:2], 'brk #32802', own[4], 'ldp w1, w2, [x12]'),
                          (PAIRED_WORD_RULE, MAPPED_TRAP_RULE)))

    MEMBER = {'transfer': 'template', 'engine_region': {'entry_rva': 0x100, 'cold_offset': 64}}

    def pair(self, first, second, *, records=None, entries=(), outside=(), pcs=((0x100, 4), (0x104, 4))):
        records = records or [self.MEMBER, self.MEMBER]
        return pair_cross_pc_transfers([first, second], records, list(pcs), entries=set(entries),
                                       outside=outside)

    def test_cross_pc_pairs_merge_transfers_that_straddle_members(self):
        cases = (
            # The pair takes the first transfer's place, so a fault on the
            # first word reports the first PC.
            ((['mov s16, v3.s[3]', 'str s16, [x4, #16]'],
              ['.Lsr_promoted_104:', 'str s16, [x4, #20]', 'mov s17, v3.s[2]']),
             (['mov s16, v3.s[3]', 'stp s16, s16, [x4, #16]'], ['.Lsr_promoted_104:', 'mov s17, v3.s[2]'])),
            ((['ldr s17, [x5]', 'mov v0.s[1], v17.s[0]'], ['ldr s18, [x5, #4]', 'mov v0.s[2], v18.s[0]']),
             (['ldp s17, s18, [x5]', 'mov v0.s[1], v17.s[0]'], ['mov v0.s[2], v18.s[0]'])),
            ((['add w9, w9, #1', 'str w2, [x4, #-8]'], ['add w2, w2, #1', 'str w3, [x4, #-4]']),
             (['add w9, w9, #1', 'stp w2, w3, [x4, #-8]'], ['add w2, w2, #1'])),
            ((['ldr x1, [x6, #8]'], ['ldr x2, [x6, #16]', 'add x3, x3, #1']),
             (['ldp x1, x2, [x6, #8]'], ['add x3, x3, #1'])),
            ((['ldr s12, [x4, #252]'], ['// note', 'ldr s13, [x4, #256]', 'add x3, x3, #1']),
             (['ldp s12, s13, [x4, #252]'], ['// note', 'add x3, x3, #1'])),
            # The second PC would own no host instruction (DMTest
            # UCylinderComponent::LineCheck: a null-page fault on the first
            # store must not report the second PC).
            ((['str s15, [x1, #28]'], ['str s15, [x1, #32]']), None),
            ((['add w9, w9, #1', 'str w2, [x4, #-8]'], ['str w3, [x4, #-4]']), None),
            # The second store's data is computed after the first store.
            ((['str w2, [x4, #-8]'], ['add w3, w3, #1', 'str w3, [x4, #-4]', 'nop']), None),
            ((['ldr x1, [x6, #8]'], ['ldr x2, [x6, #16]']), None),
            ((['ldr s12, [x4, #252]'], ['// note', 'ldr s13, [x4, #256]']), None),
            ((['mov s16, v3.s[3]', 'str s16, [x4, #8]'],
              ['.Lsr_promoted_104:', 'str s16, [x4, #12]', 'fmov s3, s16']),
             (['mov s16, v3.s[3]', 'stp s16, s16, [x4, #8]'], ['.Lsr_promoted_104:', 'fmov s3, s16'])),
            ((['ldr s12, [x4, #256]'], ['ldr s13, [x4, #260]']), None),  # beyond LDP's offset
            ((['ldr w4, [x4]'], ['ldr w5, [x4, #4]']), None),         # first load replaces the base
            ((['ldr s16, [x4]'], ['ldr s16, [x4, #4]']), None),       # one destination
            ((['str s16, [x4]'], ['str s17, [x5, #4]']), None),       # two bases
            ((['str s16, [x4]'], ['str s17, [x4, #8]']), None),       # a gap
            ((['str s16, [x4]'], ['fmov s17, s3', 'str s17, [x4, #4]']), None),  # data computed later
            ((['ldr s16, [x4]', 'fmov s3, s17'], ['ldr s17, [x4, #4]']), None),  # old value read
            ((['str s16, [x4]'], ['add x4, x4, #4', 'str s17, [x4, #4]']), None),  # base moves
            ((['str s16, [x4]'], ['ldr w1, [x12]', 'str s17, [x4, #4]']), None),  # memory between
            ((['str s16, [x4]'], ['b.ne .Lskip', 'str s17, [x4, #4]', '.Lskip:']), None),
            ((['str s16, [x4]', '.Lsr_cond_skip_1:'], ['str s17, [x4, #4]']), None),
        )
        for (first, second), expected in cases:
            with self.subTest(first=first, second=second):
                final, pairs = self.pair(first, second, outside=('b .Lsr_cond_skip_1',))
                if expected is None:
                    self.assertEqual((final, pairs), ([first, second], []))
                else:
                    self.assertEqual((final, pairs), (list(expected), [0]))

    def test_carry_over_finds_functions_store_pairs_can_change(self):
        from armport.sr_size_rewrites import cross_pc_store_pairs_may_change as may_change
        body = lambda rva, *lines: [f'.Lg_{rva:08x}:', *lines, f'.Lge_{rva:08x}:']
        stores = '\n'.join((*body(0x100, 'add w9, w9, #1', 'str s15, [x1, #28]'),
                             *body(0x104, 'str s16, [x1, #32]', 'add w3, w3, #1')))
        self.assertTrue(may_change(stores, {}))
        self.assertTrue(may_change('ret', {'cross_pc_pairs': 1}))
        for text in ('\n'.join((*body(0x100, 'str s15, [x1, #28]'), *body(0x104, 'str s16, [x1, #36]'))),
                     '\n'.join((*body(0x100, 'ldr s15, [x1, #28]'), *body(0x104, 'ldr s16, [x1, #32]'))),
                     '\n'.join((*body(0x100, 'str s15, [x1, #28]', 'b .Lx'),
                                 *body(0x104, 'str s16, [x1, #32]'))),
                     # Cold copies outside the member bodies never pair.
                     '\n'.join((*body(0x100, 'add w9, w9, #1'), 'str s15, [x1, #28]',
                                 *body(0x104, 'str s16, [x1, #32]')))):
            with self.subTest(text=text):
                self.assertFalse(may_change(text, {'cross_pc_pairs': 0}))

    def test_cross_pc_pairs_need_a_private_fallthrough(self):
        first, second = ['add w9, w9, #1', 'str s16, [x4]'], ['str s17, [x4, #4]', 'add w3, w3, #1']
        self.assertEqual(self.pair(first, second)[1], [0])
        reentry = {**self.MEMBER, 'engine_reentry': {'entry_rva': 0x100}}
        other = {'transfer': 'template', 'engine_region': {'entry_rva': 0x104, 'cold_offset': 8}}
        for name, kwargs in (
                ('dispatch entry', dict(entries={0x104})),
                ('branch to the PC', dict(outside=('b .Lg_00000104',))),
                ('branch to the end', dict(outside=('cbz w0, .Lge_00000100',))),
                ('referenced label', dict(outside=('b .Lsr_promoted_104',))),
                ('not adjacent', dict(pcs=((0x100, 4), (0x108, 4)))),
                ('no cold copy', dict(records=[self.MEMBER, {'transfer': 'template',
                                                             'engine_region': {'entry_rva': 0x100}}])),
                ('re-entry member', dict(records=[self.MEMBER, reentry])),
                ('other region', dict(records=[self.MEMBER, other])),
                ('control transfer', dict(records=[self.MEMBER, {**self.MEMBER, 'transfer': 'branch'}])),
                ('independent', dict(records=[{'transfer': 'template'}, self.MEMBER]))):
            with self.subTest(name):
                labelled = ['.Lsr_promoted_104:', *second]
                self.assertEqual(self.pair(first, labelled, **kwargs), ([first, labelled], []))

    TEMPORARY_FOLDS = (
        (('movz w4, #0', 'csel w9, w4, w9, ne'), ('csel w9, wzr, w9, ne',)),
        (('movz w4, #0', 'csel w9, w9, w4, ne'), ('csel w9, w9, wzr, ne',)),
        (('movz w4, #1', 'csel w3, w4, w3, eq'), ('csinc w3, w3, wzr, ne',)),
        (('movz w4, #1', 'csel w3, w2, w4, lt'), ('csinc w3, w2, wzr, lt',)),
        (('movn w4, #0', 'csel w3, w4, w1, hi'), ('csinv w3, w1, wzr, ls',)),
        (('mov w4, #-1', 'csel w3, w1, w4, hi'), ('csinv w3, w1, wzr, hi',)),
        (('ldr w4, [x28, w8, uxtw]', 'mov w3, w4'), ('ldr w3, [x28, w8, uxtw]',)),
        (('ldrsh w4, [x12, #2]', 'mov w0, w4'), ('ldrsh w0, [x12, #2]',)),
        (('movz w5, #7', 'mvn w3, w5'), ('movn w3, #7',)),
        (('movz w5, #0x12, lsl #16', 'mvn w3, w5'), ('movn w3, #18, lsl #16',)),
        (('add w6, w1, #4', 'add w8, w6, #8'), ('add w8, w1, #12',)),
        (('add w6, w1, #4', 'sub w8, w6, #4'), ('mov w8, w1',)),
        (('sub w6, w1, #4', 'sub w8, w6, #8'), ('sub w8, w1, #12',)),
        (('add w6, w1, #1, lsl #12', 'sub w8, w6, #1'), ('add w8, w1, #4095',)),
        (('add x12, x28, w8, uxtw', 'ldr s16, [x12]'), ('ldr s16, [x28, w8, uxtw]',)),
        (('add x12, x28, w8, uxtw', 'str w0, [x12]'), ('str w0, [x28, w8, uxtw]',)),
        (('add x12, x28, w8, uxtw', 'ldrb w12, [x12]'), ('ldrb w12, [x28, w8, uxtw]',)),
        (('add x12, x28, x8', 'strh w1, [x12]'), ('strh w1, [x28, x8]',)),
        (('orr w5, wzr, #0x00000001', 'csel w3, w5, w3, ne'), ('csinc w3, w3, wzr, eq',)),
        (('orr w5, wzr, #0x0000ff00', 'mvn w3, w5'), ('movn w3, #65280',)),
        (('add w8, w0, #0', 'ldr w2, [x28, w8, uxtw]'), ('ldr w2, [x28, w0, uxtw]',)),
        (('mov w8, w1', 'str w0, [x28, w8, uxtw]'), ('str w0, [x28, w1, uxtw]',)),
        (('add w8, w3, #0', 'ldr s16, [x28, w8, uxtw]'), ('ldr s16, [x28, w3, uxtw]',)),
    )

    def test_dead_scratch_temporaries_fold_into_their_consumer(self):
        for before, after in self.TEMPORARY_FOLDS:
            with self.subTest(before=before):
                self.assertEqual(scratch_temporaries((*before, 'nop')), ((*after, 'nop'), True))
        conditional = ('b.eq .Lsr_cond_skip_1', 'add w8, w0, w2, asr #1',
                       'ldr w4, [x28, w8, uxtw]', 'mov w10, w4', '.Lsr_cond_skip_1:')
        self.assertEqual(scratch_temporaries(conditional)[0],
                         (*conditional[:2], 'ldr w10, [x28, w8, uxtw]', conditional[-1]))
        near = (
            ('movz w4, #2', 'csel w3, w4, w3, ne'),            # no single-instruction form
            ('movz w4, #0', 'csel w3, w4, w4, ne'),            # both arms
            ('movz w4, #0', 'csel w3, w4, w3, ne', 'mov w0, w4'),  # temporary still read
            ('movz w0, #0', 'csel w3, w0, w3, ne'),            # guest home, not scratch
            ('movz w4, #0', 'csel x3, x4, x3, ne'),            # width mismatch
            ('ldr w4, [x12], #4', 'mov w3, w4'),              # writeback
            ('ldr w4, [x12]', 'mov x3, x4'),                  # width change
            ('movz w5, #7', 'mvn w3, w5', 'str w5, [x12]'),
            ('add w6, w1, #4', 'add w8, w6, #8', 'add w0, w6, w8'),
            ('add w6, w1, #0xfff', 'add w8, w6, #2'),          # sum not encodable
            ('add w6, w1, #4', 'add w8, w1, #8'),              # not a chain
            ('add x12, x28, w8, uxtw', 'ldr w0, [x12]', 'brk #32800'),  # trap reads x12
            ('add x12, x28, w8, uxtw', 'str x12, [x12]'),     # stores the address
            ('add x12, x28, w8, uxtw', 'ldp w0, w1, [x12]'),  # no register-offset LDP
            ('add x12, x28, x8, uxtw', 'ldr w0, [x12]'),
            ('add x12, x28, w8, uxtw', '.Lx:', 'ldr w0, [x12]'),
            ('orr w5, wzr, #0x00000007', 'csel w3, w5, w3, ne'),
            ('add w8, w0, #0', 'str w8, [x28, w8, uxtw]'),   # stores the copy
            ('add w8, w0, #0', 'ldr w2, [x28, w8, uxtw]', 'add w1, w8, #1'),
            ('mov w8, w1', 'ldr w2, [x8, w8, uxtw]'),         # index is also the base
        )
        for lines in near:
            with self.subTest(lines=lines):
                self.assertEqual(scratch_temporaries(lines), (lines, False))

    def test_region_members_keep_scratch_live_at_exit(self):
        lines = ('movz w4, #0', 'csel w9, w4, w9, ne')
        self.assertEqual(scratch_temporaries(lines, independent=False), (lines, False))
        overwritten = (*lines, 'movz w4, #3', 'add w0, w0, w4')
        self.assertEqual(scratch_temporaries(overwritten, independent=False)[0],
                         ('csel w9, wzr, w9, ne', *overwritten[2:]))
        self.assertEqual(apply_body_rules(lines, 0x1000, {SCRATCH_TEMPORARY_RULE},
                                          independent=False), (lines, ()))

    def test_temporary_folds_execute_like_the_original(self):
        from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc
        from armport.sr_target_exec import assemble_template
        from armport.sr_template_core import TemplateResult
        memory, code = 0x100000, 0x10000

        def run(lines, registers, flags, temporary):
            emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            emulator.mem_map(code, 0x1000)
            emulator.mem_map(memory, 0x10000)
            emulator.mem_write(memory, bytes((i * 37) & 0xff for i in range(0x10000)))
            assembled = assemble_template(TemplateResult(lines=tuple(lines)))
            data = bytes(assembled.code[:assembled.template_size])
            emulator.mem_write(code, data)
            for number, value in registers.items():
                emulator.reg_write(getattr(arm64_const, f'UC_ARM64_REG_X{number}'), value)
            emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, flags << 28)
            try:
                emulator.emu_start(code, code + len(data))
                fault = None
            except UcError as error:
                # Both forms stop at their one access with the same state.
                fault = str(error)
            live = [n for n in range(31) if n != temporary]
            return (fault, [emulator.reg_read(getattr(arm64_const, f'UC_ARM64_REG_X{n}')) for n in live],
                    emulator.reg_read(arm64_const.UC_ARM64_REG_V16),
                    bytes(emulator.mem_read(memory, 0x10000)))

        for before, after in self.TEMPORARY_FOLDS:
            # The folded temporary is dead; a consumer writing it is compared.
            temporary = int(before[0].split()[1][1:-1])
            if after[0].split()[1][1:-1] == str(temporary):
                temporary = None
            for seed in range(3):
                registers = {n: (0x9e3779b97f4a7c15 * (n + 7 * seed + 1)) & 0xffffffffffffffff
                             for n in range(29)}
                for n in (0, 1, 2, 3, 9):
                    registers[n] = (0xfffffffe, 7, 0x80000000, 0, 0xffff)[(n + seed) % 5]
                registers.update({8: 0x4c + 4 * seed, 12: memory + 0x80, 28: memory})
                for flags in range(16):
                    with self.subTest(before=before, seed=seed, flags=flags):
                        self.assertEqual(run(before, registers, flags, temporary),
                                         run(after, registers, flags, temporary))

    RETURN_CORE = ('add x12, x28, w27, uxtw', 'ldp w19, w16, [x12]', 'add w27, w27, #8',
                   'ldr w17, [x29, #16]', 'eor w17, w17, w16')

    def returns(self, rva, guest, condition=None, core=None):
        core = (*(core or self.RETURN_CORE), f'cbnz w17, .Lsr_ret_mismatch_{rva:08x}',
                'ldp x29, x30, [sp], #32', 'ret')
        if condition is None:
            return core
        skip = f'.Lsr_cond_skip_{guest:08x}'
        return (f'b.{condition} {skip}', *core, f'{skip}:')

    def test_return_tails_group_identical_returns(self):
        bodies = {2: (self.returns(0x1008, 0x10001008, 'ne'), 0x1008, 0x10001008),
                  5: (self.returns(0x1014, 0x10001014, 'le'), 0x1014, 0x10001014),
                  7: (self.returns(0x101c, 0x1000101c), 0x101c, 0x1000101c),
                  9: (self.returns(0x1024, 0x10001024, core=('add w27, w27, #4', 'ldr w16, [x12]',
                                                            'ldr w17, [x29, #16]', 'eor w17, w17, w16')),
                      0x1024, 0x10001024)}
        replaced, tails, unused = share_return_tails(bodies)
        tail = 'sr_ret_tail_00001008'
        self.assertEqual(replaced, {2: (f'b.eq {tail}',), 5: (f'b.gt {tail}',), 7: (f'b {tail}',)})
        self.assertEqual(tails, (f'{tail}:', *self.returns(0x1008, 0x10001008)))
        self.assertEqual(unused, (0x1014, 0x101c))
        source = ('.Lg_00001008:', *replaced[2], '.Lge_00001008:', 'ret', *tails, 'brk #5')
        for index, (lines, rva, guest) in bodies.items():
            if index in replaced:
                self.assertEqual(expand_shared_return(replaced[index], rva, guest, source), lines)
        # Expansion needs exactly one branch and a defined tail.
        self.assertIsNone(expand_shared_return((f'b {tail}', 'nop'), 0x101c, 0x1000101c, source))
        self.assertIsNone(expand_shared_return(('b sr_ret_tail_00002000',), 0x101c, 0x1000101c,
                                               source))
        self.assertIsNone(expand_shared_return((f'b {tail}',), 0x101c, 0x1000101c, source[:-3]))

    def test_return_tails_skip_returns_with_labels_traps_or_other_references(self):
        plain = self.returns(0x101c, 0x1000101c)
        for core in ((*self.RETURN_CORE, '.Lx:'), (*self.RETURN_CORE, 'brk #32802'),
                     (*self.RETURN_CORE, 'cbz w1, .Lg_00001000'),
                     (*self.RETURN_CORE, '.word 0x1')):
            with self.subTest(core=core):
                bodies = {1: (self.returns(0x1008, 0x10001008, core=core), 0x1008, 0x10001008),
                          2: (self.returns(0x1010, 0x10001010, core=core), 0x1010, 0x10001010)}
                self.assertEqual(share_return_tails(bodies), ({}, (), ()))
        # The skip label must be this PC's own and close the body.
        odd = ('b.ne .Lsr_cond_skip_10002000', *plain, '.Lsr_cond_skip_10002000:')
        bodies = {1: (odd, 0x1008, 0x10001008), 2: (odd, 0x1010, 0x10001010)}
        self.assertEqual(share_return_tails(bodies), ({}, (), ()))
        # Trusted returns (no mismatch trap) share too, and leave no trap behind.
        trusted = ('add w27, w27, #8', 'ldp x29, x30, [sp], #32', 'ret')
        replaced, tails, unused = share_return_tails({1: (trusted, 0x1008, 0x10001008),
                                                      2: (trusted, 0x1010, 0x10001010)})
        self.assertEqual((len(replaced), unused), (2, ()))

    def test_fall_through_detection(self):
        for lines in (('b .Lg_00001000',), ('ldp x29, x30, [sp], #32', 'ret'), ('br x16',),
                      ('brk #2', '.word 0x10001000'), ('brk #32802',), ('b sr_dispatch_jump',)):
            self.assertTrue(ends_without_fallthrough(lines), lines)
        for lines in ((), ('bl sr_dispatch_call',), ('b.eq .Lx',), ('cbz w1, .Lx',),
                      ('b .Lx', '.Lskip:'), ('.word 0x1',), ('ret', 'nop')):
            self.assertFalse(ends_without_fallthrough(lines), lines)


class SizeOptionExecution(unittest.TestCase):
    """Optimized owners against independent A32 execution (Unicorn)."""

    assemble = function_tests.CoalescedReturnExecutionTests.assemble
    target = function_tests.CoalescedReturnExecutionTests.target
    compare_arm = function_tests.CoalescedReturnExecutionTests.compare_arm
    library_for_calls = function_tests.CoalescedReturnExecutionTests.library_for_calls

    PROGRAMS = (
        ['push {r4, r5, r6, lr}', 'ldm r0, {r2, r3, r12}', 'ldrd r4, r5, [r0, #8]',
         'stm r1, {r2, r3, r4}', 'add r0, r4, r5', 'pop {r4, r5, r6, pc}'],
        ['push {r4-r11, lr}', 'ldmib r0!, {r4-r9}', 'strd r4, r5, [r1, #-8]',
         'stmdb r1!, {r6-r9}', 'mov r0, r1', 'pop {r4-r11, pc}'],
        ['ldr r2, [r0]', 'ldr r3, [r0, #4]', 'str r3, [r1]', 'str r2, [r1, #4]',
         'cmp r2, r3', 'movgt r0, r2', 'bx lr'],
        ['ldr r2, [r0]', 'cmp r2, r1', 'moveq r3, #0', 'movne r3, #1', 'mvnhi r12, #7',
         'ldrne r2, [r0, #8]', 'add r0, r2, r3', 'add r0, r0, r12', 'bx lr'],
    )

    def emit(self, lines, options, returns=None, facts=None, count=None, **emitter):
        """``count`` instructions own PCs; later words are literal data."""
        code = assemble_arm(lines)
        words = list(struct.unpack('<' + 'I' * (len(code) // 4), code))[:count]
        owner = function_tests._function(0, 0x1400, words,
                                         returns=returns or {0x1400 + 4 * len(words) - 4})
        self.literals = code[4 * len(words):]
        resolver = _Resolver(EmitLibrary('x', Path('x'), Path('x'), Path('x'), BASE), [owner], {}, {})
        resolver.build()
        emitter_options = dict(engine_lowering_version='region-v2',
                               guest_facts=({'size_options': tuple(options)} if options else {}) | (facts or {})
                               or None, **emitter)
        census = {(pc.isa, pc.encoding.hex(), None): dict(
            instance_key=dict(isa=pc.isa, encoding=pc.encoding.hex(), it_cond=None),
            form_key=dict(base_mnemonic=decode(pc.isa, pc.encoding, BASE + pc.rva).mnemonic))
            for pc in owner.pcs}
        FunctionEmitter(resolver, owner, census, product_registry(), get_sr_contract(),
                         **emitter_options).discover()
        emitted = FunctionEmitter(resolver, owner, census, product_registry(), get_sr_contract(),
                                   **emitter_options).emit()
        text, symbols = self.assemble([owner], resolver, emitter_options=emitter_options,
                                      handler_rvas=[pc.rva for pc in owner.pcs])
        return owner, emitted, text, symbols

    def memory(self, seed):
        words = [(0x9e3779b9 * (seed + i + 1)) & 0xffffffff for i in range(64)]
        return [(0x8c00, struct.pack('<64I', *words))]

    def test_every_option_set_matches_arm(self):
        sets = ((), SAFE_SIZE, (*SAFE_SIZE, 'trusted-returns'),
                (*SAFE_SIZE, 'trusted-returns', 'ldar-alignment-checks'))
        for program in self.PROGRAMS:
            sizes = []
            for options in sets:
                with self.subTest(program=program[0], options=options):
                    owner, emitted, text, symbols = self.emit(program, options)
                    sizes.append(len(text))
                    for seed in range(3):
                        self.compare_arm([owner], 0x1400, text, symbols, [0x8c40, 0x8d80, seed],
                                         memory=self.memory(seed))
                    rules = {rule for record in emitted.records
                             for rule in record.get('engine_lowering', {}).get('rules', ())}
                    self.assertEqual(TRUSTED_RETURN_RULE in rules, 'trusted-returns' in options)
                    if 'trusted-returns' in options:
                        self.assertNotIn('ldr w17, [x29, #16]', emitted.text)
            self.assertEqual(sizes, sorted(sizes, reverse=True))
            self.assertLess(sizes[-1], sizes[0])

    VFP_PROGRAM = ['vldr s1, [r0]', 'vldr s14, [r0, #4]', 'vadd.f32 s2, s1, s14', 'vstr s2, [r1]',
                   'vstr s14, [r1, #8]', 'vld1.32 {d1[1]}, [r0:32]', 'vst1.32 {d1[0]}, [r1:32]',
                   'vmov r0, s2', 'vmov s5, r2', 'vstr s5, [r1, #12]', 'bx lr']

    def compare_vfp(self, owner, text, symbols, inputs, memory, nzcv=0xa):
        """Core registers, Q0-Q15 and memory against A32 with VFP enabled."""
        from unicorn import UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, Uc
        from unicorn import arm_const
        source = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        source.mem_map(BASE, 0x100000)
        source.mem_map(0x8000, 0x1000)
        for pc in owner.pcs:
            source.mem_write(BASE + pc.rva, pc.encoding)
        target = self.target(text)
        target.mem_map(0xa0000, 0x1000)  # thread context (FPSCR image)
        if getattr(self, 'literals', b''):
            # Literal pools are guest image data in both machines.
            end = BASE + owner.pcs[-1].rva + 4
            source.mem_write(end, self.literals)
            target.mem_map(BASE, 0x100000)
            target.mem_write(end, self.literals)
        target.reg_write(arm64_const.UC_ARM64_REG_X15, 0xa0000)
        for address, data in memory:
            source.mem_write(address, data)
            target.mem_write(address, data)
        source.reg_write(arm_const.UC_ARM_REG_CPSR, nzcv << 28 | 0x10)
        target.reg_write(arm64_const.UC_ARM64_REG_NZCV, nzcv << 28)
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
        mask = (1 << 64) - 1
        for n in range(16):
            value = (0x3f800000 + n * 0x10001) * 0x0001000000010000000100000001
            source.reg_write(getattr(arm_const, f'UC_ARM_REG_D{2 * n}'), value & mask)
            source.reg_write(getattr(arm_const, f'UC_ARM_REG_D{2 * n + 1}'), value >> 64)
            target.reg_write(getattr(arm64_const, f'UC_ARM64_REG_Q{n}'), value)
        source.emu_start(BASE + 0x1400, BASE + 0x800, count=5000)
        target.emu_start(symbols[f'sr_f_{BASE + 0x1400:08x}'], symbols['finish'], count=30000)
        self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_PC), symbols['finish'])
        for i in range(13):
            self.assertEqual(target.reg_read(host(i)),
                             source.reg_read(getattr(arm_const, f'UC_ARM_REG_R{i}')), f'r{i}')
        for n in range(16):
            self.assertEqual(target.reg_read(getattr(arm64_const, f'UC_ARM64_REG_Q{n}')),
                             source.reg_read(getattr(arm_const, f'UC_ARM_REG_D{2 * n}'))
                             | source.reg_read(getattr(arm_const, f'UC_ARM_REG_D{2 * n + 1}')) << 64,
                             f'q{n}')
        self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_NZCV),
                         source.reg_read(arm_const.UC_ARM_REG_CPSR) & 0xf0000000)
        self.assertEqual(bytes(target.mem_read(0x8000, 0x1000)), bytes(source.mem_read(0x8000, 0x1000)))

    def test_fp_alignment_checks_become_ordered_word_transfers(self):
        sizes = []
        for options in ((), SAFE_SIZE, (*SAFE_SIZE, 'ldar-alignment-checks')):
            with self.subTest(options=options):
                owner, emitted, text, symbols = self.emit(self.VFP_PROGRAM, options)
                sizes.append(len(text))
                for seed in range(3):
                    self.compare_vfp(owner, text, symbols, [0x8c40 + 4 * seed, 0x8d80, 0x40490fdb + seed,
                                                           *range(3, 13)], self.memory(seed))
                ldar = 'ldar-alignment-checks' in options
                self.assertEqual('stlr w17, [x12]' in emitted.text, ldar)
                self.assertEqual('ldar w17, [x12]' in emitted.text, ldar)
        self.assertEqual(sizes, sorted(sizes, reverse=True))
        self.assertLess(sizes[2], sizes[1])

    LITERALS = ['vldr s14, [r0]', 'vldr s3, 1f', 'vmul.f32 s14, s14, s3', 'vstr s14, [r1]',
                'vldr s13, [r0, #4]', 'vldr s5, 2f', 'vmul.f32 s13, s13, s5', 'vstr s13, [r1, #4]',
                'vldrne d2, 3f', 'vldr s1, 2f', 'vmov r0, s1', 'bx lr', '.p2align 3',
                '1: .float 0.0', '2: .float 1.5', '3: .double 0.1']

    def test_patch_safe_vfp_literals_fold_their_address_and_load_the_word(self):
        sizes = []
        for safe in (False, True):
            owner, emitted, text, symbols = self.emit(
                self.LITERALS, SAFE_SIZE, facts={'patch_safe_image_constants': safe} if safe else None,
                count=12, vfp_alignment='host')
            sizes.append(len(text))
            rows = {record['rva']: record for record in emitted.records}
            literal_pcs = (0x1404, 0x1414, 0x1420, 0x1424)
            for rva in literal_pcs:
                self.assertEqual('image-constant' in rows[rva].get('engine_lowering', {}).get('rules', ()),
                                 safe)
                self.assertNotIn('folded_words', rows[rva])
            for seed, nzcv in ((0, 0xa), (1, 0x4)):  # vldrne taken, then skipped
                self.compare_vfp(owner, text, symbols, [0x8c40, 0x8d80, *range(2, 13)],
                                 self.memory(seed), nzcv)
        self.assertLess(sizes[1], sizes[0])

    def test_shared_return_tails_match_arm_on_every_return(self):
        sizes = []
        for options in ((), SAFE_SIZE):
            # Word-aligned SP: no per-PC alignment trap stays in the epilogue.
            owner, emitted, text, symbols = self.emit(MULTI_RETURN, options, MULTI_RETURN_PCS,
                                                      {'stack_alignment': True})
            sizes.append(len(text))
            for value in (0, 4, 9, 0xffffffff):
                self.compare_arm([owner], 0x1400, text, symbols, [value, 0x8d80, 3],
                                 memory=self.memory(value & 7))
            shared = {record['rva'] for record in emitted.records
                      if SHARED_RETURN_RULE in record.get('engine_lowering', {}).get('rules', ())}
            self.assertEqual(shared, MULTI_RETURN_PCS if options else set())
            self.assertEqual(emitted.text.count('\nret\n'), 1 if options else 3)
            self.assertEqual(emitted.text.count('.Lsr_ret_mismatch_'), 2 if options else 6)
        self.assertLess(sizes[1], sizes[0])

    def test_misaligned_block_stops_at_a_mapped_alignment_trap(self):
        _, emitted, text, symbols = self.emit(self.PROGRAMS[0], SAFE_SIZE)
        self.assertIn('brk #32802', emitted.text)
        self.assertNotIn('brk #32800', emitted.text)
        for base in (0x8c42, 0x8c41):
            target = self.target(text)
            target.reg_write(arm64_const.UC_ARM64_REG_X0, base)
            target.reg_write(arm64_const.UC_ARM64_REG_X1, 0x8d80)
            target.reg_write(arm64_const.UC_ARM64_REG_X10, BASE + 0x800)
            target.reg_write(arm64_const.UC_ARM64_REG_X30, symbols['finish'])
            with self.assertRaises(UcError):
                target.emu_start(symbols[f'sr_f_{BASE + 0x1400:08x}'], symbols['finish'], count=2000)
            pc = target.reg_read(arm64_const.UC_ARM64_REG_PC)
            self.assertEqual(int.from_bytes(target.mem_read(pc, 4), 'little'),
                             0xd4200000 | (0x8022 << 5))
            self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_X12), base)

    def test_fall_off_trap_stays_after_calls_and_branches_to_the_end_label(self):
        for options, expected in (((), 1), (SAFE_SIZE, 0)):
            _, emitted, _, _ = self.emit(self.PROGRAMS[2], options)
            self.assertEqual(emitted.text.count('brk #2\n'), expected)
        # A packet ending in a call can return into bytes it does not own.
        _, emitted, _, _ = self.emit(['push {r4, lr}', 'blx r3'], SAFE_SIZE)
        self.assertEqual(emitted.text.count('brk #2\n'), 1)


class SizeOptionStructuralAudit(unittest.TestCase):
    _product_fixture = verify_tests.SrStructuralVerifierTests._product_fixture

    def audit(self, root, owner, emitted, entries, size_options, stack_alignment=False):
        from armport.sr_verify_struct import _InstructionMapContract, _verify_structural_function
        context = (SimpleNamespace(name='fixture', image_base=0x10000000), root, root,
                   {owner.function_id: owner}, None, _InstructionMapContract('embedded', None),
                   {owner.function_id: entries}, {row['symbol'] for row in entries}, {},
                   dict(version='region-v2', contract=lowering_contract('region-v2')),
                   False, None, None, None, stack_alignment, False, frozenset(size_options))
        return _verify_structural_function((emitted.symbol, emitted.records), context)[0]

    def test_each_mapped_trap_lies_in_the_host_range_of_the_pc_its_word_named(self):
        from armport.sr_engine_observation import observation_records
        raw = assemble_arm(SizeOptionExecution.PROGRAMS[0] + ['ldm r1, {r2, r3}', 'bx lr'])
        words = [int.from_bytes(raw[i:i + 4], 'little') for i in range(0, len(raw), 4)]
        traps = {}
        for options in ((), ('mapped-alignment-traps',)):
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / 'functions').mkdir()
                _, emitted, _, obj, _, _ = self._product_fixture(
                    root / 'functions', 0x1000, words, {0x1000 + len(raw) - 4},
                    engine_lowering_version='region-v2', range_optimizer_version='v2',
                    guest_facts={'size_options': options} if options else None)
                from elftools.elf.elffile import ELFFile
                with obj.open('rb') as stream:
                    text = ELFFile(stream).get_section_by_name('.text').data()
                spans = [span for record in emitted.records for span in observation_records(record)]
                found = []
                for offset in range(0, len(text), 4):
                    word = int.from_bytes(text[offset:offset + 4], 'little')
                    if word == 0xd4200000 | (0x8020 << 5):
                        found.append(int.from_bytes(text[offset + 4:offset + 8], 'little'))
                    elif word == 0xd4200000 | (0x8022 << 5):
                        owner, = [span['guest_pc'] for span in spans
                                  if span['host_start'] <= offset < span['host_end']]
                        found.append(owner)
                traps[options] = sorted(found)
        self.assertTrue(traps[()])
        self.assertEqual(traps[()], traps[('mapped-alignment-traps',)])

    def test_b2_regenerates_declared_rewrites_and_rejects_undeclared_ones(self):
        raw = assemble_arm(['push {r4, r5, lr}', 'ldm r0, {r1, r2}', 'pop {r4, r5, pc}'])
        words = [int.from_bytes(raw[i:i + 4], 'little') for i in range(0, len(raw), 4)]
        for options in ((*SAFE_SIZE, 'trusted-returns'),
                        (*SAFE_SIZE, 'trusted-returns', 'ldar-alignment-checks')):
            with self.subTest(options=options), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / 'functions').mkdir()
                owner, emitted, _, _, entries, _ = self._product_fixture(
                    root / 'functions', 0x1000, words, {0x1008}, engine_lowering_version='region-v2',
                    range_optimizer_version='v2', guest_facts={'size_options': options})
                ret = emitted.records[-1]
                self.assertIn(TRUSTED_RETURN_RULE, ret['engine_lowering']['rules'])
                accepted = self.audit(root, owner, emitted, entries, options)
                self.assertEqual(accepted.total, 0, accepted.first)
                # A library that does not declare the options gets no rewrite.
                rejected = self.audit(root, owner, emitted, entries, ())
                self.assertGreater(rejected.counts['return_binding'], 0)
                undeclared = self.audit(root, owner, emitted, entries, ('trusted-returns',))
                self.assertGreater(undeclared.total, 0)


    def test_b2_replays_fp_ldar_rewrites(self):
        raw = assemble_arm(SizeOptionExecution.VFP_PROGRAM)
        words = [int.from_bytes(raw[i:i + 4], 'little') for i in range(0, len(raw), 4)]
        options = (*SAFE_SIZE, 'ldar-alignment-checks')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'functions').mkdir()
            owner, emitted, _, _, entries, _ = self._product_fixture(
                root / 'functions', 0x1000, words, {0x1000 + len(raw) - 4},
                engine_lowering_version='region-v2', range_optimizer_version='v2',
                guest_facts={'size_options': options})
            self.assertIn('stlr w17, [x12]', emitted.text)
            accepted = self.audit(root, owner, emitted, entries, options)
            self.assertEqual(accepted.total, 0, accepted.first)
            undeclared = self.audit(root, owner, emitted, entries, SAFE_SIZE)
            self.assertGreater(undeclared.total, 0)

    def test_b2_expands_shared_return_tails_only_when_declared(self):
        raw = assemble_arm(MULTI_RETURN)
        words = [int.from_bytes(raw[i:i + 4], 'little') for i in range(0, len(raw), 4)]
        returns = {rva - 0x400 for rva in MULTI_RETURN_PCS}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'functions').mkdir()
            owner, emitted, _, _, entries, _ = self._product_fixture(
                root / 'functions', 0x1000, words, returns, engine_lowering_version='region-v2',
                range_optimizer_version='v2',
                guest_facts={'size_options': SAFE_SIZE, 'stack_alignment': True})
            shared = [record for record in emitted.records
                      if SHARED_RETURN_RULE in record.get('engine_lowering', {}).get('rules', ())]
            self.assertEqual(len(shared), 3)
            accepted = self.audit(root, owner, emitted, entries, SAFE_SIZE, stack_alignment=True)
            self.assertEqual(accepted.total, 0, accepted.first)
            undeclared = self.audit(root, owner, emitted, entries,
                                    tuple(name for name in SAFE_SIZE if name != 'shared-return-tails'),
                                    stack_alignment=True)
            self.assertEqual(undeclared.counts['return_binding'], 3)


GOT_LIBRARY = """
.syntax unified
.arch armv7-a
.arm
.text
.globl caller
.type caller, %function
caller:
    push {r4, lr}
    ldr r4, .Lgot_off
.Lpic:
    add r4, pc, r4
    ldr r3, .Lslot
    mov lr, pc
    ldr pc, [r4, r3]
    ldr r3, .Lslot
    mov lr, pc
    ldr pc, [r4, r3]
    ldr ip, .Lslot
    mov lr, pc
    ldr pc, [r4, ip]
    mov lr, pc
    ldr pc, [r4, ip]
    pop {r4, pc}
.Lgot_off: .word _GLOBAL_OFFSET_TABLE_-(.Lpic+8)
.Lslot: .word callee(GOT)
.globl callee
.type callee, %function
callee:
    add r0, r0, #7
    bx lr
"""
# Call PCs of ``caller``: r4 (GOT base) survives calls under AAPCS, ip does not.
PROVED_CALLS, IP_AFTER_CALL = (0x11c, 0x128, 0x134), 0x13c


def build_got_library(directory):
    """A UE3-shaped PIC library: -Bsymbolic, no PT_GNU_RELRO, writable .got."""
    import subprocess
    from elftools.elf.elffile import ELFFile
    source = directory / 'got.s'
    source.write_text(GOT_LIBRARY)
    subprocess.run(['arm-linux-gnueabihf-as', '-o', str(source.with_suffix('.o')), str(source)],
                   check=True, capture_output=True)
    library = directory / 'libgot.so'
    subprocess.run(['arm-linux-gnueabihf-ld', '-shared', '-Bsymbolic', '-z', 'norelro',
                    '--hash-style=sysv', '-o', str(library), str(source.with_suffix('.o'))],
                   check=True, capture_output=True)
    with library.open('rb') as stream:
        elf = ELFFile(stream)
        text = elf.get_section_by_name('.text')
        got = elf.get_section_by_name('.got')
        symbols = {item.name: item['st_value'] for item in elf.get_section_by_name('.dynsym').iter_symbols()}
        layout = dict(text=(text['sh_addr'], text.data()), got=(got['sh_addr'], got.data()),
                      segments=[segment['p_type'] for segment in elf.iter_segments()])
    return library, symbols, layout


class ImageCalls(unittest.TestCase):
    assemble = function_tests.CoalescedReturnExecutionTests.assemble
    target = function_tests.CoalescedReturnExecutionTests.target
    compare_arm = function_tests.CoalescedReturnExecutionTests.compare_arm

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.library, self.symbols, self.layout = build_got_library(self.root)
        self.assertNotIn('PT_GNU_RELRO', self.layout['segments'])

    def tearDown(self):
        self.temporary.cleanup()

    def owners(self):
        from armport.sr_call_idioms import bind_source_indirect_calls
        start, data = self.layout['text']
        words = list(struct.unpack('<' + 'I' * (len(data) // 4), data))
        caller_at = (self.symbols['caller'] - start) // 4
        callee_at = (self.symbols['callee'] - start) // 4
        caller = function_tests._function(0, self.symbols['caller'], words[caller_at:caller_at + 15],
                                          returns={self.symbols['caller'] + 56})
        callee = function_tests._function(1, self.symbols['callee'], words[callee_at:callee_at + 2],
                                          returns={self.symbols['callee'] + 4})
        self.assertEqual(bind_source_indirect_calls([caller, callee]), 4)
        resolver = _Resolver(EmitLibrary('libgot.so', self.library, Path('x'), Path('x'), BASE),
                             [caller, callee], {}, {})
        resolver.build()
        return caller, callee, resolver

    def guest_image(self):
        """The loaded image: code, literals and the relocated GOT."""
        from armport.sr_image_constants import ImageWords
        start, data = self.layout['text']
        got_start, got = self.layout['got']
        words = ImageWords(self.library, BASE, writable_got=True)
        relocated = bytearray(got)
        for offset in range(0, len(got), 4):
            value = words.read(BASE + got_start + offset, 4)
            if value is not None:
                relocated[offset:offset + 4] = struct.pack('<I', value)
        return [(BASE + start, data), (BASE + got_start, bytes(relocated))]

    def emit(self, image_words, owners=None):
        caller, callee, resolver = owners or self.owners()
        facts = {'image_words': image_words, 'aapcs_calls': True} if image_words else None
        options = dict(engine_lowering_version='region-v2', guest_facts=facts)
        census = {(pc.isa, pc.encoding.hex(), None): dict(
            instance_key=dict(isa=pc.isa, encoding=pc.encoding.hex(), it_cond=None),
            form_key=dict(base_mnemonic=decode(pc.isa, pc.encoding, BASE + pc.rva).mnemonic))
            for owner in (caller, callee) for pc in owner.pcs}
        for owner in (caller, callee):
            FunctionEmitter(resolver, owner, census, product_registry(), get_sr_contract(),
                             **options).discover()
        emitted = [FunctionEmitter(resolver, owner, census, product_registry(), get_sr_contract(),
                                    **options).emit() for owner in (caller, callee)]
        return (caller, callee, resolver), emitted, options

    def transfers(self, emitted):
        return {record['rva']: record['transfer'] for record in emitted[0].records
                if record['transfer'] in {'image_call', 'dispatch_call'}}

    def test_writable_got_reads_only_relocated_slots(self):
        from armport.sr_image_constants import ImageWords
        got_start, got = self.layout['got']
        slot = next(offset for offset in range(0, len(got), 4)
                    if struct.unpack_from('<I', got, offset)[0] == self.symbols['callee'])
        self.assertIsNone(ImageWords(self.library, BASE).read(BASE + got_start + slot, 4))
        words = ImageWords(self.library, BASE, writable_got=True)
        self.assertEqual(words.read(BASE + got_start + slot, 4), BASE + self.symbols['callee'])
        # The unrelocated GOT header and partial words stay loads.
        self.assertIsNone(words.read(BASE + got_start, 4))
        self.assertIsNone(words.read(BASE + got_start + slot, 2))
        self.assertIsNone(words.read(BASE + got_start + slot + 2, 4))

    def test_proved_got_calls_become_direct_calls_and_match_arm(self):
        from armport.sr_image_constants import ImageWords
        baseline = self.transfers(self.emit(None)[1])
        self.assertEqual(set(baseline.values()), {'dispatch_call'})
        for writable, expected in ((False, set()), (True, set(PROVED_CALLS))):
            owners, emitted, options = self.emit(ImageWords(self.library, BASE, writable_got=writable))
            transfers = self.transfers(emitted)
            self.assertEqual({rva for rva, kind in transfers.items() if kind == 'image_call'}, expected)
            self.assertEqual(transfers[IP_AFTER_CALL], 'dispatch_call')
            calls = [record for record in emitted[0].records if record['transfer'] == 'image_call']
            for record in calls:
                self.assertIn('image-call', record['engine_lowering']['rules'])
                self.assertTrue(record['folded_words'])
                # The GOT base (r4) and the slot offset (r3, or ip) are relied in.
                relied = 1 << 4 | 1 << (12 if record['rva'] == PROVED_CALLS[-1] else 3)
                self.assertEqual(record['fact_regs'] >> 16 & relied, relied)
            text, symbols = self.assemble(list(owners[:2]), owners[2], emitter_options=options)
            for value in (0, 19, 0xfffffff0):
                pcs = self.compare_arm(list(owners[:2]), self.symbols['caller'], text, symbols,
                                       [value], memory=self.guest_image())
                self.assertEqual(pcs.count(BASE + self.symbols['callee']), 4)
            if writable:
                body = emitted[0].text
                self.assertEqual(body.count(f"bl sr_f_{BASE + self.symbols['callee']:08x}"), 3)
                self.assertEqual(body.count('bl sr_dispatch_call'), 1)

    def test_unprovable_targets_keep_dispatch(self):
        from armport.sr_image_constants import ImageWords
        real = ImageWords(self.library, BASE, writable_got=True)
        for name, change in (('thumb bit', 1), ('not an entry', 4)):
            def read(guest, size, signed=False, change=change):
                value = real.read(guest, size, signed)
                return value + change if value == BASE + self.symbols['callee'] else value
            with self.subTest(name):
                _, emitted, _ = self.emit(SimpleNamespace(read=read))
                self.assertEqual(set(self.transfers(emitted).values()), {'dispatch_call'})

    def test_b2_rederives_image_calls_and_rejects_undeclared_ones(self):
        from armport.sr_assembly import _attach_host_ranges
        from armport.sr_program import entry_symbol
        from armport.sr_image_constants import ImageWords
        from armport.sr_size_rewrites import IMAGE_WORDS_CONTRACT
        from armport.sr_verify_struct import _InstructionMapContract, _verify_structural_function
        import subprocess
        owners, emitted, _ = self.emit(ImageWords(self.library, BASE, writable_got=True))
        caller, callee, resolver = owners
        functions = self.root / 'functions'
        functions.mkdir()
        entries = {}
        for owner, item in zip((caller, callee), emitted):
            for record in item.records:
                record.update(symbol=item.symbol, function=owner.function_id)
            source = functions / f'{item.symbol}.s'
            source.write_text(item.text)
            subprocess.run(['aarch64-linux-gnu-as', '-march=armv8-a', '-o',
                            str(source.with_suffix('.o')), str(source)], check=True, capture_output=True)
            _attach_host_ranges(functions, item.records)
            entries[owner.function_id] = [{'symbol': entry_symbol(BASE + owner.entries[0][0]),
                                           'rva': owner.entries[0][0]}]
        library = EmitLibrary('libgot.so', self.library, Path('x'), Path('x'), BASE)
        declared = {'contract': IMAGE_WORDS_CONTRACT, 'writable_got': True}

        def audit(options, image_words):
            context = (library, self.root, self.root, {caller.function_id: caller}, resolver,
                       _InstructionMapContract('embedded', None), entries,
                       {row['symbol'] for rows in entries.values() for row in rows},
                       {rva: resolver.pc_isa[rva] for rva in resolver.entries},
                       dict(version='region-v2', contract=lowering_contract('region-v2')),
                       False, None, None, None, False, False, frozenset(options), image_words)
            return _verify_structural_function((emitted[0].symbol, emitted[0].records), context)[0]

        accepted = audit({'image-words', 'writable-got-words'}, declared)
        self.assertEqual(accepted.total, 0, accepted.first)
        for options, image_words in (({'image-words'}, None),
                                     (set(), declared),
                                     ({'image-words'}, {**declared, 'writable_got': False})):
            with self.subTest(options=options, image_words=image_words):
                rejected = audit(options, image_words)
                self.assertEqual(rejected.counts['product_transfer_binding'], len(PROVED_CALLS))


if __name__ == '__main__':
    unittest.main()
