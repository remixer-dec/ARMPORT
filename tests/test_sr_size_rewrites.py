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
from armport.sr_function import EmitLibrary, _FunctionEmitter, _Resolver, product_registry
from armport.sr_guest_optimizations import (DEFAULT_OPTIMIZATIONS, OPTIMIZATIONS,
                                            OPTION_PROPERTIES, option_disclaimers)
from armport.sr_size_rewrites import (LDAR_RULE, MAPPED_TRAP_RULE, PAIRED_WORD_RULE,
                                      TRUSTED_RETURN_RULE, apply_body_rules,
                                      ends_without_fallthrough, ldar_alignment_checks,
                                      mapped_alignment_traps, paired_word_transfers)
from tests.test_sr_guest_optimizations import assemble_arm

BASE = function_tests.BASE
SAFE_SIZE = ('unreachable-fall-off-traps', 'paired-word-transfers', 'mapped-alignment-traps')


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
        lines, rules = apply_body_rules((*own, 'ldr w1, [x12]', 'ldr w2, [x12, #4]'), 0x10001000,
                                        {LDAR_RULE, PAIRED_WORD_RULE, MAPPED_TRAP_RULE})
        self.assertEqual((lines, rules), (('ldar w1, [x12]', 'ldr w2, [x12, #4]'), (LDAR_RULE,)))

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
    )

    def emit(self, lines, options):
        code = assemble_arm(lines)
        owner = function_tests._function(0, 0x1400, list(struct.unpack('<' + 'I' * (len(code) // 4), code)),
                                         returns={0x1400 + len(code) - 4})
        resolver = _Resolver(EmitLibrary('x', Path('x'), Path('x'), Path('x'), BASE), [owner], {}, {})
        resolver.build()
        emitter_options = dict(engine_lowering_version='region-v2',
                               guest_facts={'size_options': tuple(options)} if options else None)
        census = {(pc.isa, pc.encoding.hex(), None): dict(
            instance_key=dict(isa=pc.isa, encoding=pc.encoding.hex(), it_cond=None),
            form_key=dict(base_mnemonic=decode(pc.isa, pc.encoding, BASE + pc.rva).mnemonic))
            for pc in owner.pcs}
        _FunctionEmitter(resolver, owner, census, product_registry(), get_sr_contract(),
                         **emitter_options).discover()
        emitted = _FunctionEmitter(resolver, owner, census, product_registry(), get_sr_contract(),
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

    def audit(self, root, owner, emitted, entries, size_options):
        from armport.sr_verify_struct import _InstructionMapContract, _verify_structural_function
        context = (SimpleNamespace(name='fixture', image_base=0x10000000), root, root,
                   {owner.function_id: owner}, None, _InstructionMapContract('embedded', None),
                   {owner.function_id: entries}, {row['symbol'] for row in entries}, {},
                   dict(version='region-v2', contract=lowering_contract('region-v2')),
                   False, None, None, None, False, False, frozenset(size_options))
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
            _FunctionEmitter(resolver, owner, census, product_registry(), get_sr_contract(),
                             **options).discover()
        emitted = [_FunctionEmitter(resolver, owner, census, product_registry(), get_sr_contract(),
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
        from armport.sr_function import _attach_host_ranges, entry_symbol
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
