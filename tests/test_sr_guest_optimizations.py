"""Source-fact rewrites (T2/T3/T6/T4): analysis facts and independent ARM state.

Translated bodies run natively; Unicorn runs the ARM32 source. Every
architectural value is compared, except flags the AAPCS liveness proves dead
at the end of the sequence.
"""
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
import subprocess
import tempfile
import unittest

from elftools.elf.elffile import ELFFile

from armport.sr_function import product_registry
from armport.sr_guest_flags import (ALL, C, N, V, Z, FlagSummaries, analyze_function,
                                    flag_effects)
from armport.sr_guest_optimizations import (drop_dead_flag_save, drop_stack_alignment,
                                            stack_word_aligned, strip_fp_status)
from armport.sr_memory_alignment import memory_alignment_guard
from armport.sr_template_core import TemplateContext, TemplateInstance, TemplateResult
from armport.sr_templates_ctl import bind_control, control_template, decode_instance
from armport.sr_fp_status_asm import fp_status_lines
from armport.sr_target_exec import (NativeTargetExecutor, assemble_template,
                                    build_native_executor, deterministic_selftest_state)

BASE = 0x10000000
START = 0x1000


def assemble_arm(lines):
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory)/'source.s'
        source.write_text('.syntax unified\n.arch armv7-a\n.fpu neon-vfpv4\n.arm\n.text\n'
                          + '\n'.join(lines) + '\n')
        subprocess.run(['arm-linux-gnueabihf-as', '-o', str(source.with_suffix('.o')), str(source)],
                       check=True, capture_output=True)
        with source.with_suffix('.o').open('rb') as stream:
            return ELFFile(stream).get_section_by_name('.text').data()


def function_of(code, *, returns=(), call_branches=(), count=None):
    pcs = [SimpleNamespace(rva=START+offset, isa='A32', size=4, encoding=code[offset:offset+4],
                           it_cond=None, ownership='owned_packet')
           for offset in range(0, 4 * count if count else len(code), 4)]
    function = SimpleNamespace(ordinal=0, function_id='f0', symbol='f', pcs=pcs,
                               entries=[(START, 'arm', 'entry')],
                               returns=set(returns), call_branches=set(call_branches),
                               indirect_call_idioms=set(), jump_tables={}, tail_edges={})
    resolver = SimpleNamespace(library=SimpleNamespace(image_base=BASE), plt={}, entries={},
                               extra_entries={}, guest=lambda rva: BASE + rva)
    return function, resolver


def decoded(pc):
    return decode_instance(TemplateInstance('A32', pc.encoding, None, {}), BASE+pc.rva)


class FlagFacts(unittest.TestCase):
    def effects(self, text):
        code = assemble_arm([text])
        return flag_effects(decode_instance(TemplateInstance('A32', code, None, {}), BASE+START))

    def test_instruction_effects_follow_the_arm_pseudocode(self):
        self.assertEqual(self.effects('ands r4, r1, r0'), (0, N | Z))
        self.assertEqual(self.effects('ands r4, r1, #0xff000000'), (0, N | Z | C))
        self.assertEqual(self.effects('tst r1, r0, lsl #3'), (0, N | Z | C))
        self.assertEqual(self.effects('tst r1, r0, lsl r2'), (0, N | Z))
        self.assertEqual(self.effects('lsls r0, r1, #0'), (0, N | Z))
        self.assertEqual(self.effects('lsls r0, r1, #2'), (0, N | Z | C))
        self.assertEqual(self.effects('muls r0, r1, r2'), (0, N | Z))
        self.assertEqual(self.effects('cmp r0, #0'), (0, ALL))
        self.assertEqual(self.effects('adcs r0, r1, r2'), (C, ALL))
        self.assertEqual(self.effects('movs r0, r1, rrx'), (C, N | Z | C))
        self.assertEqual(self.effects('addeq r0, r1, r2'), (Z, 0))
        self.assertEqual(self.effects('cmpgt r0, #1'), (N | Z | V, 0))
        self.assertEqual(self.effects('vmrs APSR_nzcv, fpscr'), (0, ALL))
        self.assertEqual(self.effects('vmrs r0, fpscr'), (0, 0))
        # VFP/SIMD work touches FPSCR, never APSR; a condition is still a read.
        self.assertEqual(self.effects('vcmpe.f32 s0, s1'), (0, 0))
        self.assertEqual(self.effects('vadd.f32 s0, s1, s2'), (0, 0))
        self.assertEqual(self.effects('vldr s2, [r0, #4]'), (0, 0))
        self.assertEqual(self.effects('vmul.f32 q0, q1, q2'), (0, 0))
        self.assertEqual(self.effects('vaddgt.f32 s0, s1, s2'), (N | Z | V, 0))
        # Near misses: anything unmodelled reads every flag.
        self.assertEqual(self.effects('mrs r0, apsr'), (ALL, 0))
        self.assertEqual(self.effects('mcr p15, 0, r0, c7, c10, 5'), (ALL, 0))

    def test_dead_carry_and_overflow_are_found_across_branches_and_loops(self):
        code = assemble_arm([
            'tst r1, r0',           # 0: C/V dead: every path rewrites them
            'beq 1f',               # 1
            'ands r2, r2, #1',      # 2: C/V dead (cmp below)
            '1: cmp r2, #4',        # 3
            'bhi 2f',               # 4: reads C and Z
            'bx lr',                # 5
            '2: tst r3, #8',        # 6: C live: adc reads it on return to 3
            'adc r2, r2, #0',       # 7
            'b 1b'])                # 8
        function, resolver = function_of(code, returns={START+20})
        result = analyze_function(function, resolver, FlagSummaries())
        self.assertEqual(result.live_out[0] & (C | V), 0)
        self.assertEqual(result.live_out[2] & (C | V), 0)
        self.assertEqual(result.live_out[3], C | Z)
        self.assertTrue(result.live_out[6] & C)

    def test_unconditional_local_transfers_carry_flags_to_their_targets(self):
        code = assemble_arm(['cmp r0, #1',      # 0: Z live across the branch
                             'b 1f',            # 1
                             'nop',             # 2
                             '1: moveq r1, #2', # 3
                             'bx lr'])          # 4
        function, resolver = function_of(code, returns={START+16})
        facts = analyze_function(function, resolver, FlagSummaries())
        self.assertEqual((facts.live_out[0], facts.live_in[1]), (Z, Z))
        code = assemble_arm(['adds r0, r0, r1',          # 0: C live into both cases
                             'ldr pc, [pc, r2, lsl #2]', # 1: jump table
                             'nop', '.word 0', '.word 0',
                             'adc r1, r1, #0',           # 5
                             'bx lr',                    # 6
                             'cmp r1, #0',               # 7: near miss: kills before reading
                             'moveq r1, #1',             # 8
                             'bx lr'])                   # 9
        function, resolver = function_of(code, returns={START+24, START+36})
        function.jump_tables = {START+4: [START+20, START+28]}
        facts = analyze_function(function, resolver, FlagSummaries())
        self.assertEqual(facts.live_out[0], C)
        self.assertEqual(facts.live_out[1], C)
        self.assertEqual(facts.live_in[7], 0)

    def test_fpscr_flag_effects_follow_vmrs_vcmp_and_vmsr(self):
        from armport.sr_guest_flags import fpscr_flag_effects
        def effects(text):
            code = assemble_arm([text])
            return fpscr_flag_effects(decode_instance(TemplateInstance('A32', code, None, {}),
                                                      BASE+START))
        for text, expected in (('vcmpe.f32 s0, s1', (0, ALL)), ('vcmp.f64 d2, #0', (0, ALL)),
                               ('vmrs APSR_nzcv, fpscr', (ALL, 0)), ('vmrs r0, fpscr', (ALL, 0)),
                               ('vmsr fpscr, r0', (0, ALL)), ('vadd.f32 s0, s1, s2', (0, 0)),
                               ('cmp r0, #0', (0, 0)), ('mrs r0, apsr', (0, 0)),
                               ('ldr r0, [r1]', (0, 0)),
                               # Near misses: conditional writers write nothing,
                               # unmodelled instructions and SVC read every bit.
                               ('vcmpgt.f32 s0, s1', (0, 0)), ('vmsrne fpscr, r0', (0, 0)),
                               ('vmrs r0, fpexc', (ALL, 0)), ('svc #0', (ALL, 0)),
                               ('mcr p15, 0, r0, c7, c10, 5', (ALL, 0))):
            self.assertEqual(effects(text), expected, text)

    def test_fpscr_flags_are_dead_after_their_observer_under_aapcs(self):
        from armport.sr_guest_flags import FPSCR_DOMAIN
        def live_out(lines, summaries=None, **facts):
            code = assemble_arm(lines)
            function, resolver = function_of(code, **facts)
            return analyze_function(function, resolver, summaries or FlagSummaries(),
                                    domain=FPSCR_DOMAIN).live_out
        out = live_out(['vcmpe.f32 s0, s1', 'vmrs APSR_nzcv, fpscr', 'movgt r0, #1',
                        'vcmp.f32 s2, #0', 'vmrs APSR_nzcv, fpscr', 'vmrs r1, fpscr',
                        'bx lr'], returns={START+24})
        self.assertEqual((out[0], out[1], out[4], out[5]), (ALL, 0, ALL, 0))
        # Near misses: a conditional compare keeps the earlier result live,
        # and a direct callee that reads FPSCR on entry keeps it live.
        out = live_out(['vcmpe.f32 s0, s1', 'vmrs APSR_nzcv, fpscr', 'vcmpgt.f32 s2, s3',
                        'vmrs APSR_nzcv, fpscr', 'bx lr'], returns={START+16})
        self.assertEqual(out[1], ALL)
        call = ['vcmpe.f32 s0, s1', 'vmrs APSR_nzcv, fpscr', 'bl 1f', 'bx lr', '1: bx lr']
        self.assertEqual(live_out(call, returns={START+12, START+16})[1], 0)
        needy = FlagSummaries(entry_live={START+16: ALL})
        self.assertEqual(live_out(call, needy, returns={START+12, START+16})[1], ALL)
        for transfer in ('blx r3', 'bx r3', 'mov lr, pc; ldr pc, [r3]'):
            with self.subTest(transfer=transfer):
                lines = ['vcmpe.f32 s0, s1', 'vmrs APSR_nzcv, fpscr', *transfer.split('; '), 'bx lr']
                code = assemble_arm(lines)
                function, resolver = function_of(code, returns={START+4*(len(lines)-1)})
                if transfer.startswith('mov'):
                    function.indirect_call_idioms.add(START+12)
                flags = analyze_function(function, resolver, FlagSummaries(), domain=FPSCR_DOMAIN)
                self.assertEqual(flags.live_out[1], ALL)

    def test_core_register_effects_track_caller_saved_reads_and_definite_writes(self):
        from armport.sr_guest_registers import ALL_CORE, R0, R1, R2, R3, R12, core_register_effects
        def effects(text, isa='A32'):
            code = assemble_arm([text])
            return core_register_effects(decode_instance(TemplateInstance('A32', code, None, {}),
                                                         BASE+START))
        for text, expected in (
                ('add r0, r1, r2', (R1 | R2, R0)), ('mov r12, r3', (R3, R12)),
                ('mla r0, r1, r2, r3', (R1 | R2 | R3, R0)), ('umull r0, r1, r2, r3', (R2 | R3, R0 | R1)),
                ('umlal r0, r1, r2, r3', (ALL_CORE & ~R12, R0 | R1)),
                ('movt r1, #2', (R1, R1)), ('bfi r2, r3, #4, #2', (R2 | R3, R2)),
                ('ldr r0, [r1, r2, lsl #2]', (R1 | R2, R0)), ('ldr r3, [r1], #4', (R1, R1 | R3)),
                ('str r0, [r1, #4]!', (R0 | R1, R1)), ('strd r2, r3, [r12]', (R2 | R3 | R12, 0)),
                ('ldrd r0, r1, [r2]', (R2, R0 | R1)), ('ldm r12!, {r0, r1}', (R12, R0 | R1 | R12)),
                ('push {r0, r4, lr}', (R0, 0)), ('pop {r1, r4}', (0, R1)),
                ('strex r2, r0, [r1]', (R0 | R1, R2)), ('cmp r0, r12', (R0 | R12, 0)),
                ('vmov r0, s3', (0, R0)), ('vmov r2, r3, d1', (0, R2 | R3)),
                ('vmov s1, r1', (R1, 0)), ('vdup.32 q0, r3', (R3, 0)),
                ('vld1.32 {d0}, [r0]!', (R0, R0)), ('vmrs r1, fpscr', (0, R1)),
                ('mov r4, r5', (0, 0)), ('bx r3', (R3, 0)),
                # Near misses: conditional writes keep the old value live,
                # unknown instructions and SVC read every tracked register.
                ('addeq r0, r1, r2', (R1 | R2, 0)), ('svc #0', (ALL_CORE, 0)),
                ('mcr p15, 0, r0, c7, c10, 5', (ALL_CORE, 0))):
            self.assertEqual(effects(text), expected, text)

    def test_caller_saved_registers_are_dead_after_calls_until_read(self):
        from armport.sr_guest_registers import R0, R1, R2, R3, R12, REGISTER_DOMAIN
        def facts(lines, summaries=None, **known):
            code = assemble_arm(lines)
            function, resolver = function_of(code, **known)
            return analyze_function(function, resolver, summaries or FlagSummaries(),
                                    domain=REGISTER_DOMAIN)
        # After the call only r0 (the result) and r2 (read later) are live.
        out = facts(['bl 1f', 'add r4, r0, #1', 'ldr r5, [r4]', 'mov r1, r2', 'mov r0, r4',
                     'mov r2, #0', 'mov r3, #0', 'pop {r4, pc}', '1: bx lr'],
                    returns={START+28, START+32}).live_out
        self.assertEqual(out[0], R0 | R2)
        self.assertEqual(out[1] & (R1 | R3 | R12), 0)
        # Returns read r0-r3; r12 is dead at the return.
        self.assertEqual(out[6], R0 | R1 | R2 | R3)
        # Near misses: a later public call reads every argument register, and
        # a direct callee reading r3 on entry keeps it live.
        code = ['bl 1f', 'mov r0, #1', 'bl 2f', 'bx lr', '1: bx lr', '2: bx lr']
        plain = facts(code, returns={START+12, START+16, START+20}).live_out
        self.assertEqual(plain[0], 0)
        needy = facts(code, FlagSummaries(entry_live={START+20: R3}),
                      returns={START+12, START+16, START+20}).live_out
        self.assertEqual(needy[0], R3)

    def test_vfp_code_is_transparent_to_integer_flag_liveness(self):
        code = assemble_arm([
            'ands r2, r0, r1',            # 0: dead: VMRS overwrites every flag
            'vadd.f32 s0, s0, s1',        # 1
            'vcmpe.f32 s0, s1',           # 2: APSR dead in and out
            'vmrs APSR_nzcv, fpscr',      # 3
            'movgt r3, #1',               # 4
            'vldr s2, [sp]',              # 5
            'tst r0, #1',                 # 6
            'moveq r4, #1',               # 7
            'bx lr'])                     # 8
        function, resolver = function_of(code, returns={START+32})
        facts = analyze_function(function, resolver, FlagSummaries())
        self.assertEqual((facts.live_out[0], facts.live_in[2], facts.live_out[2]), (0, 0, 0))
        self.assertEqual(facts.live_out[3], N | Z | V)
        self.assertEqual(facts.live_out[4], 0)
        # Near miss: VFP work between a producer and readers kills nothing,
        # and a conditional VFP instruction reads its condition.
        code = assemble_arm(['cmp r0, r1', 'vadd.f32 s0, s0, s1', 'vaddgt.f32 s2, s2, s3',
                             'movlt r3, #1', 'bx lr'])
        function, resolver = function_of(code, returns={START+16})
        facts = analyze_function(function, resolver, FlagSummaries())
        self.assertEqual(facts.live_out[0], N | Z | V)
        self.assertEqual(facts.live_out[1], N | Z | V)
        self.assertEqual(facts.live_out[2], N | V)

    def test_returns_and_calls_follow_summaries(self):
        code = assemble_arm(['tst r0, #1', 'bl 1f', 'tst r0, #2', 'bx lr', '1: bx lr'])
        function, resolver = function_of(code, returns={START+12, START+16})
        # AAPCS: an ordinary callee/caller needs no flags.
        plain = analyze_function(function, resolver, FlagSummaries())
        self.assertEqual(plain.live_out[0], 0)
        self.assertEqual(plain.live_out[2], 0)
        # A flag-returning function keeps its return flags; a callee that
        # reads them on entry makes them live at the call.
        summaries = FlagSummaries(entry_live={START+16: C}, return_live={0: ALL})
        needy = analyze_function(function, resolver, summaries)
        self.assertEqual(needy.live_in[1], C)
        self.assertEqual(needy.live_out[2], ALL)
        # tst keeps C and V, so the callee must return them.
        self.assertEqual(needy.call_returns[START+16], C | V)

    def test_unknown_control_keeps_every_flag(self):
        code = assemble_arm(['tst r0, #1', 'bx r3'])
        function, resolver = function_of(code)
        self.assertEqual(analyze_function(function, resolver, FlagSummaries()).live_out[0], ALL)

    def test_terminal_boundary_keeps_every_tracked_bit_on_calls_and_tails(self):
        from armport.sr_guest_flags import APSR_DOMAIN, FPSCR_DOMAIN
        from armport.sr_guest_registers import REGISTER_DOMAIN

        target = START + 12
        for branch in ('bl', 'b'):
            code = assemble_arm(['tst r0, #1', f'{branch} 1f', 'bx lr', '1: nop'])
            for domain in (APSR_DOMAIN, FPSCR_DOMAIN, REGISTER_DOMAIN):
                ordinary_import = domain.public_reads if branch == 'bl' else domain.return_reads
                ordinary_function = 0 if branch == 'bl' else domain.return_reads
                for symbol, terminal, expected in (
                    ('siglongjmp', True, domain.all), ('memcmp', False, ordinary_import),
                    (None, True, domain.all), (None, False, ordinary_function),
                ):
                    with self.subTest(branch=branch, domain=domain, symbol=symbol, terminal=terminal):
                        function, resolver = function_of(code, returns={START+8}, count=3)
                        if symbol is None:
                            resolver.entries[target] = (1, 'arm')
                            function.tail_edges[START+4] = 'function_entry'
                            if terminal:
                                resolver.noreturn_entries = frozenset({target})
                        else:
                            resolver.plt[target] = symbol
                        flags = analyze_function(function, resolver, FlagSummaries(), domain=domain)
                        self.assertEqual(flags.live_out[0], expected)

    def test_overlapping_terminal_entry_publishes_state_before_its_first_write(self):
        for edge in ('nop', 'b 1f'):
            with self.subTest(edge=edge):
                code = assemble_arm(['tst r0, #1', edge, '1: cmp r1, #2', 'bx lr'])
                function, resolver = function_of(code, returns={START+12})
                self.assertEqual(analyze_function(function, resolver, FlagSummaries()).live_out[0], 0)
                resolver.noreturn_entries = frozenset({START+8})
                flags = analyze_function(function, resolver, FlagSummaries())
                self.assertEqual(flags.live_out[0], ALL)
                self.assertEqual(flags.live_in[2], ALL)

    def test_proved_indirect_calls_have_return_edges_and_public_flag_boundaries(self):
        from armport.sr_guest_flags import boundary_review, decode_library
        for transfer in ('ldr pc, [r3]', 'ldr pc, [r6, r7]', 'bx r3'):
            with self.subTest(transfer=transfer):
                code = assemble_arm(['cmp r0, #0', 'mov lr, pc', transfer,
                                     'adc r1, r1, #0', 'bx lr'])
                function, resolver = function_of(code, returns={START + 16})
                # Without a source call proof the transfer remains an unknown
                # jump, which must conservatively observe every flag.
                unknown = analyze_function(function, resolver, FlagSummaries())
                self.assertEqual(unknown.live_in[2], ALL)
                function.indirect_call_idioms.add(START + 8)
                result = analyze_function(function, resolver, FlagSummaries())
                self.assertEqual(result.live_in[2], ALL)
                self.assertEqual(result.live_out[2], C)
                conservative = analyze_function(function, resolver, FlagSummaries(),
                                                boundary='conservative')
                self.assertEqual(conservative.live_in[2], ALL)
                findings = boundary_review([function], resolver, FlagSummaries(),
                    decoded=decode_library([function], resolver))
                actual = {(row['kind'], int(row['guest'], 16), row['mask']) for row in findings}
                self.assertIn(('flags-read-after-public-call', BASE + START + 12, C), actual)


class FlagBoundary(unittest.TestCase):
    """The declared public-interface rule and the review of code relying on it."""

    def review(self, lines, *, returns=(), boundary='aapcs', summaries=None, plt=None):
        from armport.sr_guest_flags import boundary_review, decode_library
        code = assemble_arm(lines)
        # With `plt`, the last word is that import's PLT stub.
        function, resolver = function_of(code, returns={START+4*i for i in returns},
                                         count=len(code)//4 - 1 if plt else None)
        if plt:
            resolver.plt = {START + len(code) - 4: plt}
        findings = boundary_review([function], resolver, summaries or FlagSummaries(),
                                   decoded=decode_library([function], resolver), boundary=boundary)
        return [(int(row['guest'], 16) - BASE - START) // 4 for row in findings], findings

    def test_conservative_interfaces_read_and_return_every_flag(self):
        from armport.sr_guest_flags import library_flag_liveness
        code = assemble_arm(['tst r0, #1', 'blx r3', 'tst r0, #2', 'bx lr'])
        function, resolver = function_of(code, returns={START+12})
        aapcs = analyze_function(function, resolver, FlagSummaries())
        self.assertEqual((aapcs.live_out[0], aapcs.live_out[2]), (ALL, 0))
        conservative = analyze_function(function, resolver, FlagSummaries(), boundary='conservative')
        self.assertEqual((conservative.live_out[0], conservative.live_out[2]), (ALL, ALL))
        summaries, _results, _rounds = library_flag_liveness([function], resolver,
                                                             boundary='conservative')
        self.assertEqual(summaries.return_live, {0: ALL})
        self.assertEqual(library_flag_liveness([function], resolver)[0].return_live, {})
        with self.assertRaises(ValueError):
            analyze_function(function, resolver, FlagSummaries(), boundary='none')

    def test_defined_flags_do_not_make_later_public_calls_unreachable(self):
        positions, rows = self.review(['cmp r0, #0', 'nop', 'blx r3',
                                       'adc r1, r1, #0', 'bx lr'], returns=(4,))
        self.assertIn((3, 'flags-read-after-public-call', C),
                      [(i, row['kind'], row['mask']) for i, row in zip(positions, rows)])
        # A real terminal jump does not invent a continuation or a public call.
        _, rows = self.review(['cmp r0, #0', 'bx r3', 'adc r1, r1, #0', 'bx lr'],
                              returns=(3,))
        self.assertFalse(any(row['kind'] == 'flags-read-after-public-call' for row in rows))

    def test_flag_results_reaching_a_boundary_are_listed(self):
        # A helper returning flags, and flags passed into a known import.
        self.assertEqual(self.review(['cmp r0, r1', 'bx lr'], returns={1})[0], [0])
        positions, findings = self.review(['tst r0, #4', 'bl 1f', 'bx lr', '1: nop'],
                                          returns={2}, plt='memcmp')
        self.assertEqual(positions, [0])
        self.assertEqual((findings[0]['kind'], findings[0]['mask'], findings[0]['instruction']),
                         ('flag-result-to-boundary', N | Z, 'tst'))
        # Near misses: flags used locally, a known flag-returning function,
        # and a compare overwritten before any boundary (dead, not passed).
        self.assertEqual(self.review(['cmp r0, r1', 'moveq r0, #1', 'bx lr'], returns={2})[0], [])
        self.assertEqual(self.review(['cmp r0, r1', 'bx lr'], returns={1},
                                     summaries=FlagSummaries(return_live={0: ALL}))[0], [])
        self.assertEqual(self.review(['cmp r0, r1', 'cmp r2, r3', 'bx lr'], returns={2})[0], [1])

    def test_reads_of_flags_a_boundary_left_undefined_are_listed(self):
        positions, findings = self.review(['blx r3', 'moveq r0, #1', 'adc r1, r1, #0', 'bx lr'],
                                          returns={3})
        self.assertEqual([(p, row['kind'], row['mask']) for p, row in zip(positions, findings)],
                         [(1, 'flags-read-after-public-call', Z),
                          (2, 'flags-read-after-public-call', C)])
        positions, findings = self.review(['addeq r0, r0, #1', 'bx lr'], returns={1})
        self.assertEqual((positions, findings[0]['kind']), ([0], 'flags-read-at-entry'))
        # Imported RTABI compare helpers return NZCV; other imports do not.
        imported = ['bl 1f', 'moveq r0, #1', 'bx lr', '1: nop']
        self.assertEqual(self.review(imported, returns={2}, plt='__aeabi_cdcmple')[0], [])
        self.assertEqual(self.review(imported, returns={2}, plt='memcmp')[0], [1])
        # Near misses: flags rewritten after the call, and an unmodelled
        # instruction (conservatively live, but not a definite reader).
        self.assertEqual(self.review(['blx r3', 'cmp r0, #0', 'moveq r0, #1', 'bx lr'],
                                     returns={3})[0], [])
        self.assertEqual(self.review(['blx r3', 'mcr p15, 0, r0, c7, c10, 5', 'bx lr'],
                                     returns={2})[0], [])
        # The conservative contract keeps all of these exact.
        self.assertEqual(self.review(['cmp r0, r1', 'blx r3', 'moveq r0, #1', 'bx lr'],
                                     returns={3}, boundary='conservative')[0], [])

    def test_flag_liveness_requires_a_declared_boundary(self):
        from armport.errors import InputError
        from armport.sr_function import emit_library
        from armport.sr_program import EmitLibrary
        library = EmitLibrary('lib.so', Path('/nonexistent'), Path('/nonexistent'),
                              Path('/nonexistent'), BASE)
        for options, message in (
                (dict(guest_optimizations={'flag-liveness'}), 'go together'),
                (dict(guest_flag_boundary='aapcs'), 'go together'),
                (dict(guest_optimizations={'flag-liveness'}, guest_flag_boundary='aapcs-v0'),
                 'must be aapcs or conservative')):
            with self.assertRaisesRegex(InputError, message):
                emit_library(library, Path('/nonexistent'), engine_lowering_version='region-v2',
                             **options)


class FlagWorkers(unittest.TestCase):
    """Library flag pools inherit their state; nothing is pickled into workers."""

    def library(self):
        # The resolver's ``guest`` lambda cannot be pickled, so these pools
        # only work when workers inherit the library state by fork.
        code = assemble_arm(['tst r0, #1', 'blx r3', 'adc r1, r1, #0', 'bx lr'])
        first, resolver = function_of(code, returns={START+12})
        second = SimpleNamespace(**{**vars(first), 'ordinal': 1, 'function_id': 'f1',
            'pcs': [SimpleNamespace(**{**vars(pc), 'rva': pc.rva+0x100}) for pc in first.pcs],
            'entries': [(START+0x100, 'arm', 'entry')], 'returns': {START+0x10c}})
        return [first, second], resolver

    def test_parallel_pools_match_serial_results_on_inherited_state(self):
        import gc
        from armport.sr_guest_flags import boundary_review, decode_library, library_flag_liveness
        functions, resolver = self.library()
        runs = {}
        for workers in (1, 2):
            decoded = decode_library(functions, resolver, workers=workers)
            summaries, flags, rounds = library_flag_liveness(
                functions, resolver, decoded=decoded, workers=workers)
            findings = boundary_review(functions, resolver, summaries, decoded=decoded,
                                       workers=workers)
            runs[workers] = (summaries, flags, rounds, findings)
        self.assertEqual(runs[2], runs[1])
        self.assertEqual(len(runs[2][3]), 2)
        self.assertEqual(gc.get_freeze_count(), 0)

    def test_worker_failure_propagates_and_releases_the_inherited_heap(self):
        import gc
        from armport.sr_guest_flags import (boundary_review, decode_library,
                                            prepare_library_flag_analysis)
        functions, resolver = self.library()
        decoded = decode_library(functions, resolver)
        prepared = prepare_library_flag_analysis(functions, resolver, decoded)
        # Near miss: a decoded set missing one ordinal fails in the worker.
        with self.assertRaises(KeyError):
            boundary_review(functions, resolver, FlagSummaries(), decoded={0: decoded[0]},
                            workers=2, prepared_analysis=prepared)
        self.assertEqual(gc.get_freeze_count(), 0)


class FpStatusProduct(unittest.TestCase):
    """T2 holds per thread, so every translated library must be PROVED."""

    def summary(self, decision=None, contract=False, reasons=None):
        if decision is None:
            return {}
        proof = {'decision': decision, 'reasons': reasons or {}}
        return {'fp_status_liveness': {**proof, **({'contract': 'cumulative-status-unobserved-v1'}
                                                  if contract else {})}}

    def test_contract_requires_every_library_proved(self):
        from armport.errors import InputError
        from armport.sr_guest_optimizations import fp_status_product
        self.assertIsNone(fp_status_product({'a': self.summary('PROVED'), 'b': self.summary('EAGER')}))
        self.assertEqual(fp_status_product({'a': self.summary('PROVED', True),
                                            'b': self.summary('PROVED')}),
                         {'contract': 'cumulative-status-unobserved-v1', 'scope': 'product',
                          'libraries': {'a': 'PROVED', 'b': 'PROVED'}})
        # Near misses: a reader in another library, or a library without a proof.
        with self.assertRaisesRegex(InputError, r'b: EAGER .*full-fpscr-reader'):
            fp_status_product({'a': self.summary('PROVED', True),
                               'b': self.summary('EAGER', reasons={'full-fpscr-reader': 1})})
        with self.assertRaisesRegex(InputError, 'b: no reader proof'):
            fp_status_product({'a': self.summary('PROVED', True), 'b': self.summary()})


class BodyRewrites(unittest.TestCase):
    def test_status_fold_is_removed_only_when_its_scratch_is_dead(self):
        status = fp_status_lines()
        body = ('fadd s16, s16, s17', *status, 'str wzr, [x15, #12]')
        self.assertEqual(strip_fp_status(body), (('fadd s16, s16, s17', 'str wzr, [x15, #12]'), True))
        # Near miss: a later reader of the folded value keeps the fold.
        reader = ('fadd s16, s16, s17', *status, 'cbnz w11, .Lx', 'nop', '.Lx:')
        self.assertFalse(strip_fp_status(reader)[1])
        for branch in ('cbz w11, .Lexternal', 'tbnz x12, #1, .Lexternal',
                       'br x12', 'blr x11'):
            with self.subTest(branch=branch):
                self.assertFalse(strip_fp_status((*body[:-1], branch))[1])

    def test_flag_save_pair_requires_a_private_x14(self):
        self.assertEqual(drop_dead_flag_save(('mrs x14, nzcv', 'cmp w2, #32', 'msr nzcv, x14')),
                         (('cmp w2, #32',), True))
        self.assertFalse(drop_dead_flag_save(('mrs x14, nzcv', 'ubfx x12, x14, #29, #1',
                                              'msr nzcv, x14'))[1])


class StackAlignment(unittest.TestCase):
    """T7: AAPCS word-aligned SP removes only provably redundant word checks."""

    @staticmethod
    def a32(word):
        return decode_instance(TemplateInstance("A32", word.to_bytes(4, "little"), None, {}), 0x10000000)

    def test_only_sp_plus_word_multiple_addresses_qualify(self):
        for word in (0xE92D4FF0,   # push {r4-r11, lr}
                     0xE8BD8FF0,   # pop {r4-r11, pc}
                     0xE89D000F,   # ldm sp, {r0-r3}
                     0xE1CD00D8,   # ldrd r0, r1, [sp, #8]
                     0xED2D8B08,   # vpush {d8-d11}
                     0xED9D0B02):  # vldr d0, [sp, #8]
            self.assertTrue(stack_word_aligned(self.a32(word)), hex(word))
        for word in (0xE8900003,   # ldm r0, {r0, r1}: not SP
                     0xE1CD00D2,   # ldrd r0, r1, [sp, #2]: not a word multiple
                     0xE19D00D2,   # ldrd r0, r1, [sp, r2]: register index
                     0xE5900004):  # ldr r0, [r0, #4]
            self.assertFalse(stack_word_aligned(self.a32(word)), hex(word))
        self.assertFalse(stack_word_aligned(None))

    def test_the_word_guard_of_a_push_is_removed_and_nothing_else(self):
        context = TemplateContext.create(7, guest_pc=0x1075bed4)
        guard = memory_alignment_guard(4, context)
        # push {r4-r7, lr} as emitted for DMTest (sr_f_1075bed4).
        body = ("sub w8, w27, #20", "add x12, x28, w8, uxtw", *guard,
                "str w19, [x12]", "str w20, [x12, #4]", "str w21, [x12, #8]",
                "str w22, [x12, #12]", "str w10, [x12, #16]", "sub w27, w27, #20")
        kept, changed = drop_stack_alignment(body, guard)
        self.assertTrue(changed)
        self.assertEqual(kept, [line for line in body if line not in guard])
        self.assertFalse(any(line.startswith(("brk", "and x17", ".word")) for line in kept))
        # A stricter (8-byte) guard is not the word guard and stays.
        strict = memory_alignment_guard(8, context)
        self.assertEqual(drop_stack_alignment(strict, guard), (list(strict), False))


class FlagExecution(unittest.TestCase):
    """Rewritten bodies against Unicorn; only proved-dead flags may differ."""

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.executor = NativeTargetExecutor(build_native_executor(Path(cls.temp.name)/'exec.so'))
        cls.registry = product_registry()

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def lower(self, lines, final_live):
        code = assemble_arm(lines)
        function, resolver = function_of(code)
        # The sequence ends in fall-through: its successor needs final_live.
        facts = analyze_function(function, resolver, FlagSummaries())
        live_out = list(facts.live_out)
        live_out[-1] |= final_live
        for index in range(len(live_out) - 2, -1, -1):
            # Recompute the tail once with the forced final need.
            reads, writes = flag_effects(decoded(function.pcs[index + 1]))
            live_out[index] |= reads | (live_out[index + 1] & ~writes)
        body, changed = [], 0
        for pc, live in zip(function.pcs, live_out):
            instruction = decoded(pc)
            instance = TemplateInstance('A32', pc.encoding, None,
                                        {'base_mnemonic': instruction.mnemonic})
            context = TemplateContext.create(pc.rva, guest_pc=BASE+pc.rva)
            if instruction.control is not None:
                template = control_template(instance, context)
                target = (template.static_target & ~1) - BASE
                result = bind_control(template, (f'b .Lg_{target:08x}',),
                                      skip_label=f'.Lskip_{pc.rva:08x}')
                lines_out = result.lines
            else:
                plain = self.registry.emit(instance, context).lines
                lines_out = self.registry.emit(instance, replace(context, guest_nzcv_live=live)).lines
                changed += lines_out != plain
            body += [f'.Lg_{pc.rva:08x}:', *lines_out]
        body.append(f'.Lg_{START+len(code):08x}:')
        return code, assemble_template(TemplateResult(lines=tuple(body))), changed

    def run_both(self, code, assembled, states, live_mask):
        import unicorn
        from unicorn import arm_const as arm
        reference = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
        reference.mem_map(BASE+START, 4096)
        reference.mem_write(BASE+START, code)
        registers = [getattr(arm, f'UC_ARM_REG_R{i}') for i in range(13)] + [
            arm.UC_ARM_REG_SP, arm.UC_ARM_REG_LR]
        observations = self.executor.execute(assembled, states, guest_pc=BASE+START,
                                             guest_instruction_size=4)
        for state, actual in zip(states, observations):
            reference.reg_write(arm.UC_ARM_REG_CPSR, 0x10 | state.nzcv << 28)
            for register, value in zip(registers, state.core):
                reference.reg_write(register, value)
            reference.emu_start(BASE+START, BASE+START+len(code), count=64)
            self.assertEqual(actual.outcome, 1)
            self.assertEqual(actual.core[:15], tuple(reference.reg_read(r) for r in registers))
            expected = reference.reg_read(arm.UC_ARM_REG_CPSR) >> 28
            self.assertEqual(actual.nzcv & live_mask, expected & live_mask)

    def states(self, count=48):
        result = []
        for index in range(count):
            state = deterministic_selftest_state(index)
            core = list(state.core)
            core[0] = (0x80000001, 0, 0x7fffffff, 3, 0xffffffff, 0x10)[index % 6]
            core[1] = (0xffff0000, 1, 0, 0x80000000, 7, 0x13)[(index // 6) % 6]
            result.append(replace(state, core=tuple(core), nzcv=index % 16))
        return result

    def test_partial_flag_rebuilds_match_arm_with_every_flag_live(self):
        # Logical and multiply flag setters keep C and/or V from the entry
        # flags. Every entry NZCV value and shifter-carry shape is compared.
        shapes = ('ands r4, r0, r1', 'ands r4, r0, r1, lsl #3', 'movs r4, r0, lsr #1',
                  'orrs r4, r0, r1, ror #31', 'movs r4, r1, lsl r0', 'eors r4, r0, r1, rrx',
                  'tst r0, r1, lsl #1', 'teq r0, #0x80000000', 'bics r4, r1, r0, asr #2',
                  'muls r4, r0, r1', 'umulls r4, r5, r0, r1', 'smlals r4, r5, r0, r1',
                  # Non-flag-setting long multiplies preserve every flag.
                  'umull r4, r5, r0, r1', 'smull r5, r4, r1, r0', 'umlal r4, r5, r0, r1',
                  'smlal r0, r1, r0, r1', 'umullne r4, r5, r0, r1')
        rebuilt = 0
        for text in shapes:
            with self.subTest(text=text):
                code, assembled, _ = self.lower([text], ALL)
                pc = function_of(code)[0].pcs[0]
                instance = TemplateInstance('A32', pc.encoding, None,
                                            {'base_mnemonic': decoded(pc).mnemonic})
                lines = self.registry.emit(instance, TemplateContext.create(
                    pc.rva, guest_pc=BASE+pc.rva)).lines
                rebuilt += any(line.startswith('bfxil x13, x14') for line in lines)
                self.run_both(code, assembled, self.states(64), 0xf)
        self.assertGreaterEqual(rebuilt, 8)

    def test_computed_call_fetch_fault_preserves_all_arm_flags(self):
        import unicorn
        from unicorn import arm_const as arm
        for producer in ('cmp r0, #0', 'tst r0, #1', 'adds r1, r0, #1'):
            code = assemble_arm([producer, 'blx r3', 'bx lr'])
            function, resolver = function_of(code, returns={START + 8})
            facts = analyze_function(function, resolver, FlagSummaries())
            self.assertEqual(facts.live_out[0], ALL)
            pc = function.pcs[0]
            instruction = decoded(pc)
            instance = TemplateInstance('A32', pc.encoding, None,
                                        {'base_mnemonic': instruction.mnemonic})
            context = replace(TemplateContext.create(pc.rva, guest_pc=BASE+pc.rva),
                              guest_nzcv_live=facts.live_out[0])
            target = assemble_template(self.registry.emit(instance, context))
            reference = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
            reference.mem_map(BASE+START, 4096)
            reference.mem_write(BASE+START, code)
            registers = [getattr(arm, f'UC_ARM_REG_R{i}') for i in range(13)] + [
                arm.UC_ARM_REG_SP, arm.UC_ARM_REG_LR]
            for destination in (0x50000000, 0x50000001):
                states = []
                for state in self.states(16):
                    core = list(state.core)
                    core[3] = destination
                    states.append(replace(state, core=tuple(core)))
                actual = self.executor.execute(target, states, guest_pc=BASE+START,
                                                guest_instruction_size=4)
                for state, result in zip(states, actual):
                    reference.reg_write(arm.UC_ARM_REG_CPSR, 0x10 | state.nzcv << 28)
                    for register, value in zip(registers, state.core):
                        reference.reg_write(register, value)
                    with self.assertRaises(unicorn.UcError) as fault:
                        reference.emu_start(BASE+START, BASE+START+len(code), count=16)
                    self.assertEqual(fault.exception.errno, unicorn.UC_ERR_FETCH_UNMAPPED)
                    self.assertEqual(reference.reg_read(arm.UC_ARM_REG_PC), destination & ~1)
                    self.assertEqual(result.nzcv, reference.reg_read(arm.UC_ARM_REG_CPSR) >> 28)

    def test_dead_carry_overflow_bodies_match_arm_on_live_flags(self):
        cases = [
            # rewritten: C/V killed by the later cmp
            (['tst r1, r0', 'moveq r2, #1', 'ands r3, r0, r1, lsl #3', 'movmi r4, #2',
              'movs r5, r1, rrx', 'movne r6, #5', 'muls r7, r0, r1', 'movpl r8, #3',
              'lsls r9, r0, #1', 'moveq r10, #4', 'cmp r0, r1'], ALL, 4),
            # near miss: C read after the logical op keeps the merge
            (['ands r3, r0, #0xff000000', 'adc r4, r1, #0', 'tst r1, r0', 'movhi r5, #1'],
             ALL, 0),
        ]
        for lines, mask, rewritten in cases:
            code, assembled, changed = self.lower(lines, mask)
            self.assertEqual(changed, rewritten, lines)
            self.run_both(code, assembled, self.states(), mask)

    def test_conditional_logical_ops_keep_skipped_flags(self):
        code, assembled, changed = self.lower(
            ['tsteq r1, r0', 'andsne r2, r0, #3', 'movmi r4, #1', 'cmp r2, #0'], ALL)
        self.assertEqual(changed, 2)
        self.run_both(code, assembled, self.states(), ALL)


class VfpFlagExecution(unittest.TestCase):
    """A compare whose APSR is dead drops its save/restore; ARM state stays exact."""

    def lowered(self, source):
        from tests import test_sr_optimization_delivery as delivery
        from armport.sr_engine_lowering import lower_regions
        code = assemble_arm([*source, 'bx lr'])
        function, resolver = function_of(code, returns={START+4*len(source)})
        facts = analyze_function(function, resolver, FlagSummaries())
        pcs, results, decoded, _ = delivery.source_sequence(source)
        bodies = []
        for index, pc in enumerate(pcs):
            result, instruction = results[pc.rva], decoded[pc.rva]
            if (instruction.control is None and not instruction.conditional
                    and facts.live_in[index] == 0 and facts.live_out[index] == 0
                    and flag_effects(instruction) == (0, 0)):
                # The product's T3 body rewrite (sr_function_facts.FunctionFacts.rewrite).
                result = replace(result, lines=drop_dead_flag_save(result.lines)[0])
                results[pc.rva] = result
            bodies.append(result.lines)
        # Cumulative status stays published: the full FPSCR is compared.
        plan = lower_regions(pcs, bodies, results, decoded=decoded, version='region-v2',
                             outline_cold=True)
        return pcs, bodies, plan

    def check(self, pcs, plan, fpscr_mask=0xffffffff):
        import struct
        from tests import test_sr_optimization_delivery as delivery
        values = (0x3f800000, 0xc0000000, 0, 0x7fc00000, 0x80000000, 0x3f800001, 0x7f800000)
        states = [replace(deterministic_selftest_state(i), fpscr=mode,
                          vectors=b''.join(struct.pack('<I', values[(i+3*k) % len(values)])
                                           for k in range(64)))
                  for i, mode in enumerate(m for m in (0, 0x1000000, 0xc00000, 0x40000000)
                                           for _ in range(7))]
        checker = delivery.AllocationDelivery()
        checker.executor = self.executor
        checker.check_arm(pcs, plan, states, fpscr_mask=fpscr_mask)

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.executor = NativeTargetExecutor(build_native_executor(Path(cls.temp.name)/'exec.so'))

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_dead_apsr_compare_drops_flag_save_and_matches_arm(self):
        pcs, bodies, plan = self.lowered(['cmp r0, r1', 'vcmpe.f32 s3, s4', 'vmrs APSR_nzcv, fpscr',
                                          'movgt r2, #1', 'vadd.f32 s5, s3, s4', 'movmi r3, #2'])
        self.assertFalse(any('x14' in line for line in bodies[1]))
        self.assertTrue(any(line.startswith('fcmpe') for line in bodies[1]))
        self.check(pcs, plan)

    def forwarded(self, source):
        """The product's compare forwarding (sr_function_facts.FunctionFacts)."""
        from armport.sr_engine_compare import apsr_observer
        from armport.sr_engine_lowering import lower_regions
        from armport.sr_guest_flags import FPSCR_DOMAIN
        from armport.sr_guest_optimizations import forward_compare, forwarded_observer
        from tests import test_sr_optimization_delivery as delivery
        code = assemble_arm([*source, 'bx lr'])
        function, resolver = function_of(code, returns={START+4*len(source)})
        apsr = analyze_function(function, resolver, FlagSummaries())
        fpscr = analyze_function(function, resolver, FlagSummaries(), domain=FPSCR_DOMAIN)
        pcs, results, decoded, _ = delivery.source_sequence(source)
        dropped = 0
        for index, (pc, following) in enumerate(zip(pcs, pcs[1:])):
            if (apsr_observer(decoded[following.rva]) and not apsr.live_in[index]
                    and not apsr.live_out[index]):
                forwarded = forward_compare(decoded[pc.rva], results[pc.rva].lines,
                                            not fpscr.live_out[index + 1])
                if forwarded is None:
                    continue
                dropped += forwarded[2]
                results[pc.rva] = replace(results[pc.rva], lines=forwarded[0])
                observer = results[following.rva]
                results[following.rva] = replace(observer,
                                                 lines=forwarded_observer(observer.lines))
        bodies = [results[pc.rva].lines for pc in pcs]
        plan = lower_regions(pcs, bodies, results, decoded=decoded, version='region-v2',
                             outline_cold=True)
        return pcs, bodies, plan, dropped, fpscr.live_out[len(source) - 1]

    def test_forwarded_compares_match_arm_and_drop_only_dead_fpscr_stores(self):
        pcs, bodies, plan, dropped, final = self.forwarded([
            'cmp r0, r1', 'vcmpe.f32 s3, s4', 'vmrs APSR_nzcv, fpscr', 'movgt r2, #1',
            'vcmp.f64 d2, #0', 'vmrs APSR_nzcv, fpscr', 'movmi r3, #2', 'moveq r4, #3'])
        self.assertEqual((dropped, final), (2, 0))
        self.assertEqual((bodies[2], bodies[5]), (('nop',), ('nop',)))
        self.assertFalse(any('mrs x11, nzcv' in line for line in (*bodies[1], *bodies[4])))
        # FPSCR.NZCV is dead at the end; everything else stays exact.
        self.check(pcs, plan, fpscr_mask=0x0fffffff)
        # Near miss: a later full FPSCR read keeps the second store, and the
        # whole FPSCR is compared.
        pcs, bodies, plan, dropped, final = self.forwarded([
            'vcmpe.f32 s3, s4', 'vmrs APSR_nzcv, fpscr', 'movgt r2, #1',
            'vcmp.f64 d2, #0', 'vmrs APSR_nzcv, fpscr', 'movmi r3, #2', 'vmrs r5, fpscr'])
        self.assertEqual(dropped, 1)
        self.assertEqual(bodies[4], ('nop',))
        self.assertTrue(any('mrs x11, nzcv' in line for line in bodies[3]))
        self.check(pcs, plan)

    def test_compare_before_a_live_integer_reader_keeps_flag_save(self):
        # Near miss: movgt reads the integer compare across the VFP compare.
        pcs, bodies, plan = self.lowered(['cmp r0, r1', 'vcmpe.f32 s3, s4', 'movgt r2, #1',
                                          'vmrs APSR_nzcv, fpscr', 'movmi r3, #2'])
        self.assertIn('msr nzcv, x14', bodies[1])
        self.check(pcs, plan)


class ObservationContract(unittest.TestCase):
    """Oracle masks: only proved-unobservable state is cleared, on both sides."""

    def result(self, *, nzcv, fpscr, events=(), guest_pc=0x10001010):
        from armport.sr_qualify import SrObservation
        from armport.sr_verify_fn import SrFunctionVectorResult
        fields = {name: 0 for name in SrObservation.__dataclass_fields__}
        fields.update(core=(0,)*16, vectors=bytes(256), memory_delta=(), nzcv=nzcv,
                      fpscr=fpscr, guest_pc=guest_pc)
        return SrFunctionVectorResult(0, 0, tuple(events), SrObservation(**fields))

    def event(self, kind, target, nzcv):
        from armport.sr_verify_fn import SrFunctionEvent
        return SrFunctionEvent(0, 0, kind, target, 0x10001008, (0, 0, 0, 0), 0, nzcv, bytes(64))

    def test_composed_helpers_use_predeclared_pc_and_dispatch_proofs(self):
        from armport.io import write_json, write_gzip_jsonl
        from armport.sr_verify_fn import (load_observation_contracts,
            compose_observation_contracts, compare_function_results)
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)
            write_json(path/'emit-summary.json',dict(guest_optimizations=dict(flags=dict(
                contract='aapcs-guest-flag-liveness-v1',
                live_entries={'0x10003000':15},live_returns={'root':2,'helper':0}))))
            write_gzip_jsonl(path/'sr-map.jsonl.gz',[
                dict(function='root',guest_pc=0x10001010,size=4,transfer='template',nzcv_live=64),
                dict(function='helper',guest_pc=0x10002010,size=4,transfer='template',nzcv_live=0),
                dict(function='helper',guest_pc=0x10002004,size=4,transfer='dispatch_call',nzcv_live=0)])
            lookup=load_observation_contracts(path)
            root,helper=lookup('root'),lookup('helper')
            composed=compose_observation_contracts(root,(helper,))
            self.assertIs(composed.entry_nzcv,root.entry_nzcv)
            self.assertEqual(composed.return_nzcv,root.return_nzcv)
            left,right=(self.result(nzcv=flags,fpscr=0,guest_pc=0x10002010) for flags in (10,8))
            self.assertTrue(compare_function_results(left,right,observation=root))
            self.assertEqual(compare_function_results(left,right,observation=composed),())
            # Nearby PCs lacking a predeclared fact remain exact.
            unknown=[replace(result,final=replace(result.final,guest_pc=0x10002014))
                     for result in (left,right)]
            self.assertTrue(compare_function_results(*unknown,observation=composed))
            changed=replace(right,final=replace(right.final,core=(1,)+(0,)*15))
            self.assertTrue(compare_function_results(left,changed,observation=composed))
            for resume,expected in ((0x10002008,False),(0x1000200c,True)):
                pair=[replace(self.result(nzcv=0,fpscr=0),events=(
                    replace(self.event('call',0x10003000,flags),resume_address=resume),))
                    for flags in (10,8)]
                self.assertEqual(bool(compare_function_results(*pair,observation=composed)),expected)

    def test_composed_overlap_keeps_every_live_bit_and_root_return_requirement(self):
        from armport.sr_verify_fn import (SrObservationContract,compose_observation_contracts,
                                         compare_function_results)
        root=SrObservationContract(pc_nzcv={0x10001010:2},return_nzcv=2)
        helper=SrObservationContract(pc_nzcv={0x10001010:0},return_nzcv=0)
        composed=compose_observation_contracts(root,(helper,))
        pair=[self.result(nzcv=flags,fpscr=0) for flags in (10,8)]
        self.assertTrue(compare_function_results(*pair,observation=composed))
        returns=[replace(result,events=(self.event('return',0,0),)) for result in pair]
        self.assertTrue(compare_function_results(*returns,observation=composed))

    def test_composition_missing_or_incompatible_proofs_remains_strict(self):
        from armport.sr_verify_fn import SrObservationContract,compose_observation_contracts
        from armport.errors import InputError
        root=SrObservationContract(fpscr_mask=0,pc_nzcv={0x10001010:0})
        self.assertIs(compose_observation_contracts(root,()),root)
        self.assertIsNone(compose_observation_contracts(None,(root,)))
        strict=compose_observation_contracts(root,(None,))
        self.assertIsNone(strict.pc_nzcv)
        self.assertEqual(strict.fpscr_mask,0xffffffff)
        strict=compose_observation_contracts(root,(SrObservationContract(),))
        self.assertIsNone(strict.pc_nzcv)
        self.assertEqual(strict.fpscr_mask,0xffffffff)
        with self.assertRaisesRegex(InputError,'mixed public flag contracts'):
            compose_observation_contracts(root,(replace(root,public_nzcv=15),))

    def test_duplicate_source_pc_proofs_keep_live_bits_independent_of_record_order(self):
        from armport.io import write_json, write_gzip_jsonl
        from armport.sr_verify_fn import load_observation_contracts
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)
            write_json(path/'emit-summary.json',dict(guest_optimizations=dict(flags=dict(
                contract='aapcs-guest-flag-liveness-v1',live_entries={},live_returns={}))))
            for masks,expected in (((0,32),2),((32,0),2),((0,None),15),((None,0),15)):
                write_gzip_jsonl(path/'sr-map.jsonl.gz',[
                    dict(function='owner',guest_pc=0x10001004,size=4,
                         transfer='dispatch_call',
                         **({} if mask is None else {'nzcv_live':mask})) for mask in masks])
                contract=load_observation_contracts(path)('owner')
                self.assertEqual(contract.pc_nzcv[0x10001004],expected)
                self.assertEqual(contract.dispatch_call_nzcv[0x10001008],expected)

    def test_composed_shared_instruction_with_missing_owner_proof_stays_exact(self):
        from armport.io import write_json, write_gzip_jsonl
        from armport.sr_verify_fn import (load_observation_contracts,
            compose_observation_contracts,compare_function_results)
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)
            write_json(path/'emit-summary.json',dict(guest_optimizations=dict(flags=dict(
                contract='aapcs-guest-flag-liveness-v1',live_entries={},live_returns={}))))
            write_gzip_jsonl(path/'sr-map.jsonl.gz',[
                dict(function='root',guest_pc=0x10001010,size=4,transfer='template'),
                dict(function='helper',guest_pc=0x10001010,size=4,transfer='template',nzcv_live=0)])
            lookup=load_observation_contracts(path)
            composed=compose_observation_contracts(lookup('root'),(lookup('helper'),))
            pair=[self.result(nzcv=flags,fpscr=0) for flags in (10,8)]
            self.assertTrue(compare_function_results(*pair,observation=composed))

    def test_dispatch_call_uses_source_boundary_even_for_known_internal_target(self):
        from armport.io import write_json, write_gzip_jsonl
        from armport.sr_verify_fn import load_observation_contracts, compare_function_results
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_gzip_jsonl(root/'sr-map.jsonl.gz', [dict(function='owner',
                guest_pc=0x10001004, size=4, transfer='dispatch_call', nzcv_live=0)])
            def contract(boundary):
                write_json(root/'emit-summary.json', {'guest_optimizations': {'flags': {
                    'contract': boundary, 'live_entries': {'0x10002000': 15},
                    'live_returns': {}}}})
                return load_observation_contracts(root)('owner')
            left, right = (self.result(nzcv=0, fpscr=0, events=(
                self.event('call', 0x10002000, flags),)) for flags in (7, 4))
            aapcs = contract('aapcs-guest-flag-liveness-v1')
            self.assertEqual(compare_function_results(left, right, observation=aapcs), ())
            self.assertTrue(compare_function_results(left, right,
                observation=contract('conservative-guest-flag-liveness-v1')))
            # A different/unknown call site still uses the internal entry mask.
            unknown = replace(right, events=(replace(right.events[0], resume_address=0x10001010),))
            matching = replace(left, events=(replace(left.events[0], resume_address=0x10001010),))
            self.assertTrue(compare_function_results(matching, unknown, observation=aapcs))
            # Source-live bits at a dispatch boundary remain observable.
            live = replace(aapcs, dispatch_call_nzcv={0x10001008: 2})
            self.assertTrue(compare_function_results(left, right, observation=live))

    def test_resolved_imports_keep_source_callsite_and_tail_exit_requirements(self):
        from armport.io import write_json, write_gzip_jsonl
        from armport.sr_verify_fn import load_observation_contracts, compare_function_results
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            for boundary in ('aapcs', 'conservative'):
                write_json(path/'emit-summary.json', dict(guest_optimizations=dict(flags=dict(
                    contract=boundary+'-guest-flag-liveness-v1',
                    live_entries={'0x10002000':15}, live_returns={'owner':2}))))
                write_gzip_jsonl(path/'sr-map.jsonl.gz', [
                    dict(function='owner',guest_pc=0x10001004,size=4,
                         transfer='call_import',nzcv_live=64),
                    dict(function='owner',guest_pc=0x10001010,size=4,
                         transfer='tail_import',nzcv_live=32)])
                contract = load_observation_contracts(path)('owner')
                for kind in ('call', 'tail_call'):
                    # PLT resolution can name an internal implementation with
                    # a conservative entry mask. Source boundary facts win.
                    flags = (12, 4) if kind == 'call' else (10, 2)
                    pair = [self.result(nzcv=0, fpscr=0, events=(
                        self.event(kind, 0x10002000, value),)) for value in flags]
                    with self.subTest(boundary=boundary, kind=kind):
                        self.assertEqual(bool(compare_function_results(
                            *pair, observation=contract)), boundary == 'conservative')
                        changed = replace(pair[1], events=(replace(pair[1].events[0],
                            nzcv=0),))
                        self.assertTrue(compare_function_results(pair[0],changed,
                            observation=contract))  # source-live Z or C
                        changed = replace(pair[1], events=(replace(pair[1].events[0],
                            arguments=(1,0,0,0)),))
                        self.assertTrue(compare_function_results(pair[0],changed,
                            observation=contract))

    def test_tail_masks_union_all_possible_exits_and_composed_owner_proofs(self):
        from armport.io import write_json, write_gzip_jsonl
        from armport.sr_verify_fn import load_observation_contracts, compose_observation_contracts
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            write_json(path/'emit-summary.json',dict(guest_optimizations=dict(flags=dict(
                contract='aapcs-guest-flag-liveness-v1',live_entries={},live_returns={})) ))
            records = [dict(function='root',guest_pc=0x10001000,size=4,
                            transfer='tail_import',nzcv_live=0),
                       dict(function='root',guest_pc=0x10001010,size=4,
                            transfer='tail',nzcv_live=32),
                       dict(function='helper',guest_pc=0x10003000,size=4,
                            transfer='tail_import',nzcv_live=64)]
            for rows in (records,list(reversed(records))):
                write_gzip_jsonl(path/'sr-map.jsonl.gz',rows)
                lookup = load_observation_contracts(path)
                root, helper = lookup('root'), lookup('helper')
                self.assertEqual(root.tail_nzcv,2)
                self.assertEqual(compose_observation_contracts(root,(helper,)).tail_nzcv,6)
                self.assertIsNone(lookup('missing-owner').tail_nzcv)
            # An unrecognized exit and an overlapping owner without liveness
            # must keep every flag observable, independently of record order.
            records.append(dict(function='helper',guest_pc=0x10003004,size=4,
                                transfer='unknown-future-transfer'))
            write_gzip_jsonl(path/'sr-map.jsonl.gz',records)
            lookup = load_observation_contracts(path)
            self.assertEqual(compose_observation_contracts(
                lookup('root'),(lookup('helper'),)).tail_nzcv,15)

    def test_dead_flags_and_cumulative_status_are_not_compared(self):
        from armport.sr_verify_fn import SrObservationContract, compare_function_results
        contract = SrObservationContract(fpscr_mask=~0x0800009f & 0xffffffff,
            entry_nzcv={0x10002000: 2}, pc_nzcv={0x10001010: 4}, return_nzcv=0)
        # Fault at a PC where only Z is live: N/C/V and sticky bits may differ.
        reference = self.result(nzcv=0b0110, fpscr=0x00000010)
        target = self.result(nzcv=0b1101, fpscr=0x00000001)
        self.assertEqual(compare_function_results(reference, target, observation=contract), ())
        self.assertTrue(compare_function_results(reference, target))
        # Near miss: the live Z bit and the rounding mode still compare.
        self.assertTrue(compare_function_results(reference, self.result(nzcv=0b0010, fpscr=0x10),
                                                 observation=contract))
        self.assertTrue(compare_function_results(reference, self.result(nzcv=0b0110, fpscr=0x400010),
                                                 observation=contract))
        # Call events compare the callee's entry needs (C here), imports none.
        call = lambda flags: self.result(nzcv=0, fpscr=0, events=(
            self.event('call', 0x10002000, flags), self.event('import', 'sqrtf', flags)))
        self.assertEqual(compare_function_results(call(0b1010), call(0b0011), observation=contract), ())
        self.assertTrue(compare_function_results(call(0b0010), call(0b0000), observation=contract))

    def test_fpscr_flags_compare_only_where_live(self):
        import gzip
        from armport.errors import InputError
        from armport.io import write_json
        from armport.sr_verify_fn import (compare_function_results, load_observation_contracts,
                                          observation_contract_label, observation_perturbations)
        flags = {'contract': 'aapcs-guest-flag-liveness-v1', 'live_entries': {},
                 'live_returns': {}}
        fpscr = {'contract': 'aapcs-fpscr-flag-liveness-v1',
                 'live_entries': {'0x10002000': 0, '0x10003000': 15}, 'live_returns': {}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_json(root/'emit-summary.json', {'guest_optimizations': {
                'flags': flags, 'fpscr_flags': fpscr}})
            with gzip.open(root/'sr-map.jsonl.gz', 'wt') as handle:
                handle.write('{"function": "f0", "guest_pc": 268439568, "nzcv_live": 255,'
                             ' "fpscr_nzcv_live": 128}\n'
                             '{"function": "f0", "guest_pc": 268439572, "nzcv_live": 255,'
                             ' "fpscr_nzcv_live": 0}\n')
            contract = load_observation_contracts(root)('f0')
            self.assertEqual(observation_contract_label(root), 'aapcs-guest-flag-liveness-v1+'
                             'callsite-flag-observation-v2+aapcs-fpscr-flag-liveness-v1')
            # The source oracle accepts only cumulative-status perturbations.
            self.assertEqual(observation_perturbations(contract, 0x10002000), ())
            write_json(root/'emit-summary.json', {'guest_optimizations': {'fpscr_flags': fpscr}})
            with self.assertRaises(InputError):
                load_observation_contracts(root)
        stale, exact = 0x60000010, 0x20000010
        returned = lambda value: self.result(nzcv=0, fpscr=value,
                                             events=(self.event('return', 0, 0),))
        fault = lambda value, pc: self.result(nzcv=0, fpscr=value, guest_pc=pc)
        # AAPCS: nothing reads FPSCR.NZCV after a return or at a dead fault PC.
        self.assertEqual(compare_function_results(returned(exact), returned(stale),
                                                  observation=contract), ())
        self.assertEqual(compare_function_results(fault(exact, 0x10001014),
                                                  fault(stale, 0x10001014),
                                                  observation=contract), ())
        # Near misses: N is live at the first PC, unknown PCs and other FPSCR
        # bits stay exact.
        self.assertEqual(compare_function_results(fault(exact, 0x10001010),
                                                  fault(stale, 0x10001010),
                                                  observation=contract), ())
        self.assertTrue(compare_function_results(fault(exact, 0x10001010),
                                                 fault(exact | 1 << 31, 0x10001010),
                                                 observation=contract))
        self.assertTrue(compare_function_results(fault(exact, 0x10001018),
                                                 fault(stale, 0x10001018),
                                                 observation=contract))
        self.assertTrue(compare_function_results(returned(exact), returned(exact | 0x400000),
                                                 observation=contract))
        # A composed helper without FPSCR proofs makes the final FPSCR exact.
        from armport.sr_verify_fn import compose_observation_contracts
        from dataclasses import replace as with_fields
        helper = with_fields(contract, pc_fpscr_nzcv=None)
        composed = compose_observation_contracts(contract, [helper])
        self.assertTrue(compare_function_results(fault(exact, 0x10001014),
                                                 fault(stale, 0x10001014), observation=composed))
        composed = compose_observation_contracts(contract, [contract])
        self.assertEqual(compare_function_results(fault(exact, 0x10001014),
                                                  fault(stale, 0x10001014),
                                                  observation=composed), ())

    def test_dead_caller_saved_registers_compare_only_where_live(self):
        import gzip
        from armport.io import write_json
        from armport.sr_qualify import SrObservation
        from armport.sr_verify_fn import (SrFunctionVectorResult, compare_function_results,
                                          compose_observation_contracts,
                                          load_observation_contracts, observation_contract_label)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_json(root/'emit-summary.json', {'guest_optimizations': {
                'flags': {'contract': 'aapcs-guest-flag-liveness-v1', 'live_entries': {},
                          'live_returns': {}},
                'registers': {'contract': 'aapcs-core-register-liveness-v1',
                              'live_entries': {'0x10002000': 1}, 'live_returns': {}}}})
            with gzip.open(root/'sr-map.jsonl.gz', 'wt') as handle:
                # 0x10001010: r1 live-in; 0x10001014: nothing live-in.
                handle.write('{"function": "f0", "guest_pc": 268439568, "nzcv_live": 255,'
                             ' "core_live": 512}\n'
                             '{"function": "f0", "guest_pc": 268439572, "nzcv_live": 255,'
                             ' "core_live": 0}\n')
            contract = load_observation_contracts(root)('f0')
            self.assertTrue(observation_contract_label(root).endswith(
                '+aapcs-core-register-liveness-v1'))
        def result(core, *, events=(), guest_pc=0x10001014):
            fields = {name: 0 for name in SrObservation.__dataclass_fields__}
            fields.update(core=tuple(core) + (0,) * (16 - len(core)), vectors=bytes(256),
                          memory_delta=(), guest_pc=guest_pc)
            return SrFunctionVectorResult(0, 0, tuple(events), SrObservation(**fields))
        def call(kind, target, arguments):
            from armport.sr_verify_fn import SrFunctionEvent
            return SrFunctionEvent(0, 0, kind, target, 0x10001008, arguments, 0, 0, bytes(64))
        exact, stale = [1, 2, 3, 4] + [0] * 8 + [5], [1, 9, 9, 9] + [0] * 8 + [9]
        same = lambda left, right: compare_function_results(left, right, observation=contract)
        # A fault where no caller-saved register is live; a return compares
        # r0-r3 but not r12; a direct call compares its callee's arguments.
        self.assertEqual(same(result(exact), result(stale)), ())
        self.assertEqual(same(result(exact, events=(call('return', 0, (0,) * 4),)),
                              result(exact[:12] + [7], events=(call('return', 0, (0,) * 4),))), ())
        self.assertEqual(same(result([], events=(call('call', 0x10002000, (1, 2, 3, 4)),)),
                              result([], events=(call('call', 0x10002000, (1, 9, 9, 9)),))), ())
        # Near misses: a live fault register, a return value, an import's
        # arguments and an unknown PC stay exact.
        self.assertTrue(same(result(exact, guest_pc=0x10001010),
                             result(stale, guest_pc=0x10001010)))
        self.assertTrue(same(result(exact, events=(call('return', 0, (0,) * 4),)),
                             result(stale, events=(call('return', 0, (0,) * 4),))))
        self.assertTrue(same(result([], events=(call('import', 'f', (1, 2, 3, 4)),)),
                             result([], events=(call('import', 'f', (1, 9, 3, 4)),))))
        self.assertTrue(same(result(exact, guest_pc=0x10001018),
                             result(stale, guest_pc=0x10001018)))
        from dataclasses import replace as with_fields
        composed = compose_observation_contracts(contract, [with_fields(contract, pc_core=None)])
        self.assertTrue(compare_function_results(result(exact), result(stale),
                                                 observation=composed))

    def test_conservative_boundary_compares_every_public_interface(self):
        from armport.errors import InputError
        from armport.io import write_json
        from armport.sr_verify_fn import compare_function_results, load_observation_contracts
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def contract(name):
                write_json(root/'emit-summary.json', {'guest_optimizations': {'flags': {
                    'contract': name, 'live_entries': {'0x10002000': 2, '0x10003000': 0},
                    'live_returns': {'f0': 15}}}})
                import gzip
                with gzip.open(root/'sr-map.jsonl.gz', 'wt') as handle:
                    handle.write('{"function": "f0", "guest_pc": 268439568, "nzcv_live": 64}\n')
                return load_observation_contracts(root)('f0')
            conservative = contract('conservative-guest-flag-liveness-v1')
            aapcs = contract('aapcs-guest-flag-liveness-v1')
            events = lambda target, flags: self.result(nzcv=0, fpscr=0, events=(
                self.event('call', target, flags),))
            # A known entry compares its own needs under either contract.
            for item in (conservative, aapcs):
                self.assertEqual(compare_function_results(events(0x10002000, 0b1010),
                                                          events(0x10002000, 0b0010), observation=item), ())
                self.assertEqual(compare_function_results(events(0x10003000, 0b1010),
                                                          events(0x10003000, 0b0000), observation=item), ())
            # Targets outside the library and imports are public interfaces.
            outside = events(0x20000000, 0b1000), events(0x20000000, 0b0000)
            self.assertEqual(compare_function_results(*outside, observation=aapcs), ())
            self.assertTrue(compare_function_results(*outside, observation=conservative))
            imports = [self.result(nzcv=0, fpscr=0, events=(self.event('import', 'sqrtf', flags),))
                       for flags in (0b0001, 0b0000)]
            self.assertEqual(compare_function_results(*imports, observation=aapcs), ())
            self.assertTrue(compare_function_results(*imports, observation=conservative))
            with self.assertRaisesRegex(InputError, 'unknown flag boundary'):
                contract('trust-me-v1')


class FakeImage:
    """Immutable words: the code page (literals) and one relocated RELRO page."""

    def __init__(self, code, relro):
        self.code, self.relro = code, relro

    def read(self, address, size, signed=False):
        for base, data in ((BASE+START, self.code), (BASE+0x3000, self.relro)):
            if base <= address and address + size <= base + len(data) and address % min(size, 4) == 0:
                value = int.from_bytes(data[address-base:address-base+size], 'little')
                if signed and value >> (8*size-1):
                    value -= 1 << (8*size)
                return value & ((1 << (8*size)) - 1 if size == 8 else 0xffffffff)
        return None


class ImageConstantExecution(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.executor = NativeTargetExecutor(build_native_executor(Path(cls.temp.name)/'exec.so'))
        cls.registry = product_registry()

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def pic_source(self):
        # Literal offsets are relative to the add's PC value (its address + 8).
        add_pc = BASE + START + 8 + 8
        relro = bytearray(4096)
        relro[0x10:0x14] = (BASE + 0x5000).to_bytes(4, 'little')
        lines = [
            'ldr r0, 1f', 'ldr r1, 2f', 'add r0, pc, r0', 'ldr r0, [r0, r1]', 'ldr r2, [r0]',
            'vldr s3, 3f', 'mov r5, r0', 'ldr r6, [r5, #4]', 'ldrsh r7, 4f', 'vldr d6, 5f',
            'ldr r8, 2f', 'ldr r8, [r9, r8]',
            f'1: .word {(BASE + 0x3000 - add_pc) & 0xffffffff}', '2: .word 0x10',
            '3: .float 1.5', '4: .word 0xffff8001', '.p2align 3', '5: .double -2.25']
        return assemble_arm(lines), bytes(relro), 12

    def lower(self, code, count, image, fold=True):
        from armport.sr_image_constants import fold_function, fold_lines
        function, resolver = function_of(code, count=count)
        folds, relied_in, relied_out = fold_function(function, resolver, image, entries={START}) \
            if fold else ({}, (), ())
        body = []
        for index, pc in enumerate(function.pcs):
            instruction = decoded(pc)
            instance = TemplateInstance('A32', pc.encoding, None, {'base_mnemonic': instruction.mnemonic})
            context = TemplateContext.create(pc.rva, guest_pc=BASE+pc.rva)
            if index in folds:
                lines = fold_lines(folds[index], shorten=True)
            elif instruction.control is not None:
                template = control_template(instance, context)
                target = (template.static_target & ~1) - BASE
                lines = bind_control(template, (f'b .Lg_{target:08x}',),
                                     skip_label=f'.Lskip_{pc.rva:08x}').lines
            else:
                lines = self.registry.emit(instance, context).lines
            body += [f'.Lg_{pc.rva:08x}:', *lines]
        body.append(f'.Lg_{START+4*count:08x}:')
        return folds, relied_in, assemble_template(TemplateResult(lines=tuple(body)))

    def test_thumb_adr_folds_from_the_word_aligned_pc(self):
        from types import SimpleNamespace
        from armport.sr_decode import decode
        from armport.sr_image_constants import _evaluate
        for isa, encoding, expected in (
                ('T16', '01a0', 0x1008),        # adr r0, #4
                ('T32', '0ff20400', 0x1008),    # adr.w r0, #+4
                ('T32', 'aff20800', 0x0FFC),    # adr.w r0, #-8
                ('T16', '7844', 0x1016)):       # add r0, pc is not aligned
            instruction = decode(isa, bytes.fromhex(encoding), 0x1002)
            fold = _evaluate(SimpleNamespace(isa=isa), instruction, {0: 0x10}, None)
            with self.subTest(encoding=encoding):
                self.assertEqual((fold.register, fold.value), (0, expected))

    def test_shortest_folded_encodings_preserve_guest_registers_and_flags(self):
        from armport.sr_image_constants import Fold, fold_lines

        states = [deterministic_selftest_state(5)]
        # Zero and FMOV 8-bit float immediates need no GPR: 1.5, -2.25.
        for kind, register, value in (('core', 4, 0x00ff00ff), ('s', 3, 0xffff8001),
                                      ('d', 7, 0x00ff00ff00ff00ff), ('s', 2, 0),
                                      ('s', 13, 0x3fc00000), ('d', 3, 0),
                                      ('d', 5, 0xc002000000000000)):
            with self.subTest(kind=kind):
                fold = Fold(kind, register, value, (), 0)
                canonical = fold_lines(fold)
                compact = fold_lines(fold, shorten=True)
                self.assertLess(len(compact), len(canonical))
                if value in {0, 0x3fc00000, 0xc002000000000000}:
                    self.assertEqual(len(compact), 2)
                    self.assertNotIn('11', compact[0])
                original, shortened = [
                    self.executor.execute(assemble_template(TemplateResult(lines=lines)), states,
                        guest_pc=BASE+START, guest_instruction_size=4)
                    for lines in (canonical, compact)]
                self.assertEqual(original, shortened)

    def test_pic_chain_folds_to_the_loaded_values_and_matches_arm(self):
        import unicorn
        from unicorn import arm_const as arm
        from armport.sr_target_exec import SrMappedPage
        code, relro, count = self.pic_source()
        folds, relied_in, assembled = self.lower(code, count, FakeImage(code, relro))
        # Two literals, add pc, the GOT slot, the float, the half and double;
        # the third load is mutable data, the last one has an unknown base.
        self.assertEqual(sorted(folds), [0, 1, 2, 3, 5, 8, 9, 10])
        self.assertEqual(folds[3].value, BASE + 0x5000)
        self.assertEqual(folds[8].value, 0xffff8001)
        self.assertNotIn(11, folds)
        # The GOT slot load relies on r0 and r1 from the literal loads.
        self.assertEqual(relied_in[3], 0b11)
        data = bytes(range(256)) * 16
        page_code = code + bytes(4096 - len(code))
        pages = [SrMappedPage(BASE+START, page_code, writable=False),
                 SrMappedPage(BASE+0x3000, relro, writable=False),
                 SrMappedPage(BASE+0x5000, data)]
        states = []
        for index in range(8):
            state = deterministic_selftest_state(index)
            core = list(state.core)
            core[9] = BASE + 0x5000 + 4 * index
            states.append(replace(state, core=tuple(core)))
        observations = self.executor.execute(assembled, states, guest_pc=BASE+START,
                                             guest_instruction_size=4, pages=pages)
        reference = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
        for page in pages:
            reference.mem_map(page.guest_address, 4096)
        registers = [getattr(arm, f'UC_ARM_REG_R{i}') for i in range(13)] + [
            arm.UC_ARM_REG_SP, arm.UC_ARM_REG_LR]
        for state, actual in zip(states, observations):
            for page in pages:
                reference.mem_write(page.guest_address, page.contents)
            reference.reg_write(arm.UC_ARM_REG_CPSR, 0x10 | state.nzcv << 28)
            reference.reg_write(arm.UC_ARM_REG_FPEXC, 0x40000000)
            for register, value in zip(registers, state.core):
                reference.reg_write(register, value)
            for q in range(16):
                reference.reg_write(getattr(arm, f'UC_ARM_REG_Q{q}'),
                                    int.from_bytes(state.vectors[q*16:q*16+16], 'little'))
            reference.emu_start(BASE+START, BASE+START+4*count, count=64)
            self.assertEqual(actual.outcome, 1)
            self.assertEqual(actual.core[:15], tuple(reference.reg_read(r) for r in registers))
            self.assertEqual(actual.nzcv, reference.reg_read(arm.UC_ARM_REG_CPSR) >> 28)
            self.assertEqual(actual.vectors, b''.join(reference.reg_read(
                getattr(arm, f'UC_ARM_REG_Q{q}')).to_bytes(16, 'little') for q in range(16)))

    def test_joins_and_mutable_words_do_not_fold(self):
        from armport.sr_image_constants import fold_function
        code = assemble_arm(['cmp r2, #0', 'ldreq r0, 1f', 'ldrne r0, 2f', 'add r0, pc, r0',
                             'ldr r3, 1f', 'bl 3f', 'add r3, pc, r3', 'b 4f',
                             '1: .word 4', '2: .word 8', '3: bx lr', '4: nop'])
        function, resolver = function_of(code, count=8)
        folds, _, _ = fold_function(function, resolver, FakeImage(code, bytes(4096)), entries={START})
        # Conditional literal loads and values across a call stay dynamic.
        self.assertEqual(sorted(folds), [4])
        self.assertIsNone(FakeImage(code, bytes(16)).read(BASE+0x5000, 4))

    def test_source_proved_call_returns_keep_loop_carried_values_dynamic(self):
        from armport.sr_image_constants import fold_function
        for register, limit in ((4, 7), (5, 23), (9, 61)):
            for transfer, fact in (('ldr pc, [r6, r7]', 'indirect_call_idioms'),
                                   ('b 3f', 'call_branches')):
                with self.subTest(register=register, transfer=transfer):
                    code = assemble_arm([
                        f'mov r{register}, #0', 'b 2f',
                        '1: mov lr, pc', transfer,
                        f'2: add r{register}, r{register}, #1',
                        f'cmp r{register}, #{limit}', 'bne 1b',
                        '3: nop',
                    ])
                    function, resolver = function_of(code)
                    getattr(function, fact).add(START + 3*4)
                    folds, _, _ = fold_function(function, resolver,
                        FakeImage(code, bytes(4096)), entries={START})
                    self.assertNotIn(4, folds)

    def test_call_return_forgets_old_constants_but_new_definitions_can_fold(self):
        from armport.sr_image_constants import fold_function
        code = assemble_arm([
            'mov r4, #3', 'mov lr, pc', 'ldr pc, [r6, r7]',
            'add r5, r4, #1', 'mov r4, #9', 'add r5, r4, #2',
        ])
        function, resolver = function_of(code)
        image = FakeImage(code, bytes(4096))
        # An unproved indirect transfer remains terminal; inventing a return
        # edge would admit facts for instructions that are not reachable.
        folds, _, _ = fold_function(function, resolver, image, entries={START})
        self.assertNotIn(3, folds)
        self.assertNotIn(5, folds)
        function.indirect_call_idioms.add(START + 2*4)
        folds, relied_in, relied_out = fold_function(function, resolver, image,
                                                    entries={START})
        self.assertNotIn(3, folds)
        self.assertEqual(folds[5].value, 11)
        self.assertEqual(relied_in[5], 1 << 4)
        self.assertEqual(relied_out[2], 0)


def link_arm_library(directory, lines):
    """An ARM32 shared object with -z relro, as Android links it."""
    source = Path(directory)/'library.s'
    source.write_text('.syntax unified\n.arch armv7-a\n.arm\n' + '\n'.join(lines) + '\n')
    subprocess.run(['arm-linux-gnueabihf-as', '-o', str(source.with_suffix('.o')), str(source)],
                   check=True, capture_output=True)
    output = Path(directory)/'library.so'
    subprocess.run(['arm-linux-gnueabihf-ld', '-shared', '-z', 'relro', '-z', 'now', '-o',
                    str(output), str(source.with_suffix('.o'))], check=True, capture_output=True)
    return output


class ImageWordPolicy(unittest.TestCase):
    """Only literal pools and GOT slots fold; other immutable data stays a load."""

    def test_literals_and_got_fold_rodata_and_vtables_do_not(self):
        from armport.sr_image_constants import ImageWords
        with tempfile.TemporaryDirectory() as directory:
            library = link_arm_library(directory, [
                '.text', 'f: ldr r0, 1f', 'ldr r1, 2f', 'bx lr',
                '1: .word 0x11223344', '2: .word table(GOT)',
                '.section .rodata', 'constant: .word 0x55667788',
                '.section .data.rel.ro,"aw"', 'table: .word f',
                '.data', 'value: .word 7'])
            words = ImageWords(library, BASE)
            with library.open('rb') as handle:
                elf = ELFFile(handle)
                address = {name: elf.get_section_by_name(name)['sh_addr']
                           for name in ('.text', '.rodata', '.data.rel.ro', '.got', '.data')}
            self.assertEqual(words.read(BASE+address['.text']+12, 4), 0x11223344)
            # The GOT slot of `table` holds its relocated address.
            got = [words.read(BASE+address['.got']+offset, 4) for offset in range(0, 16, 4)]
            self.assertIn(BASE+address['.data.rel.ro'], got)
            # Immutable but not foldable: .rodata and the vtable-like RELRO word.
            self.assertIsNone(words.read(BASE+address['.rodata'], 4))
            self.assertIsNone(words.read(BASE+address['.data.rel.ro'], 4))
            # Near misses: writable data, and a literal read past its section.
            self.assertIsNone(words.read(BASE+address['.data'], 4))
            self.assertIsNone(words.read(BASE+address['.text']+16, 8))
            self.assertEqual(words.protection_imports, ())

    def test_protection_imports_are_reported(self):
        from armport.sr_image_constants import ImageWords
        with tempfile.TemporaryDirectory() as directory:
            library = link_arm_library(directory, [
                '.text', 'f: b mprotect(PLT)', '.word pkey_mprotect(GOT)', 'bl mmap(PLT)'])
            self.assertEqual(ImageWords(library, BASE).protection_imports,
                             ('mprotect', 'pkey_mprotect'))


class PatchFacts(unittest.TestCase):
    """The on-device patch resolver against SRCF facts (native build)."""

    def test_patches_that_break_rewrites_are_rejected(self):
        import shutil
        root = Path(__file__).resolve().parents[1]
        from tests.configured_paths import MOD_CPP_DIR as cpp, available
        if not shutil.which('g++') or not available(cpp):
            self.skipTest('requires ARMPORT_MOD_CPP_DIR and native compiler')
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            (output/'android').mkdir()
            (output/'android/log.h').write_text('#define ANDROID_LOG_ERROR 6\n'
                'extern "C" int __android_log_print(int,const char*,const char*,...);\n')
            result = subprocess.run(['g++', '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror',
                '-Wno-missing-field-initializers', '-I'+str(output), '-I'+str(cpp),
                '-I'+str(root/'native/sr_hook'), '-I'+str(root/'native/sr_runtime'),
                str(root/'native/sr_hook/sr_mod_patch.cpp'),
                str(root/'native/sr_hook/tests/mod_patch_facts_tests.cpp'),
                '-pthread', '-o', str(output/'facts-test')], capture_output=True, text=True, timeout=120)
            self.assertEqual(result.returncode, 0, result.stderr[-4000:])
            result = subprocess.run([str(output/'facts-test')], capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_fact_blob_follows_length_order(self):
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
        from sr_mod_code_map import build_facts, build_rows
        rows = [dict(guest_pc=0x1000+4*i, isa='A32', size=4, function='f', rva=i,
                     host_start=20+4*i, host_end=24+4*i, nzcv_live=i) for i in range(5)]
        rows[2]['fact_regs'] = 0x20000
        rows[3]['folded_words'] = [0x2000]
        blob, _ = build_rows(rows)
        facts = build_facts(rows)
        import struct
        magic, version, flags, pairs, folded, _ = struct.unpack_from('<6I', facts)
        length_count = struct.unpack_from('<6I', blob)[3]
        self.assertEqual((magic, version, flags, pairs, folded), (0x46435253, 1, length_count, 1, 1))
        self.assertEqual(facts[24:29], bytes(range(5)))
        self.assertEqual(build_facts([{k: v for k, v in row.items() if k not in
                                       {'nzcv_live', 'fact_regs', 'folded_words'}} for row in rows]), b'')


if __name__ == '__main__':
    unittest.main()
