from __future__ import annotations

import unittest
import tempfile
import shutil
import subprocess
import struct
from pathlib import Path
from unittest.mock import patch

from armport.sr_contract import get_sr_contract
from armport.sr_engine_labels import relax_cold_conditional_branches
from armport.sr_function import (
    CATCH_POP_LINES,
    EmitLibrary,
    LONG_BRANCH_GUEST_BYTES,
    _Function,
    _FunctionEmitter,
    _Pc,
    _Resolver,
    product_registry,
    run_sr_emit,
    template_identity_hash,
    local_subroutine_targets,
    load_library_functions,
    attach_landing_pads,
)
from armport.sr_template_core import TemplateContext, TemplateInstance, TemplateResult, trap_immediate
from armport.sr_templates_ctl import control_template
from armport.sr_decode import decode
from armport.sr_call_idioms import bind_source_indirect_calls, reject_source_call_entry_joins
from armport.sr_jump_tables import bind_source_jump_tables, balanced_jump_dispatch
from armport.errors import InputError
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UcError, UC_HOOK_CODE, UC_ARCH_ARM, UC_ARCH_ARM64, UC_MODE_ARM
from unicorn import arm_const, arm64_const

BASE = 0x1000_0000


class ColdBranchRelaxationTests(unittest.TestCase):
    def test_only_generated_cold_targets_use_inverted_local_skips(self):
        source = (
            "tbnz x11, #63, .Lsr_promoted_cold_00001000",
            "cbz w12, sr_region_cold_00001004",
            "b.eq .Lsr_promoted_cold_00001008",
            "cbz w14, .Lsr_dag_cold_0000100c",
            "cbnz x13, .Lordinary_local_label",
        )
        actual, count = relax_cold_conditional_branches(source, BASE)
        self.assertEqual(count, 4)
        self.assertEqual(actual[:3], [
            "tbz x11, #63, .Lsr_far_cold_skip_10000000_000000",
            "b .Lsr_promoted_cold_00001000",
            ".Lsr_far_cold_skip_10000000_000000:",
        ])
        self.assertEqual(actual[3:6], [
            "cbnz w12, .Lsr_far_cold_skip_10000000_000001",
            "b sr_region_cold_00001004",
            ".Lsr_far_cold_skip_10000000_000001:",
        ])
        self.assertIn("b .Lsr_dag_cold_0000100c", actual)
        self.assertEqual(actual[-1], source[-1])

    def test_signed_branch_limits_cover_both_directions(self):
        target = ".Lsr_address_cold_00001000"
        for opcode, reach in (("tbnz x11, #63,", 1 << 15), ("cbz w12,", 1 << 20),
                              ("b.eq", 1 << 20)):
            branch = f"{opcode} {target}"
            for displacement in (-reach - 4, -reach, reach - 4, reach):
                with self.subTest(opcode=opcode, displacement=displacement):
                    if displacement < 0:
                        source = [f"{target}:", f".zero {-displacement}", branch]
                    else:
                        source = [branch, f".zero {displacement - 4}", f"{target}:"]
                    actual, count = relax_cold_conditional_branches(source, BASE)
                    if -reach <= displacement < reach:
                        self.assertEqual((actual, count), (source, 0))
                    else:
                        self.assertEqual(count, 1)
                        self.assertIn(f"b {target}", actual)

    def test_cold_branch_proof_rejects_unbound_or_uncertain_targets(self):
        target = ".Lsr_address_cold_00001000"
        branch = f"tbz x11, #10, {target}"
        for middle in ([".section .elsewhere"], [".inst 0xd503201f"], [".byte 0"],
                       [target+":"], [f".globl {target}"]):
            with self.subTest(middle=middle):
                source = [branch, *middle, target+":"]
                self.assertEqual(relax_cold_conditional_branches(source, BASE)[1], 1)


def _word(value: int) -> bytes:
    return value.to_bytes(4, "little")


def _function(ordinal: int, start: int, words: list[int], **facts) -> _Function:
    pcs = [_Pc(start + 4 * index, "A32", 4, _word(word), None, "owned_packet")
           for index, word in enumerate(words)]
    function = _Function(ordinal, f"lib:fn{ordinal}", f"fn{ordinal}", start, "arm", pcs,
                         [(start, "arm", "primary_function_entry")])
    for name, value in facts.items():
        setattr(function, name, value)
    return function


def _inline_switch(start, index_register=0, maximum=1):
    count = maximum+1
    first_body = start+12+4*count
    default = first_body+8*count
    def branch(pc, target):
        return 0xea000000 | (((target-pc-8)//4)&0xffffff)
    words = [0xe3500000 | index_register << 16 | maximum,
             0x908ff100 | index_register, branch(start+8,default)]
    words += [branch(start+12+4*i,first_body+8*i) for i in range(count)]
    for i in range(count):words += [0xe3a01000 | (10+i),0xe12fff1e]
    words += [0xe3a01063,0xe12fff1e]
    returns = {first_body+8*i+4 for i in range(count)} | {default+4}
    return _function(0,start,words,returns=returns)


class TransferRuleTests(unittest.TestCase):
    def test_short_stack_pairing_uses_the_existing_pc_anchor(self):
        function = _function(0, 0x1000, [0xE92D48F0, 0xE92D4FF0])
        resolver = _Resolver(self.library, [function], {}, {})
        resolver.build()
        census = {("A32", pc.encoding.hex(), None): {
            "instance_key": {"isa": "A32", "encoding": pc.encoding.hex(), "it_cond": None},
            "form_key": {"base_mnemonic": "push"},
        } for pc in function.pcs}
        baseline = _FunctionEmitter(resolver, function, census, product_registry(), self.contract).emit()
        candidate = _FunctionEmitter(resolver, function, census, product_registry(), self.contract,
            engine_lowering_version="region-v2", guest_facts={"stack_alignment": True}).emit()
        for before, after in zip(baseline.records, candidate.records, strict=True):
            self.assertEqual(before["guest_pc"], after["guest_pc"])
            self.assertIn("paired-stack-transfers", after["engine_lowering"]["rules"])
            self.assertNotIn("engine_region", after)
        self.assertIn("stp w19, w20, [x12]", candidate.text)
        self.assertIn("tbz w11, #12, .Lsr_stack_pair_", candidate.text)

    def test_construction_reuse_requires_current_frame_policy(self):
        from armport.sr_function import PRIVATE_CALL_FRAME_POLICY, require_current_frame_policy
        require_current_frame_policy(dict(private_call_frame_policy=PRIVATE_CALL_FRAME_POLICY))
        for value in (None,'owner-local-v1','unknown'):
            with self.subTest(policy=value),self.assertRaises(InputError):
                require_current_frame_policy(dict(private_call_frame_policy=value))

    def setUp(self) -> None:
        # fn0 at 0x1000: b local, b fn1 (proved tail), b fn2+4 (fragment),
        # bl fn1, bl fn2+8 (call into a non-entry), bx lr (return)
        self.fn0 = _function(0, 0x1000, [
            0xEA000000,  # 0x1000 b 0x1008
            0xEA0003FE,  # 0x1004 b 0x2004? (patched below)
            0xE1A00000,  # 0x1008 nop
            0xE12FFF1E,  # 0x100c bx lr
        ], returns={0x100C})
        self.fn1 = _function(1, 0x2000, [0xE1A00000, 0xE12FFF1E], returns={0x2004})
        self.fn2 = _function(2, 0x3000, [0xE1A00000, 0xE1A00000, 0xE12FFF1E], returns={0x3008})
        self.library = EmitLibrary("libMBExpMobile.so", Path("x"), Path("x"), Path("x"), BASE)
        self.resolver = _Resolver(self.library, [self.fn0, self.fn1, self.fn2], {0x4000: "memcpy"}, {})
        self.resolver.build()
        self.contract = get_sr_contract()

    def _transfer(self, function: _Function, rva: int, word: int):
        guest = BASE + rva
        instance = TemplateInstance("A32", _word(word), None, {"base_mnemonic": "b"})
        template = control_template(instance, TemplateContext(guest, self.contract, guest_pc=guest))
        emitter = _FunctionEmitter(self.resolver, function, {}, product_registry(), self.contract)
        return emitter.transfer(function.pcs[(rva - function.start) // 4], guest, template), emitter

    def test_local_branch(self) -> None:
        (lines, kind), _ = self._transfer(self.fn0, 0x1000, 0xEA000000)
        self.assertEqual((lines, kind), (("b .Lg_00001008",), "local"))

    def test_thumb_branch_to_next_binds_across_owner_but_elides_locally(self):
        for joined in (False, True):
            first = _Function(0,'thumb0','thumb0',0x5000,'thumb',
                [_Pc(0x5000,'T16',2,bytes.fromhex('ffe7'),None,'owned_packet')],
                [(0x5000,'thumb','primary_function_entry')])
            following = _Pc(0x5002,'T16',2,bytes.fromhex('7047'),None,'owned_packet')
            body = _Function(1,'thumb1','thumb1',0x5002,'thumb',[following],
                             [(0x5002,'thumb','primary_function_entry')],returns={0x5002})
            if joined: first.pcs.append(following)
            functions = [first] if joined else [first,body]
            resolver = _Resolver(self.library,functions,{},{}); resolver.build()
            census = {('T16','ffe7',None):dict(instance_key=dict(
                isa='T16',encoding='ffe7',it_cond=None),form_key=dict(base_mnemonic='b'))}
            emitter = _FunctionEmitter(resolver,first,census,product_registry(),self.contract)
            lines,record = emitter.emit_pc(first.pcs[0],BASE+0x5000)
            self.assertEqual(record['transfer'],'elided' if joined else 'continuation')
            self.assertEqual(lines,['nop'] if joined else ['b sr_fc_10005002'])

    def test_proved_tail_restores_frame(self) -> None:
        self.fn0.tail_edges[0x1004] = "function_entry"
        (lines, kind), _ = self._transfer(self.fn0, 0x1004, 0xEA0003FD)  # b 0x2000
        self.assertEqual(kind, "tail")
        self.assertEqual(lines, ("ldp x29, x30, [sp], #32", "b sr_f_10002000"))

    def test_unproved_cross_function_branch_is_a_continuation(self) -> None:
        (lines, kind), _ = self._transfer(self.fn0, 0x1004, 0xEA0007FD)  # b 0x3000
        self.assertEqual((lines, kind), (("b sr_fc_10003000",), "continuation"))
        self.assertIn(0x3000, self.resolver.continuations[2])

    def test_call_into_non_entry_creates_call_target_entry(self) -> None:
        (lines, kind), _ = self._transfer(self.fn0, 0x1004, 0xEB0007FE)  # bl 0x3004
        self.assertEqual((lines, kind), (("bl sr_f_10003004",), "call"))
        self.assertIn(0x3004, self.resolver.extra_entries[2])

    def test_plt_call_resolves_to_import_thunk(self) -> None:
        (lines, kind), _ = self._transfer(self.fn0, 0x1004, 0xEB000BFD)  # bl 0x4000
        self.assertEqual((lines, kind), (("bl sr_thunk_memcpy",), "call_import"))

    def test_return_checks_expected_address_without_flags(self) -> None:
        (lines, kind), emitter = self._transfer(self.fn0, 0x100C, 0xE12FFF1E)
        self.assertEqual(kind, "return")
        self.assertEqual(lines[:3], ("ldr w17, [x29, #16]", "eor w17, w17, w16",
                                     "cbnz w17, .Lsr_ret_mismatch_0000100c"))
        self.assertEqual(lines[-2:], ("ldp x29, x30, [sp], #32", "ret"))
        self.assertTrue(all(not line.startswith(("cmp", "tst", "subs")) for line in lines))
        self.assertIn(".Lsr_ret_mismatch_0000100c:", emitter.trailer)

    def test_jump_table_dispatch_is_flag_free(self) -> None:
        self.fn0.jump_tables[0x1008] = (0x1000, 0x1008, 0x1008)
        (lines, kind), _ = self._transfer(self.fn0, 0x1008, 0xE12FFF13)  # bx r3
        self.assertEqual(kind, "jump_table")
        self.assertEqual(sum(line.startswith("cbz w13") for line in lines), 2)
        self.assertTrue(lines[-1].startswith("b .Lsr_trap_sr_jt_range"))

    def test_large_jump_table_is_balanced_deterministic_and_flag_free(self):
        owner = _inline_switch(0x1000, maximum=31)
        self.assertEqual(bind_source_jump_tables([owner]), 1)
        resolver = _Resolver(self.library, [owner], {}, {})
        resolver.build()
        emitter = _FunctionEmitter(resolver, owner, {}, product_registry(), self.contract)
        targets = owner.jump_tables[0x1004]
        lines = emitter.jump_table(owner.pcs[1], BASE + 0x1004, targets)
        self.assertEqual(lines, emitter.jump_table(
            owner.pcs[1], BASE + 0x1004, (*reversed(targets), *targets)))
        self.assertEqual(sum(line.startswith('b .Lg_') for line in lines), len(targets))
        self.assertTrue(any(line.startswith('tbnz x13, #63,') for line in lines))
        self.assertFalse(any(line.startswith(('cmp ', 'tst ', 'subs ', 'msr ', 'mrs '))
                             for line in lines))
        with self.assertRaisesRegex(InputError, 'SR_EMIT_JUMP_TABLE'):
            emitter.jump_table(owner.pcs[1], BASE + 0x1004, (*targets, 0x9000))

    def test_unknown_return_requires_exact_activation_address_and_cleans_catch(self) -> None:
        self.fn0.returns.clear()
        self.fn0.catch_pads[0x1008] = 'lsda'
        (lines, kind), emitter = self._transfer(self.fn0, 0x100C, 0xE12FFF1E)
        self.assertEqual(kind, 'dispatch_jump_or_return')
        self.assertEqual(lines[:3], ('ldr w17, [x29, #16]', 'eor w17, w17, w16',
                                    'cbnz w17, .Lsr_jump_dispatch_0000100c'))
        self.assertEqual(lines.count('ldp x29, x30, [sp], #32'), 2)
        self.assertEqual(lines.count(CATCH_POP_LINES[0]), 2)
        self.assertEqual(lines[-1], 'b sr_dispatch_jump')
        self.assertFalse(emitter.trailer)
        self.assertTrue(all(not line.startswith(('cmp', 'tst', 'subs')) for line in lines))

    def test_large_function_uses_local_long_return_and_jump_table_branches(self) -> None:
        words = [0xE1A00000] * (LONG_BRANCH_GUEST_BYTES // 4)
        large = _function(3, 0x5000, words, returns={0x5000})
        resolver = _Resolver(self.library, [large], {}, {})
        resolver.build()
        emitter = _FunctionEmitter(resolver, large, {}, product_registry(), self.contract)
        self.assertTrue(emitter.long_branches)

        return_template = control_template(
            TemplateInstance("A32", _word(0xE12FFF1E), None, {"base_mnemonic": "bx"}),
            TemplateContext(BASE + 0x5000, self.contract, guest_pc=BASE + 0x5000),
        )
        return_lines, kind = emitter.dynamic_transfer(large.pcs[0], BASE + 0x5000,
                                                      return_template)
        self.assertEqual(kind, "return")
        self.assertIn("cbz w17, .Lsr_ret_ok_00005000", return_lines)
        self.assertTrue(any(line.startswith("brk #") for line in return_lines))
        self.assertNotIn(".Lsr_ret_mismatch_00005000:", emitter.trailer)

        large.jump_tables[0x5004] = (0x5000, large.pcs[-1].rva)
        table_template = control_template(
            TemplateInstance("A32", _word(0xE12FFF13), None, {"base_mnemonic": "bx"}),
            TemplateContext(BASE + 0x5004, self.contract, guest_pc=BASE + 0x5004),
        )
        table_lines, kind = emitter.dynamic_transfer(large.pcs[1], BASE + 0x5004,
                                                     table_template)
        self.assertEqual(kind, "jump_table")
        self.assertEqual(sum(line.startswith("cbnz w13") for line in table_lines), 2)
        self.assertEqual(sum(line.startswith("b .Lg_") for line in table_lines), 2)
        self.assertTrue(any(line.startswith("brk #") for line in table_lines[-2:]))
        self.assertTrue(all(not line.startswith(("cmp", "tst", "subs"))
                            for line in (*return_lines, *table_lines)))

    def test_long_branch_threshold_has_a_deterministic_near_miss(self) -> None:
        below = _function(
            3, 0x5000,
            [0xE1A00000] * (LONG_BRANCH_GUEST_BYTES // 4 - 1),
        )
        at = _function(
            4, 0x15000,
            [0xE1A00000] * (LONG_BRANCH_GUEST_BYTES // 4),
        )
        resolver = _Resolver(self.library, [below, at], {}, {})
        resolver.build()
        self.assertFalse(_FunctionEmitter(
            resolver, below, {}, product_registry(), self.contract,
        ).long_branches)
        self.assertTrue(_FunctionEmitter(
            resolver, at, {}, product_registry(), self.contract,
        ).long_branches)

    def test_identity_hash_ignores_embedded_pc(self) -> None:
        first = TemplateResult(lines=("b.ne .Lsr_cond_skip_10001000", "nop", ".Lsr_cond_skip_10001000:"))
        second = TemplateResult(lines=("b.ne .Lsr_cond_skip_10002000", "nop", ".Lsr_cond_skip_10002000:"))
        self.assertEqual(template_identity_hash(first, 0x1000_1000),
                         template_identity_hash(second, 0x1000_2000))
        trap_a = TemplateResult(lines=("brk #1", ".word 0x10001000"), control_kind="trap",
                                trap_code="SR_UNSUPPORTED_INSTANCE")
        trap_b = TemplateResult(lines=("brk #1", ".word 0x10002000"), control_kind="trap",
                                trap_code="SR_UNSUPPORTED_INSTANCE")
        self.assertEqual(template_identity_hash(trap_a, 0x1000_1000),
                         template_identity_hash(trap_b, 0x1000_2000))


@unittest.skipUnless(shutil.which('aarch64-linux-gnu-as'), 'AArch64 assembler required')
class CoalescedReturnExecutionTests(unittest.TestCase):
    def test_balanced_dispatch_scales_to_large_tables_without_short_branch_overflow(self):
        from armport.sr_target_exec import assemble_template

        for count in (9, 950, 4097):
            destinations = [(0x70000001 + i * 0x1000, i * 4) for i in range(count)]
            lines = list(balanced_jump_dispatch(destinations, prefix='.Ltree', failure='.Lbad'))
            for index, (_, rva) in enumerate(destinations):
                lines += [f'.Lg_{rva:08x}:', f'movz w0, #{index}', 'b .Ldone']
            lines += ['.Lbad:', f"brk #{trap_immediate('SR_JT_RANGE', get_sr_contract())}",
                      '.Ldone:']
            assembled = assemble_template(TemplateResult(lines=tuple(lines)))
            chosen = range(count) if count <= 950 else (0, 1, count // 2, count - 2, count - 1)
            for index in chosen:
                target = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
                target.mem_map(0x10000, (len(assembled.code) + 4095) & ~4095)
                target.mem_write(0x10000, assembled.code)
                target.reg_write(arm64_const.UC_ARM64_REG_X16, destinations[index][0])
                nzcv = (index % 16) << 28
                target.reg_write(arm64_const.UC_ARM64_REG_NZCV, nzcv)
                visited = []
                target.hook_add(UC_HOOK_CODE, lambda uc, pc, size, user: visited.append(pc))
                target.emu_start(0x10000, 0x10000 + assembled.template_size, count=200)
                self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_PC),
                                 0x10000 + assembled.template_size)
                self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_W0), index)
                self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_NZCV), nzcv)
                self.assertLessEqual(len(visited), 7 * count.bit_length() + 3)

    def test_large_source_jump_table_matches_arm(self):
        for register, maximum, start in ((0, 8, 0x1000), (2, 31, 0x2600)):
            owner = _inline_switch(start, register, maximum)
            self.assertEqual(bind_source_jump_tables([owner]), 1)
            resolver = _Resolver(self.library_for_calls(), [owner], {}, {})
            resolver.build()
            text, symbols = self.assemble([owner], resolver)
            for index in (*range(maximum + 1), maximum + 1, 0xffffffff):
                inputs = [0x76543210 + i for i in range(13)]
                inputs[register] = index
                self.compare_arm([owner], start, text, symbols, inputs)

    def test_large_sparse_jump_table_preserves_flags_and_rejects_near_misses(self):
        for image_base, thumb in ((BASE, False), (BASE, True),
                                  (0x7fffe000, False), (0xffffe000, False),
                                  (0xffffe000, True)):
            targets = [0x1100 + i * 0x100 for i in range(17)]
            isa, size, mode = ('T16', 2, 'thumb') if thumb else ('A32', 4, 'arm')
            bx = bytes.fromhex('0047') if thumb else _word(0xe12fff10)
            ret = bytes.fromhex('7047') if thumb else _word(0xe12fff1e)
            pcs = [_Pc(0x1000, isa, size, bx, None, 'owned_packet')]
            for index, target in enumerate(targets):
                move = (0x2100 | index).to_bytes(2, 'little') if thumb else _word(0xe3a01000 | index)
                pcs += [_Pc(target, isa, size, move, None, 'owned_packet'),
                        _Pc(target + size, isa, size, ret, None, 'owned_packet')]
            owner = _Function(0, 'sparse', 'sparse', 0x1000, mode, pcs,
                [(0x1000, mode, 'primary_function_entry')],
                returns={target + size for target in targets},
                jump_tables={0x1000: tuple(reversed(targets)) + (targets[0],)})
            library = EmitLibrary('fixture', Path('x'), Path('x'), Path('x'), image_base)
            resolver = _Resolver(library, [owner], {}, {})
            resolver.build()
            text, symbols = self.assemble([owner], resolver, handler_rvas=targets)
            branches = []
            for nzcv in range(16):
                for rva in targets:
                    target = self.target(text)
                    destination = ((image_base + rva) & 0xffffffff) | int(thumb)
                    target.reg_write(arm64_const.UC_ARM64_REG_X0, destination)
                    target.reg_write(arm64_const.UC_ARM64_REG_NZCV, nzcv << 28)
                    seen = []
                    def stop_at_handler(uc, pc, size, user):
                        if pc == symbols[f'handler_{rva:x}']:
                            uc.emu_stop()
                        seen.append(pc)
                    target.hook_add(UC_HOOK_CODE, stop_at_handler)
                    target.emu_start(symbols[f'sr_f_{(image_base + 0x1000) & 0xffffffff:08x}'],
                                     symbols['finish'], count=200)
                    self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_PC),
                                     symbols[f'handler_{rva:x}'])
                    self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_NZCV), nzcv << 28)
                    branches.append(len(seen))
            self.assertLess(max(branches), 50)
            for destination in ((image_base + targets[0] - 4) & 0xffffffff,
                                (image_base + targets[-1] + 4) & 0xffffffff,
                                (image_base + targets[3] + 4) & 0xffffffff,
                                ((image_base + targets[5]) & 0xffffffff) | int(not thumb)):
                target = self.target(text)
                target.reg_write(arm64_const.UC_ARM64_REG_X0, destination)
                with self.assertRaises(UcError):
                    target.emu_start(symbols[f'sr_f_{(image_base + 0x1000) & 0xffffffff:08x}'],
                                     symbols['finish'], count=200)
                trapped_pc = target.reg_read(arm64_const.UC_ARM64_REG_PC)
                immediate = (int.from_bytes(target.mem_read(trapped_pc, 4), 'little') >> 5) & 0xffff
                self.assertEqual(immediate, trap_immediate('SR_JT_RANGE', get_sr_contract()))

    def test_source_owned_inline_jump_table_matches_arm(self):
        for register,maximum in ((0,0),(2,1),(12,3)):
            for start in (0x1000,0x2600):
                owner = _inline_switch(start,register,maximum)
                original_entries = list(owner.entries)
                self.assertEqual(bind_source_jump_tables([owner]),1)
                self.assertEqual(owner.jump_tables[start+4],
                    tuple(start+12+4*i for i in range(maximum+1)))
                self.assertEqual(owner.entries,original_entries)
                self.assertEqual(bind_source_jump_tables([owner]),0)
                resolver = _Resolver(EmitLibrary('x',Path('x'),Path('x'),Path('x'),BASE),
                                     [owner],{},{});resolver.build()
                text,symbols = self.assemble([owner],resolver)
                for index in (*range(maximum+1),maximum+1,0xffffffff):
                    inputs=[0x76543210+i for i in range(13)];inputs[register]=index
                    self.compare_arm([owner],start,text,symbols,inputs)

    def test_source_inline_jump_table_rejects_unproved_guard_targets_and_joins(self):
        for mutation in ('condition','shift','index','flags','cmp_condition','gap',
                         'missing_veneer','missing_body','wrong_isa','veneer_call',
                         'veneer_condition','outside','entry_join','incoming_join'):
            owner = _inline_switch(0x1000)
            pcs={p.rva:p for p in owner.pcs}
            if mutation=='condition':pcs[0x1004].encoding=_word(0xe08ff100)
            elif mutation=='shift':pcs[0x1004].encoding=_word(0x908ff080)
            elif mutation=='index':pcs[0x1004].encoding=_word(0x908ff102)
            elif mutation=='flags':pcs[0x1004].encoding=_word(0x909ff100)
            elif mutation=='cmp_condition':pcs[0x1000].encoding=_word(0x03500001)
            elif mutation=='gap':owner.pcs.remove(pcs[0x1000])
            elif mutation=='missing_veneer':owner.pcs.remove(pcs[0x100c])
            elif mutation=='missing_body':owner.pcs.remove(pcs[0x1014])
            elif mutation=='wrong_isa':pcs[0x1014].isa='T32'
            elif mutation=='veneer_call':pcs[0x100c].encoding=_word(0xeb000000)
            elif mutation=='veneer_condition':pcs[0x100c].encoding=_word(0x0a000000)
            elif mutation=='outside':pcs[0x100c].encoding=_word(0xea000080)
            elif mutation=='entry_join':owner.entries.append((0x1004,'arm','secondary'))
            elif mutation=='incoming_join':pcs[0x1028].encoding=_word(0xeafffff5)
            with self.subTest(mutation=mutation):
                self.assertEqual(bind_source_jump_tables([owner]),0)
                self.assertFalse(owner.jump_tables)

    def test_branch_to_next_across_owners_matches_arm(self):
        for condition in (0xe, 0x0, 0x1):
            for start in (0x1000, 0x2800):
                for proved_tail in (False, True):
                    caller = _function(0, start, [0xe2400003,
                        (condition << 28) | 0x0affffff])
                    body = _function(1, start+8, [0xe2800009, 0xe12fff1e],
                                     returns={start+12})
                    if proved_tail:
                        caller.tail_edges[start+4] = 'function_entry'
                    resolver = _Resolver(EmitLibrary('x',Path('x'),Path('x'),Path('x'),BASE),
                                         [caller,body],{},{}); resolver.build()
                    text,symbols = self.assemble([caller,body],resolver)
                    for value in (0, 19, 0xfffffffd):
                        self.compare_arm([caller,body],start,text,symbols,[value])

    def test_branch_to_next_missing_or_wrong_isa_target_fails_closed(self):
        for wrong_isa in (False, True):
            caller = _function(0, 0x1000, [0xeaffffff])
            functions = [caller]
            if wrong_isa:
                body = _function(1, 0x1004, [0xe12fff1e])
                body.pcs[0].isa = 'T32'
                body.mode = 'thumb'; body.entries = [(0x1004,'thumb','primary_function_entry')]
                functions.append(body)
            resolver = _Resolver(EmitLibrary('x',Path('x'),Path('x'),Path('x'),BASE),
                                 functions,{},{}); resolver.build()
            census = {('A32',caller.pcs[0].encoding.hex(),None):dict(
                instance_key=dict(isa='A32',encoding=caller.pcs[0].encoding.hex(),it_cond=None),
                form_key=dict(base_mnemonic='b'))}
            emitted = _FunctionEmitter(resolver,caller,census,product_registry(),get_sr_contract()).emit()
            self.assertEqual(emitted.records[0]['transfer'],
                             'trap:SR_ISA_MISMATCH' if wrong_isa else 'trap:SR_UNOWNED')
            self.assertIn('b .Lsr_trap_',emitted.text)

    def assemble(self, functions, resolver, *, handler_rvas=(), emitter_options=None):
        emitter_options = emitter_options or {}
        census = {}
        for f in functions:
            for pc in f.pcs:
                census[(pc.isa, pc.encoding.hex(), None)] = dict(
                    instance_key=dict(isa=pc.isa, encoding=pc.encoding.hex(), it_cond=None),
                    form_key=dict(base_mnemonic=decode(pc.isa, pc.encoding, BASE+pc.rva).mnemonic))
        emitters = [_FunctionEmitter(resolver, f, census, product_registry(), get_sr_contract(),
                                    **emitter_options)
                    for f in functions]
        for emitter in emitters:
            emitter.discover()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            objects = []
            for i, emitter in enumerate(emitters):
                source = root/f'{i}.s'; obj = root/f'{i}.o'
                assembly = _FunctionEmitter(resolver,functions[i],census,
                    product_registry(),get_sr_contract(),**emitter_options).emit().text
                for rva in handler_rvas:
                    assembly = assembly.replace(f'.Lg_{rva:08x}:',
                        f'.globl handler_{rva:x}\nhandler_{rva:x}:\n.Lg_{rva:08x}:')
                source.write_text(assembly)
                built = subprocess.run(['aarch64-linux-gnu-as','-o',str(obj),str(source)],
                                       capture_output=True, text=True)
                self.assertEqual(built.returncode,0,built.stderr)
                objects.append(str(obj))
            source = root/'end.s'; obj = root/'end.o'
            source.write_text('.text\n.globl finish\nfinish: nop\n'
                              '.globl sr_dispatch_jump\nsr_dispatch_jump: b finish\n'
                              '.globl sr_dispatch_call\nsr_dispatch_call: b finish\n')
            subprocess.run(['aarch64-linux-gnu-as','-o',str(obj),str(source)],
                           check=True, capture_output=True)
            subprocess.run(['aarch64-linux-gnu-ld','-Ttext=0x500000','-o',str(root/'out'),
                            *objects,str(obj)],check=True,capture_output=True)
            with (root/'out').open('rb') as handle:
                elf = ELFFile(handle)
                text = elf.get_section_by_name('.text').data()
                symbols = {s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
            return text, symbols

    def target(self, text):
        target = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        target.mem_map(0x500000, 0x10000); target.mem_write(0x500000, text)
        target.mem_map(0x8000, 0x1000); target.mem_map(0x90000, 0x1000)
        target.reg_write(arm64_const.UC_ARM64_REG_SP, 0x90f00)
        target.reg_write(arm64_const.UC_ARM64_REG_X27, 0x8f00)
        target.reg_write(arm64_const.UC_ARM64_REG_NZCV, 0xa0000000)
        return target

    def compare_arm(self, functions, entry, text, symbols, inputs, *, image_base=BASE, memory=()):
        source=Uc(UC_ARCH_ARM,UC_MODE_ARM); source.mem_map(image_base,0x100000)
        source.mem_map(0x8000,0x1000)
        for function in functions:
            for pc in function.pcs: source.mem_write(image_base+pc.rva,pc.encoding)
        source.reg_write(arm_const.UC_ARM_REG_CPSR,0xa0000010)
        source.reg_write(arm_const.UC_ARM_REG_SP,0x8f00)
        source.reg_write(arm_const.UC_ARM_REG_LR,image_base+0x800)
        target=self.target(text)
        target.reg_write(arm64_const.UC_ARM64_REG_X10,image_base+0x800)
        target.reg_write(arm64_const.UC_ARM64_REG_X30,symbols['finish'])
        for address, data in memory:
            if image_base <= address < image_base + 0x100000:
                # Literal pools are guest image data in both machines.
                # Map the target image lazily, once, independently of codegen.
                if not any(low <= address < high for low, high, _ in target.mem_regions()):
                    target.mem_map(image_base, 0x100000)
            source.mem_write(address, data)
            target.mem_write(address, data)
        def dispatch(uc, pc, size, user):
            if pc == symbols['sr_dispatch_call']:
                guest = uc.reg_read(arm64_const.UC_ARM64_REG_X16)
                owned = [p for f in functions for p in f.pcs
                         if image_base+p.rva == guest & ~1]
                self.assertTrue(owned)
                self.assertTrue(all((p.isa != 'A32') == bool(guest & 1) for p in owned))
                # Published host labels use aligned RVAs; the source pointer's
                # low bit is separately required to match the owned ISA.
                uc.reg_write(arm64_const.UC_ARM64_REG_PC, symbols[f'sr_f_{guest & ~1:08x}'])
        target.hook_add(UC_HOOK_CODE, dispatch)
        for i in range(13):
            value=inputs[i] if i<len(inputs) else 0x76543210+i
            source.reg_write(getattr(arm_const,f'UC_ARM_REG_R{i}'),value)
            host=get_sr_contract()['register_map']['guest_core'][f'r{i}'].replace('w','X')
            target.reg_write(getattr(arm64_const,f'UC_ARM64_REG_{host}'),value)
        source_pcs=[];source.hook_add(UC_HOOK_CODE,lambda uc,pc,size,user:source_pcs.append(pc))
        source.emu_start(image_base+entry,image_base+0x800,count=5000)
        self.assertEqual(source.reg_read(arm_const.UC_ARM_REG_PC),image_base+0x800)
        target.emu_start(symbols[f'sr_f_{image_base+entry:08x}'],symbols['finish'],count=30000)
        self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_PC),symbols['finish'])
        for i in range(15):
            host=get_sr_contract()['register_map']['guest_core'][f'r{i}'].replace('w','X')
            self.assertEqual(target.reg_read(getattr(arm64_const,f'UC_ARM64_REG_{host}')),
                             source.reg_read(getattr(arm_const,f'UC_ARM_REG_R{i}')),f'r{i}')
        self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_SP),0x90f00)
        self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_NZCV),
                         source.reg_read(arm_const.UC_ARM_REG_CPSR)&0xf0000000)
        return source_pcs

    def test_source_proved_virtual_call_keeps_continuation_and_frame_matches_arm(self):
        for base_register, displacement in ((1,0),(2,12),(12,-4)):
            load=0xe510f000 | (base_register << 16) | abs(displacement)
            if displacement >= 0:
                load |= 1 << 23
            caller=_function(0,0x1000,[0xe92d4010,0xe1a04000,0xe1a0e00f,
                load,0xe0800004,0xe8bd8010],returns={0x1014})
            callee=_function(1,0x2000,[0xe2800007,0xe12fff1e],returns={0x2004})
            functions=[caller,callee]
            self.assertEqual(bind_source_indirect_calls(functions),1)
            self.assertEqual(caller.indirect_call_idioms,{0x100c})
            self.assertEqual(bind_source_indirect_calls(functions),0)
            resolver=_Resolver(self.library_for_calls(),functions,{},{});resolver.build()
            text,symbols=self.assemble(functions,resolver)
            for value in (0,19,0xfffffffd):
                inputs=[value]+[0]*12;inputs[base_register]=0x8d00
                pcs=self.compare_arm(functions,0x1000,text,symbols,inputs,
                    memory=[(0x8d00+displacement,_word(BASE+0x2000))])
                self.assertIn(BASE+0x1010,pcs)

    def library_for_calls(self):
        return EmitLibrary('fixture',Path('x'),Path('x'),Path('x'),BASE)

    def test_optimized_synthetic_call_loops_match_independent_arm_execution(self):
        from types import SimpleNamespace
        from tests.test_sr_guest_optimizations import assemble_arm
        from armport.sr_guest_flags import library_flag_liveness
        for register, limit in ((4, 7), (5, 23), (9, 61)):
            with self.subTest(register=register, limit=limit):
                code = assemble_arm([
                    f'push {{r{register}, lr}}', f'mov r{register}, #0', 'b 2f',
                    '1: mov lr, pc', 'ldr pc, [r6, r7]',
                    f'2: add r{register}, r{register}, #1',
                    f'cmp r{register}, #{limit}', 'bne 1b',
                    f'pop {{r{register}, pc}}',
                ])
                caller = _function(0, 0x1400, struct.unpack('<'+'I'*(len(code)//4), code),
                                   returns={0x1420})
                callee = _function(1, 0x2800, [0xe2800007, 0xe12fff1e], returns={0x2804})
                functions = [caller, callee]
                self.assertEqual(bind_source_indirect_calls(functions), 1)
                resolver = _Resolver(self.library_for_calls(), functions, {}, {})
                resolver.build()
                _, flags, _ = library_flag_liveness(functions, resolver)
                facts = dict(image_words=SimpleNamespace(read=lambda *args: None),
                    functions={ordinal: dict(flags=(row.live_in, row.live_out))
                               for ordinal, row in flags.items()})
                text, symbols = self.assemble(functions, resolver,
                    emitter_options=dict(engine_lowering_version='region-v2', guest_facts=facts))
                for initial in (0, 19, 0xfffffff0):
                    inputs = [initial]+[0]*12
                    inputs[6], inputs[7] = 0x8c00, 4
                    pcs = self.compare_arm(functions, 0x1400, text, symbols, inputs,
                                           memory=[(0x8c04, _word(BASE+0x2800))])
                    self.assertEqual(pcs.count(BASE+0x2800), limit-1)

    def test_source_call_proof_rejects_conditional_lsr_writeback_join_and_gap(self):
        for load in (0x1593f000,0xe5b3f004,0xe59ff000,0xe793f0a1):
            caller=_function(0,0x1000,[0xe1a00000,0xe1a0e00f,load,0xe12fff1e])
            self.assertEqual(bind_source_indirect_calls([caller]),0)
        caller=_function(0,0x1000,[0xe1a0e00f,0xe1a00000,0xe593f000,0xe12fff1e])
        self.assertEqual(bind_source_indirect_calls([caller]),0)
        caller=_function(0,0x1000,[0xe1a00000,0xe1a0e00f,0xe593f000,0xe12fff1e])
        caller.entries.append((0x1008,'arm','other_entry'))
        self.assertEqual(bind_source_indirect_calls([caller]),0)
        caller.entries.pop()
        incoming=_function(1,0x2000,[0xeafffc00])  # b 0x1008
        self.assertEqual(bind_source_indirect_calls([caller,incoming]),0)
        caller.pcs.pop()
        self.assertEqual(bind_source_indirect_calls([caller]),0)

    def test_register_index_call_matches_arm_for_dynamic_signed_and_aliased_indices(self):
        for base, index, subtract, shift in ((4,3,False,0),(12,2,True,0),
                (0,1,False,0),(4,4,False,0),(4,3,False,1),(12,2,True,3),(0,1,False,2)):
            with self.subTest(base=base, index=index, subtract=subtract, shift=shift):
                load=0xe710f000 | base << 16 | index | shift << 7
                if not subtract: load |= 1 << 23
                caller=_function(0,0x1400,[0xe92d4010,0xe1a0e00f,load,
                    0xe280000b,0xe8bd8010],returns={0x1410})
                callee=_function(1,0x2800,[0xe2800007,0xe12fff1e],returns={0x2804})
                functions=[caller,callee]
                self.assertEqual(bind_source_indirect_calls(functions),1)
                resolver=_Resolver(self.library_for_calls(),functions,{},{});resolver.build()
                text,symbols=self.assemble(functions,resolver)
                for offset in ((0,4,28,0xfffffff8) if base != index else (0x4600,)):
                    inputs=[0x12345670+i for i in range(13)]
                    inputs[base]=0x8c00 if base != index else offset
                    inputs[index]=offset
                    scaled=(offset << shift) & 0xffffffff
                    address=(inputs[base]+(-scaled if subtract else scaled)) & 0xffffffff
                    self.compare_arm(functions,0x1400,text,symbols,inputs,
                                     memory=[(address,_word(BASE+0x2800))])

    def test_literal_loaded_index_call_matches_arm_and_keeps_return_continuation(self):
        for start, base, index in ((0x1600,4,3),(0x3200,12,2)):
            with self.subTest(start=start, base=base, index=index):
                # LDR index,[PC,#12] reads the literal after the terminal POP.
                caller=_function(0,start,[0xe92d4010,0xe59f000c | index << 12,
                    0xe1a0e00f,0xe790f000 | base << 16 | index,
                    0xe280000b,0xe8bd8010],returns={start+20})
                callee=_function(1,0x4800,[0xe2800007,0xe12fff1e],returns={0x4804})
                functions=[caller,callee]
                self.assertEqual(bind_source_indirect_calls(functions),1)
                resolver=_Resolver(self.library_for_calls(),functions,{},{});resolver.build()
                text,symbols=self.assemble(functions,resolver)
                for offset in (0,4,28,0xfffffff8):
                    inputs=[0x12345670+i for i in range(13)];inputs[base]=0x8c00
                    pcs=self.compare_arm(functions,start,text,symbols,inputs,
                        memory=[(BASE+start+24,_word(offset)),
                                ((0x8c00+offset)&0xffffffff,_word(BASE+0x4800))])
                    self.assertIn(BASE+start+16,pcs)

    def test_indexed_call_interworks_with_thumb_and_preserves_callee_flags(self):
        caller=_function(0,0x1400,[0xe92d4010,0xe1a0e00f,0xe794f003,
            0xe280000b,0xe8bd8010],returns={0x1410})
        callee=_Function(1,'lib:thumb','thumb',0x2800,'thumb',[
            _Pc(0x2800,'T16',2,bytes.fromhex('0730'),None,'owned_packet'),
            _Pc(0x2802,'T16',2,bytes.fromhex('7047'),None,'owned_packet')],
            [(0x2800,'thumb','primary_function_entry')],returns={0x2802})
        functions=[caller,callee]
        self.assertEqual(bind_source_indirect_calls(functions),1)
        resolver=_Resolver(self.library_for_calls(),functions,{},{});resolver.build()
        text,symbols=self.assemble(functions,resolver)
        for value in (0,19,0xfffffffd):
            inputs=[value]+[0]*12;inputs[3]=4;inputs[4]=0x8c00
            self.compare_arm(functions,0x1400,text,symbols,inputs,
                             memory=[(0x8c04,_word(BASE+0x2801))])

    def test_indexed_calls_use_updated_lr_or_guest_sp_as_the_base(self):
        for base,offset,address in ((13,32,0x8f18),(14,(0x8d00-(BASE+0x140c))&0xffffffff,0x8d00)):
            caller=_function(0,0x1400,[0xe92d4010,0xe1a0e00f,
                0xe790f003 | base << 16,0xe280000b,0xe8bd8010],returns={0x1410})
            callee=_function(1,0x2800,[0xe2800007,0xe12fff1e],returns={0x2804})
            functions=[caller,callee]
            self.assertEqual(bind_source_indirect_calls(functions),1)
            resolver=_Resolver(self.library_for_calls(),functions,{},{});resolver.build()
            text,symbols=self.assemble(functions,resolver)
            inputs=[9]+[0]*12;inputs[3]=offset
            self.compare_arm(functions,0x1400,text,symbols,inputs,
                             memory=[(address,_word(BASE+0x2800))])

    def test_callback_entry_join_revokes_only_new_source_call_proof(self):
        for entry in (0x1004,0x1008):
            caller=_function(0,0x1000,[0xe1a00000,0xe1a0e00f,0xe593f000,0xe12fff1e])
            self.assertEqual(bind_source_indirect_calls([caller]),1)
            caller.entries.append((entry,'arm','abi_callback_entry'))
            self.assertEqual(reject_source_call_entry_joins([caller],{0:set()}),1)
            self.assertEqual(caller.indirect_call_idioms,set())

    def test_private_conditional_call_normal_return_and_outer_stack_return_match_arm(self):
        caller=_function(0,0x1000,[0xe92d4000,0xeb0003fd,0xe280000a,0xe8bd8000],returns={0x100c})
        owner=_function(1,0x2000,[0xe92d4010,0xe3500000,0x0b000004,0xe2800001,0xe8bd8010,
            0xe1a00000,0xe1a00000,0xe1a00000,0xe3510000,0x012fff1e,0xe3a00007,0xe8bd8010],
            returns={0x2010,0x2024,0x202c})
        resolver=_Resolver(EmitLibrary('fixture',Path('x'),Path('x'),Path('x'),BASE),[caller,owner],{},{});
        resolver.build();self.assertEqual(local_subroutine_targets(resolver,owner),{0x2020})
        text,symbols=self.assemble([caller,owner],resolver)
        for values in ((0,0),(0,1),(9,0),(9,1)):
            with self.subTest(inputs=values):self.compare_arm([caller,owner],0x1000,text,symbols,values)

    def test_nested_private_calls_can_return_through_an_active_ancestor(self):
        owner=_function(0,0x1000,[
            0xe92d4010,0xeb000005,0xe2800002,0xe8bd8010, # main -> helper at0x1020
            0xe1a00000,0xe1a00000,0xe1a00000,0xe1a00000,
            0xe92d4020,0xeb000005,0xe2800001,0xe8bd8020, # helper -> helper2 at0x1040
            0xe1a00000,0xe1a00000,0xe1a00000,0xe1a00000,
            0xe3500000,0x012fff1e,0xe8bd8020], # normal BX or ancestor POP
            returns={0x100c,0x102c,0x1044,0x1048})
        resolver=_Resolver(EmitLibrary('fixture',Path('x'),Path('x'),Path('x'),BASE),[owner],{},{});
        resolver.build();self.assertEqual(local_subroutine_targets(resolver,owner),{0x1020,0x1040})
        text,symbols=self.assemble([owner],resolver)
        for value in (0,1):self.compare_arm([owner],0x1000,text,symbols,(value,))

    def test_private_calls_share_return_frame_across_owner_continuations(self):
        from armport.sr_function import uses_private_call_frame
        for start, shared_start, saved in ((0x1000,0x3000,4),(0x2400,0x4800,6)):
            branch = 0xea000000 | (((shared_start+4-(start+0x28)-8)//4)&0xffffff)
            root=_function(0,start,[
                0xe92d4000 | 1 << saved,0xe3500000,0x0b000004,
                0xe2800001,0xe8bd8000 | 1 << saved,
                0xe1a00000,0xe1a00000,0xe1a00000,
                0xe3510000,0x012fff1e,branch],
                returns={start+0x10,start+0x24})
            leaf=_function(1,shared_start,[0xe12fff1e,0xe3a00007,
                0xe8bd8000 | 1 << saved],returns={shared_start,shared_start+8})
            functions=[root,leaf]
            resolver=_Resolver(self.library_for_calls(),functions,{},{});resolver.build()
            self.assertEqual(local_subroutine_targets(resolver,root),{start+0x20})
            self.assertFalse(local_subroutine_targets(resolver,leaf))
            self.assertTrue(uses_private_call_frame(resolver,leaf))
            text,symbols=self.assemble(functions,resolver)
            for values in ((0,0),(0,1),(9,0),(9,1)):
                with self.subTest(start=start,values=values):
                    self.compare_arm(functions,start,text,symbols,values)

    def test_private_continuation_closure_rejects_unproved_contracts(self):
        for mutation in ('public_entry','wrong_isa','catch','unknown_jump','missing'):
            root=_function(0,0x1000,[0xeb000001,0xe12fff1e,0xe1a00000,0xea0003fc],
                           returns={0x1004})
            leaf=_function(1,0x2000,[0xe1a00000,0xe12fff1e],returns={0x2004})
            if mutation=='public_entry':leaf.entries.append((0x2004,'arm','abi_callback_entry'))
            elif mutation=='wrong_isa':leaf.pcs[1].isa='T32'
            elif mutation=='catch':leaf.catch_pads[0x2000]='lsda'
            elif mutation=='unknown_jump':leaf.pcs[0].encoding=_word(0xe12fff13)
            elif mutation=='missing':leaf.pcs.pop()
            resolver=_Resolver(self.library_for_calls(),[root,leaf],{},{});resolver.build()
            with self.subTest(mutation=mutation):
                self.assertFalse(local_subroutine_targets(resolver,root))
                self.assertFalse(resolver.private_frame_owners)

    def test_rejected_closure_cannot_fall_back_to_incompatible_private_epilogue(self):
        from armport.sr_function import require_compatible_private_continuations
        root=_function(0,0x1000,[0xeb000001,0xe12fff13,0xe1a00000,0xea0003fc])
        leaf=_function(1,0x2000,[0xe1a00000,0xe12fff1e],returns={0x2004})
        resolver=_Resolver(self.library_for_calls(),[root,leaf],{},{});resolver.build()
        self.assertFalse(local_subroutine_targets(resolver,root))
        resolver.private_frame_owners.add(leaf.ordinal)
        with self.assertRaisesRegex(InputError,'FRAME_CONFLICT'):
            require_compatible_private_continuations(resolver,root)

    def test_private_return_rejects_unrestored_stack_wrong_isa_and_inactive_call(self):
        for words in ([0xe59d3004,0xe12fff13], # outer target, but guest SP still owns stack
                      [0xe59d3004,0xe3833001,0xe12fff13]): # wrong ISA low bit
            owner=_function(0,0x1000,[0xe92d4010,0xeb000001,0xe8bd8010,0xe1a00000,*words],
                            returns={0x1008,0x1010+4*(len(words)-1)})
            resolver=_Resolver(EmitLibrary('fixture',Path('x'),Path('x'),Path('x'),BASE),[owner],{},{});
            resolver.build();text,symbols=self.assemble([owner],resolver)
            target=self.target(text);target.reg_write(arm64_const.UC_ARM64_REG_X10,BASE+0x800)
            target.reg_write(arm64_const.UC_ARM64_REG_X30,symbols['finish'])
            with self.assertRaises(UcError):target.emu_start(symbols['sr_f_10001000'],symbols['finish'],count=300)
        # A helper entered through its public alternate stub has no active local
        # records; a forged local-return address is still a mismatch.
        owner=_function(0,0x1000,[0xe92d4010,0xeb000001,0xe8bd8010,0xe1a00000,0xe12fff13],
                        returns={0x1008,0x1010})
        resolver=_Resolver(EmitLibrary('fixture',Path('x'),Path('x'),Path('x'),BASE),[owner],{},{});
        resolver.build();text,symbols=self.assemble([owner],resolver)
        target=self.target(text);target.reg_write(arm64_const.UC_ARM64_REG_X10,BASE+0x800)
        target.reg_write(arm64_const.UC_ARM64_REG_X3,BASE+0x1008)
        target.reg_write(arm64_const.UC_ARM64_REG_X30,symbols['finish'])
        with self.assertRaises(UcError):target.emu_start(symbols['sr_f_10001010'],symbols['finish'],count=100)

    def test_private_call_scope_rejects_cross_owner_exits_catch_and_unknown_jumps(self):
        for exit_word in (0xea0003f9,0xe12fff13):
            owner=_function(0,0x1000,[0xeb000001,0xe12fff1e,0xe1a00000,exit_word],returns={0x1004})
            other=_function(1,0x2000,[0xe12fff1e],returns={0x2000})
            resolver=_Resolver(EmitLibrary('fixture',Path('x'),Path('x'),Path('x'),BASE),[owner,other],{},{});
            resolver.build();self.assertFalse(local_subroutine_targets(resolver,owner))
        owner=_function(0,0x1000,[0xeb000000,0xe12fff1e,0xe12fff1e],returns={0x1004,0x1008})
        resolver=_Resolver(EmitLibrary('fixture',Path('x'),Path('x'),Path('x'),BASE),[owner],{},{});resolver.build()
        self.assertTrue(local_subroutine_targets(resolver,owner))
        owner.catch_pads[0x1004]='lsda';self.assertFalse(local_subroutine_targets(resolver,owner))

    def test_real_fmod_soft_float_helper_special_values_match_arm(self):
        root=Path('armport-workspace/runs')
        source=root/'sr-c4-eh-20261001-v1/inputs/libfmodex.so'
        packets=root/'static-discovery-fmodex-scan-v6-20260927/functions.jsonl'
        if not source.exists() or not packets.exists():self.skipTest('source artifacts unavailable')
        ownership=packets.parent/'executable-ownership.json'
        # Historical packets omit a source-proved hidden callback. Refresh
        # this integration fixture through the production recovery path;
        # never bypass the loader's missing executable callback gate.
        from elftools.elf.elffile import ELFFile
        from armport.io import read_jsonl, write_jsonl
        from armport.sr_callback_recovery import recover_callback_branches
        packet_rows=list(read_jsonl(packets))
        with source.open('rb') as handle:
            recovered=recover_callback_branches(ELFFile(handle),
                module_id=packet_rows[0]['module_id'],packets=packet_rows)
        with tempfile.TemporaryDirectory() as temporary:
            fixture_packets=Path(temporary)/'functions.jsonl'
            write_jsonl(fixture_packets,packet_rows+recovered)
            library=EmitLibrary('libfmodex.so',source,fixture_packets,Path('x'),0x14000000,ownership)
            functions,plt,shared=load_library_functions(library)
        attach_landing_pads(library,functions)
        resolver=_Resolver(library,functions,plt,shared);resolver.build()
        owners=[next(f for f in functions if f.symbol==name)
                for name in ('__muldf3','__divdf3')]
        for owner in owners:self.assertTrue(local_subroutine_targets(resolver,owner))
        text,symbols=self.assemble(owners,resolver)
        for owner in owners:
            for left,right in ((-0.0,-4294967296.0),(1.5,2.0),(0.0,float('inf')),
                               (float('inf'),-2.0),(float('nan'),2.0),(5e-324,2.0),(5e-324,5e-324),
                               (0.0,0.0),(1.0,0.0),(float('inf'),float('inf'))):
                values=struct.unpack('<IIII',struct.pack('<dd',left,right))
                with self.subTest(owner=owner.symbol,left=left,right=right):
                    self.compare_arm(owners,owner.start,text,symbols,values,image_base=library.image_base)

    def test_coalesced_pop_return_through_cross_owner_tail_matches_arm(self):
        functions = [
            _function(0,0x1000,[0xe92d4000,0xeb0003fd,0xe280000a,0xe8bd8000],returns={0x100c}),
            _function(1,0x2000,[0xea0003ff]),
            _function(2,0x3000,[0xe1a00000,0xe92d4010,0xe2800003,0xe8bd8010]),
        ]
        resolver = _Resolver(EmitLibrary('fixture',Path('x'),Path('x'),Path('x'),BASE),functions,{},{});
        resolver.build(); text,symbols = self.assemble(functions,resolver)
        for value in (0,1,0xfffffffd,0x7fffffff):
            source = Uc(UC_ARCH_ARM,UC_MODE_ARM)
            source.mem_map(BASE,0x5000); source.mem_map(0x8000,0x1000)
            for f in functions:
                source.mem_write(BASE+f.start,b''.join(p.encoding for p in f.pcs))
            source.reg_write(arm_const.UC_ARM_REG_CPSR,0xa0000010)
            source.reg_write(arm_const.UC_ARM_REG_SP,0x8f00)
            source.reg_write(arm_const.UC_ARM_REG_LR,BASE+0x4000)
            source.reg_write(arm_const.UC_ARM_REG_R0,value)
            source.reg_write(arm_const.UC_ARM_REG_R4,0x76543210)
            source.emu_start(BASE+0x1000,BASE+0x4000,count=50)
            target = self.target(text)
            target.reg_write(arm64_const.UC_ARM64_REG_X10,BASE+0x4000)
            target.reg_write(arm64_const.UC_ARM64_REG_X30,symbols['finish'])
            target.reg_write(arm64_const.UC_ARM64_REG_X0,value)
            target.reg_write(arm64_const.UC_ARM64_REG_X19,0x76543210)
            target.emu_start(symbols['sr_f_10001000'],symbols['finish'],count=200)
            for guest,host in ((arm_const.UC_ARM_REG_R0,arm64_const.UC_ARM64_REG_X0),
                               (arm_const.UC_ARM_REG_R4,arm64_const.UC_ARM64_REG_X19),
                               (arm_const.UC_ARM_REG_SP,arm64_const.UC_ARM64_REG_X27)):
                self.assertEqual(target.reg_read(host),source.reg_read(guest))
            self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_SP),0x90f00)
            self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_NZCV),
                             source.reg_read(arm_const.UC_ARM_REG_CPSR)&0xf0000000)

    def test_unknown_bx_exact_return_only_and_isa_near_miss_dispatches(self):
        function = _function(0,0x1000,[0xe12fff13])  # bx r3, no return facts
        resolver = _Resolver(EmitLibrary('fixture',Path('x'),Path('x'),Path('x'),BASE),[function],{},{});
        resolver.build(); text,symbols = self.assemble([function],resolver)
        for actual in (BASE+0x2000,BASE+0x2001,BASE+0x3000):
            target = self.target(text)
            target.reg_write(arm64_const.UC_ARM64_REG_X10,BASE+0x2000)
            target.reg_write(arm64_const.UC_ARM64_REG_X3,actual)
            target.reg_write(arm64_const.UC_ARM64_REG_X30,symbols['finish'])
            visited = []
            from unicorn import UC_HOOK_CODE
            target.hook_add(UC_HOOK_CODE,lambda uc,pc,size,user: visited.append(pc))
            target.emu_start(symbols['sr_f_10001000'],symbols['finish'],count=100)
            self.assertEqual(symbols['sr_dispatch_jump'] in visited,actual != BASE+0x2000)
            self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_X16),actual)
            self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_SP),0x90f00)
            self.assertEqual(target.reg_read(arm64_const.UC_ARM64_REG_NZCV),0xa0000000)


class CatchOwnerTests(unittest.TestCase):
    """SR-C4: landing-pad owners register a catch record and unlink it on exit."""

    def setUp(self) -> None:
        # fn0: bl sigsetjmp@plt, nop (the pad), b fn1 (tail), bx lr
        self.fn0 = _function(0, 0x1000, [
            0xEB000BFE,  # 0x1000 bl 0x4000 (sigsetjmp PLT)
            0xE1A00000,  # 0x1004 nop
            0xEA0003FC,  # 0x1008 b 0x2000
            0xE12FFF1E,  # 0x100c bx lr
        ], returns={0x100C}, tail_edges={0x1008: "function_entry"})
        self.fn1 = _function(1, 0x2000, [0xE1A00000, 0xE12FFF1E], returns={0x2004})
        self.library = EmitLibrary("libMBExpMobile.so", Path("x"), Path("x"), Path("x"), BASE)
        self.resolver = _Resolver(self.library, [self.fn0, self.fn1],
                                  {0x4000: "sigsetjmp", 0x4010: "_setjmp"}, {})
        self.resolver.build()
        self.contract = get_sr_contract()

    def _transfer(self, function, rva: int, word: int):
        guest = BASE + rva
        instance = TemplateInstance("A32", _word(word), None, {"base_mnemonic": "b"})
        template = control_template(instance, TemplateContext(guest, self.contract, guest_pc=guest))
        emitter = _FunctionEmitter(self.resolver, function, {}, product_registry(), self.contract)
        return emitter.transfer(function.pcs[(rva - function.start) // 4], guest, template)

    def test_sigsetjmp_call_becomes_runtime_setjmp_and_registers_its_return_pad(self) -> None:
        lines, kind = self._transfer(self.fn0, 0x1000, 0xEB000BFE)
        self.assertEqual((lines, kind), (("bl sr_setjmp",), "setjmp"))
        self.assertEqual(self.fn0.catch_pads, {0x1004: "setjmp"})
        self.assertTrue(self.fn0.catch_owner)

    def test_setjmp_alias_passes_its_mask_flag(self) -> None:
        lines, kind = self._transfer(self.fn0, 0x1000, 0xEB000C02)  # bl 0x4010
        self.assertEqual((lines, kind), (("mov w1, #0", "bl sr_setjmp"), "setjmp"))

    def test_setjmp_tail_call_is_a_named_trap(self) -> None:
        lines, kind = self._transfer(self.fn0, 0x1000, 0xEA000BFE)  # b 0x4000
        self.assertEqual(kind, "trap:SR_IMPORT_UNIMPLEMENTED")
        self.assertFalse(self.fn0.catch_owner)

    def test_catch_owner_unlinks_before_every_frame_exit(self) -> None:
        self.fn0.catch_pads[0x1004] = "lsda"
        lines, kind = self._transfer(self.fn0, 0x100C, 0xE12FFF1E)
        self.assertEqual(kind, "return")
        index = lines.index("ldp x29, x30, [sp], #32")
        self.assertEqual(lines[index - 3:index], CATCH_POP_LINES)
        lines, kind = self._transfer(self.fn0, 0x1008, 0xEA0003FC)
        self.assertEqual(kind, "tail")
        self.assertEqual(lines[:3], CATCH_POP_LINES)
        self.assertTrue(all(not line.startswith(("cmp", "tst", "subs", "msr", "mrs"))
                            for line in CATCH_POP_LINES))

    def test_non_owner_exits_are_unchanged(self) -> None:
        lines, kind = self._transfer(self.fn1, 0x2004, 0xE12FFF1E)
        self.assertEqual(kind, "return")
        self.assertFalse(any(line in CATCH_POP_LINES for line in lines))

    def test_owner_emits_catch_push_and_pad_table(self) -> None:
        census = {}
        for function in (self.fn0, self.fn1):
            for pc in function.pcs:
                census[(pc.isa, pc.encoding.hex(), None)] = {
                    "instance_key": {"isa": pc.isa, "encoding": pc.encoding.hex(), "it_cond": None},
                    "form_key": {"base_mnemonic": "x"},
                }
        with patch("armport.sr_function.TemplateInstance.from_census_record",
                   side_effect=lambda record: TemplateInstance(
                       record["instance_key"]["isa"],
                       bytes.fromhex(record["instance_key"]["encoding"]), None,
                       {"base_mnemonic": "b"})):
            emitter = _FunctionEmitter(self.resolver, self.fn0, census, product_registry(),
                                       self.contract)
            emitter.discover()
            text = emitter.emit().text
        self.assertIn("adrp x17, .Lsr_eh_00001000", text)
        self.assertIn('.section .data.rel.ro.sr_eh,"aw",%progbits', text)
        self.assertIn(".word 0x10001000, 0x10001010, 1, 0", text)
        self.assertIn(".word 0x10001004, 0", text)
        self.assertIn(".xword .Lg_00001004", text)
        self.assertIn("bl sr_setjmp", text)


class ProgressReportingTests(unittest.TestCase):
    def test_run_reports_library_and_overall_progress(self) -> None:
        libraries = (
            EmitLibrary("first.so", Path("a"), Path("b"), Path("c"), BASE),
            EmitLibrary("second.so", Path("d"), Path("e"), Path("f"), BASE),
        )
        events = []

        def fake_emit(library, output_dir, **kwargs):
            kwargs["progress_callback"]({
                "stage": f"sr-b1-{library.name}",
                "phase": "assemble",
                "progress": 50.0,
            })
            return {"library": library.name, "decision": "PASS"}

        with tempfile.TemporaryDirectory(dir="/workspace") as temporary:
            with patch("armport.sr_function.emit_library", side_effect=fake_emit):
                report = run_sr_emit(
                    libraries, Path(temporary) / "out", progress_callback=events.append,
                )
        self.assertEqual(report["decision"], "PASS")
        library_events = [event for event in events if event.get("phase", "").endswith(": assemble")]
        self.assertEqual([event["total_progress_all_tasks"] for event in library_events],
                         [25.0, 75.0])
        self.assertEqual(events[-1]["progress"], 100.0)


if __name__ == "__main__":
    unittest.main()
