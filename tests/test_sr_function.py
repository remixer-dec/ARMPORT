from __future__ import annotations

import unittest
import tempfile
import shutil
import subprocess
import struct
from pathlib import Path
from unittest.mock import patch

from armport.sr_contract import get_sr_contract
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
from armport.sr_template_core import TemplateContext, TemplateInstance, TemplateResult
from armport.sr_templates_ctl import control_template
from armport.sr_decode import decode
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UcError, UC_HOOK_CODE, UC_ARCH_ARM, UC_ARCH_ARM64, UC_MODE_ARM
from unicorn import arm_const, arm64_const

BASE = 0x1000_0000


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


class TransferRuleTests(unittest.TestCase):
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
    def assemble(self, functions, resolver):
        census = {}
        for f in functions:
            for pc in f.pcs:
                census[(pc.isa, pc.encoding.hex(), None)] = dict(
                    instance_key=dict(isa=pc.isa, encoding=pc.encoding.hex(), it_cond=None),
                    form_key=dict(base_mnemonic=decode(pc.isa, pc.encoding, BASE+pc.rva).mnemonic))
        emitters = [_FunctionEmitter(resolver, f, census, product_registry(), get_sr_contract())
                    for f in functions]
        for emitter in emitters:
            emitter.discover()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            objects = []
            for i, emitter in enumerate(emitters):
                source = root/f'{i}.s'; obj = root/f'{i}.o'
                source.write_text(_FunctionEmitter(resolver,functions[i],census,
                    product_registry(),get_sr_contract()).emit().text)
                built = subprocess.run(['aarch64-linux-gnu-as','-o',str(obj),str(source)],
                                       capture_output=True, text=True)
                self.assertEqual(built.returncode,0,built.stderr)
                objects.append(str(obj))
            source = root/'end.s'; obj = root/'end.o'
            source.write_text('.text\n.globl finish\nfinish: nop\n'
                              '.globl sr_dispatch_jump\nsr_dispatch_jump: b finish\n')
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

    def compare_arm(self, functions, entry, text, symbols, inputs, *, image_base=BASE):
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
        library=EmitLibrary('libfmodex.so',source,packets,Path('x'),0x14000000,ownership)
        functions,plt,shared=load_library_functions(library)
        attach_landing_pads(library,functions)
        resolver=_Resolver(library,functions,plt,shared);resolver.build()
        owner=next(f for f in functions if f.start==0xcc04c)
        self.assertTrue(local_subroutine_targets(resolver,owner))
        text,symbols=self.assemble([owner],resolver)
        for left,right in ((-0.0,-4294967296.0),(1.5,2.0),(0.0,float('inf')),
                           (float('inf'),-2.0),(float('nan'),2.0),(5e-324,2.0),(5e-324,5e-324)):
            values=struct.unpack('<IIII',struct.pack('<dd',left,right))
            with self.subTest(left=left,right=right):
                self.compare_arm([owner],owner.start,text,symbols,values,image_base=library.image_base)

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
        library_events = [event for event in events if event.get("phase") == "assemble"]
        self.assertEqual([event["total_progress_all_tasks"] for event in library_events],
                         [25.0, 75.0])
        self.assertEqual(events[-1]["progress"], 100.0)


if __name__ == "__main__":
    unittest.main()
