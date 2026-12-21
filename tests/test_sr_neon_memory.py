"""Structure-transfer layout and fault retirement across the shared D/Q ABI."""
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from armport.sr_instruction_optimizer import optimize_instruction
from armport.sr_target_exec import (NativeTargetExecutor, SrMappedPage, assemble_template,
                                  build_native_executor, deterministic_selftest_state)
from armport.sr_template_core import TemplateContext, TemplateInstance
from armport.sr_templates_fp import emit_fp
from tools.sr_neon_memory_canary import source_code, FUNCTION_PAGE, HEAP


class StructureMemoryExecutionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.directory = Path(cls.temporary.name)
        cls.executor = NativeTargetExecutor(build_native_executor(cls.directory/'executor.so'))

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def transfer(self, instruction, address):
        code = source_code(instruction, address, self.directory)[8:12]
        result = emit_fp(TemplateInstance('A32', code, None,
            {'base_mnemonic':instruction.split('.')[0]}), TemplateContext.create(1, guest_pc=FUNCTION_PAGE+8))
        self.assertIsNone(result.trap_code)
        return code, result

    def test_native_transfers_match_independent_arm_layout_and_writeback(self):
        import unicorn
        from unicorn import arm_const as arm
        instructions = (
            'vld1.8 {d1}, [r0]!', 'vst1.16 {d30, d31}, [r0]!',
            'vld1.32 {d16, d17}, [r0]', 'vst1.32 {d7, d8}, [r0]!',
            'vld1.8 {d1, d2}, [r0]!',
            'vst1.32 {d28, d29}, [r0]',
            'vst1.16 {d3, d4, d5}, [r0]!', 'vld1.32 {d28, d29, d30, d31}, [r0]!',
            'vld1.64 {d7, d8}, [r0:128]!', 'vst1.64 {d16, d17}, [r0:128]',
            'vld1.32 {d28, d29, d30, d31}, [r0:256]!',
            'vst1.8 {d0, d1, d2, d3}, [r0:256]',
            'vld2.16 {d7[2], d8[2]}, [r0]!', 'vst2.32 {d3[1], d4[1]}, [r0]!',
        )
        contents = bytes(range(256))*32
        for instruction in instructions:
            addresses=(HEAP+64,HEAP+4096-32) if ':' in instruction else (HEAP+67,HEAP+4093)
            for address in addresses:
                code, result = self.transfer(instruction, address)
                state = deterministic_selftest_state(17)
                state = replace(state, core=(address, *state.core[1:]))
                source = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
                source.mem_map(FUNCTION_PAGE,4096)
                source.mem_write(FUNCTION_PAGE+8,code)
                source.mem_map(HEAP,len(contents))
                source.mem_write(HEAP,contents)
                source.reg_write(arm.UC_ARM_REG_CPSR,0x10 | state.nzcv<<28)
                source.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
                source.reg_write(arm.UC_ARM_REG_FPSCR,state.fpscr)
                registers=[getattr(arm,f'UC_ARM_REG_R{i}') for i in range(13)]+[arm.UC_ARM_REG_SP,arm.UC_ARM_REG_LR]
                for reg,value in zip(registers,state.core): source.reg_write(reg,value)
                for q in range(16):
                    source.reg_write(getattr(arm,f'UC_ARM_REG_Q{q}'),int.from_bytes(state.vectors[q*16:q*16+16],'little'))
                source.emu_start(FUNCTION_PAGE+8,FUNCTION_PAGE+12,count=1)
                vectors=b''.join(source.reg_read(getattr(arm,f'UC_ARM_REG_Q{q}')).to_bytes(16,'little') for q in range(16))
                memory=source.mem_read(HEAP,len(contents))
                delta=tuple((HEAP+i,b) for i,b in enumerate(memory) if b!=contents[i])
                for body in (result.lines,optimize_instruction(result.lines)[0]):
                    actual=self.executor.execute(assemble_template(replace(result,lines=body)),[state],
                        guest_pc=FUNCTION_PAGE+8,guest_instruction_size=4,
                        pages=[SrMappedPage(HEAP,contents)])[0]
                    self.assertEqual(actual.outcome,1,(instruction,address))
                    self.assertEqual(actual.vectors,vectors,(instruction,address))
                    self.assertEqual(actual.core[:15],tuple(source.reg_read(r) for r in registers))
                    self.assertEqual(tuple(actual.memory_delta),delta)
                    self.assertEqual((actual.fpscr,actual.nzcv),(state.fpscr,state.nzcv))

    def test_sub_d_faults_preserve_registers_and_do_not_change_outside_store(self):
        contents=bytes(range(256))*16
        for instruction in ('vst1.32 {d16, d17}, [r0]!', 'vld1.8 {d1, d2}, [r0]!',
                            'vst1.16 {d30, d31}, [r0]!', 'vld1.16 {d7, d8}, [r0]!'):
            for remaining in (1,3):
                address=HEAP+4096-remaining
                _,result=self.transfer(instruction,address)
                state=deterministic_selftest_state(17)
                state=replace(state,core=(address,*state.core[1:]))
                for body in (result.lines,optimize_instruction(result.lines)[0]):
                    actual=self.executor.execute(assemble_template(replace(result,lines=body)),[state],
                        guest_pc=FUNCTION_PAGE+8,guest_instruction_size=4,pages=[SrMappedPage(HEAP,contents)])[0]
                    self.assertEqual(actual.outcome,3,instruction)
                    self.assertEqual(actual.core[:15],state.core)
                    self.assertEqual(actual.vectors,state.vectors)
                    if instruction.startswith('vst'):
                        self.assertTrue(all(address<=a<HEAP+4096 for a,_ in actual.memory_delta))
                    else:
                        self.assertFalse(actual.memory_delta)

    def test_thumb_transfers_lower_exactly_like_arm(self):
        # Neither form reads the PC, so the ISA changes only the encoding.
        for mnemonic in ('vld1','vst1'):
            for registers in ('d7, d8','d3, d4, d5','d28, d29, d30, d31'):
                instruction=f'{mnemonic}.32 {{{registers}}}, [r0]!'
                results=[emit_fp(TemplateInstance(isa,source_code(instruction,HEAP,self.directory,
                    isa=isa)[8:12],None,{'base_mnemonic':mnemonic}),
                    TemplateContext.create(1,guest_pc=FUNCTION_PAGE+8)) for isa in ('T32','A32')]
                self.assertIsNone(results[0].trap_code,instruction)
                self.assertEqual(results[0].lines,results[1].lines,instruction)


if __name__=='__main__':
    unittest.main()
