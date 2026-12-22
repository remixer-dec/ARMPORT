"""a32rt semantics checklist (docs/SR_EXTERNAL_IDEAS_PLAN_20261211.md §5.4).

Each instruction runs through the product template registry and natively,
and is compared with an independent ARMv7 reference (unicorn) over a set of
flag and operand states.
"""
from dataclasses import replace
from pathlib import Path
import struct
import tempfile
import unittest

from armport.sr_function import product_registry
from armport.sr_target_exec import (NativeTargetExecutor, SrMappedPage, assemble_template,
    build_native_executor, deterministic_selftest_state)
from armport.sr_template_core import TemplateContext, TemplateInstance
from armport.sr_templates_ctl import decode_instance

CODE_PAGE = 0x10001000
OPERANDS = (0, 1, 0x80000000, 0x7fffffff, 0xffffffff, 0x12345678, 0xf000000f, 0x80000001)
SHIFTS = (0, 1, 31, 32, 33, 255)


class SemanticsChecklist(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.executor = NativeTargetExecutor(build_native_executor(Path(cls.temp.name)/'exec.so'))
        cls.registry = product_registry()

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def states(self):
        states = []
        for nzcv in range(16):
            for index, (first, second) in enumerate(zip(OPERANDS, OPERANDS[3:] + OPERANDS[:3])):
                state = deterministic_selftest_state(len(states))
                core = list(state.core)
                core[1], core[2], core[3] = first, second, SHIFTS[(nzcv + index) % len(SHIFTS)]
                states.append(replace(state, core=tuple(core), nzcv=nzcv, fpscr=0x10))
        return states

    def compare(self, isa, encoding, *, pc=CODE_PAGE, states=None, literal=b'', family=None):
        import unicorn
        from unicorn import arm_const as arm
        instance = TemplateInstance(isa, encoding, None, {})
        instruction = decode_instance(instance, pc)
        instance = replace(instance, form_key={'base_mnemonic': family or instruction.mnemonic})
        result = self.registry.emit(instance, TemplateContext.create(1, guest_pc=pc))
        self.assertIsNone(result.trap_code, instruction.mnemonic)
        page = bytearray(4096)
        page[pc - CODE_PAGE:pc - CODE_PAGE + len(encoding)] = encoding
        page[0x100:0x100 + len(literal)] = literal
        pages = [SrMappedPage(CODE_PAGE, bytes(page))]
        states = states or self.states()
        actual = self.executor.execute(assemble_template(result), states, guest_pc=pc,
                                       guest_instruction_size=len(encoding), pages=pages)
        registers = [getattr(arm, f'UC_ARM_REG_R{i}') for i in range(13)] + [arm.UC_ARM_REG_SP, arm.UC_ARM_REG_LR]
        for state, observed in zip(states, actual, strict=True):
            reference = unicorn.Uc(unicorn.UC_ARCH_ARM,
                                   unicorn.UC_MODE_THUMB if isa != 'A32' else unicorn.UC_MODE_ARM)
            reference.mem_map(CODE_PAGE, 4096)
            reference.mem_write(CODE_PAGE, bytes(page))
            reference.reg_write(arm.UC_ARM_REG_CPSR, 0x10 | (0x20 if isa != 'A32' else 0) | state.nzcv << 28)
            for register, value in zip(registers, state.core):
                reference.reg_write(register, value)
            reference.reg_write(arm.UC_ARM_REG_FPEXC, 0x40000000)
            reference.reg_write(arm.UC_ARM_REG_FPSCR, state.fpscr)
            for q in range(16):
                reference.reg_write(getattr(arm, f'UC_ARM_REG_Q{q}'),
                                    int.from_bytes(state.vectors[q * 16:q * 16 + 16], 'little'))
            reference.emu_start(pc | (1 if isa != 'A32' else 0), pc + len(encoding), count=1)
            label = (instruction.mnemonic, hex(state.core[1]), hex(state.core[2]), state.core[3], state.nzcv)
            self.assertEqual(observed.outcome, 1, label)
            self.assertEqual(observed.core[:15], tuple(reference.reg_read(r) for r in registers), label)
            self.assertEqual(observed.nzcv, reference.reg_read(arm.UC_ARM_REG_CPSR) >> 28, label)
            self.assertEqual(observed.fpscr, reference.reg_read(arm.UC_ARM_REG_FPSCR), label)
            self.assertEqual(observed.vectors[:4], reference.reg_read(arm.UC_ARM_REG_S0).to_bytes(4, 'little'),
                             label)

    def test_logical_s_carry_is_the_shifter_carry_and_v_is_unchanged(self):
        for word in (0xe0110182,   # ands r0, r1, r2, lsl #3
                     0xe0110022,   # ands r0, r1, r2, lsr #32
                     0xe0310352,   # eors r0, r1, r2, asr r3
                     0xe1910372,   # orrs r0, r1, r2, ror r3
                     0xe1d10312,   # bics r0, r1, r2, lsl r3
                     0xe1f00331,   # mvns r0, r1, lsr r3
                     0xe31102ff,   # tst r1, #0xf000000f (rotated: C = bit 31)
                     0xe33100ff,   # teq r1, #0xff (unrotated: C unchanged)
                     0xe2110102,   # ands r0, r1, #0x80000000
                     0xe3b00fff,   # movs r0, #0x3fc
                     0xe1b00311,   # lsls r0, r1, r3
                     0xe1b00041):  # asrs r0, r1, #32
            with self.subTest(word=hex(word)):
                self.compare('A32', struct.pack('<I', word))

    def test_rrx_reads_and_writes_carry(self):
        for word in (0xe1b00061,   # rrxs r0, r1
                     0xe1a00061,   # rrx r0, r1
                     0xe0910062):  # adds r0, r1, r2, rrx
            with self.subTest(word=hex(word)):
                self.compare('A32', struct.pack('<I', word))

    def test_thumb_literal_forms_align_pc_and_mov_pc_does_not(self):
        literal = struct.pack('<8I', *(0x11111111 * (i + 1) for i in range(8)))
        states = self.states()[:4]
        for encoding in (bytes.fromhex('0148'),       # ldr r0, [pc, #4]
                         bytes.fromhex('7846'),       # mov r0, pc
                         bytes.fromhex('9fed020a')):  # vldr s0, [pc, #8]
            for offset in (0xf6, 0xf8, 0xfa, 0xfc):   # both PC alignments, literals at 0x100
                with self.subTest(encoding=encoding.hex(), offset=offset):
                    self.compare('T16' if len(encoding) == 2 else 'T32', encoding, pc=CODE_PAGE + offset,
                                 states=states, literal=literal)

    def test_thumb_adr_reads_the_aligned_pc(self):
        # ADR reads Align(PC, 4), unlike ADD (register), whose PC is unaligned.
        states = [deterministic_selftest_state(index) for index in range(4)]
        for isa, encoding, mnemonic in (('T16', '04a0', 'adr'),        # adr r0, #16
                                        ('T32', '0ff20800', 'addw'),   # adr.w r0, #+8
                                        ('T32', 'aff20800', 'subw')):  # adr.w r0, #-8
            for offset in (0x10, 0x12):
                with self.subTest(encoding=encoding, offset=offset):
                    self.compare(isa, bytes.fromhex(encoding), pc=CODE_PAGE + offset,
                                 states=states, family=mnemonic)

    def test_fpscr_qc_round_trips_through_vmsr_and_vmrs(self):
        states = []
        for index, value in enumerate((0x08000000, 0x0800009f, 0xf8c00010, 0)):
            state = deterministic_selftest_state(index)
            core = list(state.core)
            core[1] = value
            states.append(replace(state, core=tuple(core), fpscr=0x08000010 if index % 2 else 0x10))
        for word in (0xeee11a10,   # vmsr fpscr, r1
                     0xeef12a10):  # vmrs r2, fpscr
            with self.subTest(word=hex(word)):
                self.compare('A32', struct.pack('<I', word), states=states)


if __name__ == '__main__':
    unittest.main()
