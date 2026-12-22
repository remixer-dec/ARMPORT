"""NEON lowering against ARM execution: every operation family, overlap, faults.

Unicorn runs the ARM instruction, the native executor the emitted AArch64 body
before and after instruction optimization. Unicorn aborts on 64-bit VSHL and
VQSUB of D registers; those two compare with the architectural definition.
"""
from dataclasses import replace
from pathlib import Path
import random
import struct
import subprocess
import tempfile
import unittest

from armport.sr_decode import decode
from armport.sr_instruction_optimizer import optimize_instruction
from armport.sr_target_exec import (
    NativeTargetExecutor, SrExecutionState, SrMappedPage, assemble_template, build_native_executor,
)
from armport.sr_template_core import TemplateContext, TemplateInstance
from armport.sr_templates_fp import emit_fp

PC = 0x10000100
HEAP = 0x20000000
PAGE = bytes((i * 73 + 11) & 255 for i in range(4096))
WORDS = (0, 1, 0x80000000, 0x7fffffff, 0xffffffff, 0x00010080, 0x7f80ff01, 0x3f800000, 0xbfc00001,
         0x00400000, 0x7f800000, 0xff800000, 0x7fc00001, 0x7f7fffff, 0x4f000000, 0x1f05fc40)

# Destination and sources in distinct registers, both halves, and overlapping.
Q = (('q0', 'q1', 'q2'), ('q8', 'q8', 'q15'), ('q5', 'q3', 'q5'))
D = (('d0', 'd1', 'd2'), ('d17', 'd30', 'd17'), ('d7', 'd6', 'd31'))


def data_forms():
    three = {
        'vadd': 'i8 i64 f32', 'vsub': 'i16 i64 f32', 'vmul': 'i8 i32 p8 f32', 'vmla': 'i16 f32',
        'vmls': 'i32 f32', 'vhadd': 's8 u32', 'vhsub': 's16 u8', 'vqsub': 's8 u16 s32',
        'vmin': 's8 u32 f32', 'vqrdmulh': 's16 s32', 'vceq': 'i8 f32', 'vshl': 's8 u16 s32',
        'veor': '', 'vbit': '', 'vbif': ''}
    for name, types in three.items():
        for datatype in types.split() or ['']:
            for registers in Q + D:
                yield f"{name}{'.' + datatype if datatype else ''} {', '.join(registers)}"
    for name, types in {'vpmax': 's8 u16 f32', 'vpadd': 'i8 i16 i32 f32'}.items():
        for datatype in types.split():
            for registers in D:
                yield f"{name}.{datatype} {', '.join(registers)}"
    for a, b, _ in Q + D:
        for form in ('vabs.s8', 'vabs.f32', 'vneg.s32', 'vneg.f32', 'vclz.i16', 'vrev16.8',
                     'vrev32.16', 'vcvt.f32.s32', 'vcvt.u32.f32'):
            yield f'{form} {a}, {b}'
        for form in ('vcge.s8', 'vcgt.f32', 'vcle.s32', 'vclt.f32', 'vceq.f32', 'vclt.s16'):
            yield f'{form} {a}, {b}, #0'
        for form in ('vcvt.f32.u32', 'vcvt.s32.f32'):
            yield f'{form} {a}, {b}, #24'
        for bits in (8, 16, 32, 64):
            yield f'vshl.i{bits} {a}, {b}, #{bits - 1}'
            yield f'vsli.{bits} {a}, {b}, #3'
            yield f'vsri.{bits} {a}, {b}, #{bits}'
            yield f'vshr.s{bits} {a}, {b}, #{bits}'
            yield f'vshr.u{bits} {a}, {b}, #1'
        yield f'vmov.i64 {a}, #0xff00ff0000ff00ff'
        yield f'vdup.16 {a}, d3[3]'
        for form, lane in (('vmul.f32', 'd15[1]'), ('vmla.i16', 'd7[2]'), ('vmls.f32', 'd0[1]'),
                           ('vqrdmulh.s16', 'd1[3]')):
            yield f'{form} {a}, {b}, {lane}'
        if a != b:
            yield f'vswp {a}, {b}'
            for form in ('vtrn.8', 'vtrn.32', 'vzip.8', 'vzip.16'):
                yield f'{form} {a}, {b}'
    for q, a, b in (('q0', 'd2', 'd3'), ('q8', 'd16', 'd17'), ('q3', 'd7', 'd31')):
        for form in ('vmull.s8', 'vmull.u32', 'vmull.p8', 'vmlal.s16', 'vmlal.u8', 'vmlsl.s32'):
            yield f'{form} {q}, {a}, {b}'
        for form in ('vmull.s16', 'vmlal.u16', 'vmlsl.s16'):
            yield f'{form} {q}, {a}, d7[3]'
        yield f'vaddw.s8 {q}, {q}, {b}'
        yield f'vaddw.u32 {q}, q1, {a}'
    for d, a, b in (('d0', 'q1', 'q2'), ('d17', 'q8', 'q8'), ('d6', 'q3', 'q9')):
        for bits in (16, 32, 64):
            for form in ('vaddhn.i', 'vsubhn.i'):
                yield f'{form}{bits} {d}, {a}, {b}'
            for form in ('vqmovn.s', 'vqmovn.u', 'vqmovun.s'):
                yield f'{form}{bits} {d}, {a}'
            for form in ('vshrn.i', 'vqshrn.s', 'vqshrn.u', 'vqshrun.s'):
                yield f'{form}{bits} {d}, {a}, #{bits // 4}'
    for d, first in (('d0', 0), ('d18', 17), ('d7', 28)):
        for count in range(1, 5):
            yield f"vtbl.8 {d}, {{{', '.join(f'd{first + i}' for i in range(count))}}}, d6"


def memory_forms():
    for name in ('vld', 'vst'):
        for back in ('', '!', ', r1'):
            for first in (0, 17):
                def registers(count, step=1, suffix=''):
                    return '{' + ', '.join(f'd{first + i * step}{suffix}' for i in range(count)) + '}'
                for count in range(1, 5):
                    yield f'{name}1.{(8, 16, 32, 64)[count - 1]} {registers(count)}, [r0]{back}'
                    for bits in (8, 16, 32):
                        lane = f'[{64 // bits - 1}]'
                        yield f'{name}{count}.{bits} {registers(count, suffix=lane)}, [r0]{back}'
                        if count > 1:
                            yield f'{name}{count}.{bits} {registers(count)}, [r0]{back}'
                            yield f'{name}{count}.{bits} {registers(count, 2)}, [r0]{back}'
                            if bits > 8:
                                yield f'{name}{count}.{bits} {registers(count, 2, lane)}, [r0]{back}'
                        if name == 'vld':
                            yield f"vld{count}.{bits} {registers(count, suffix='[]')}, [r0]{back}"
                yield f'{name}2.32 {registers(4)}, [r0]{back}'
        yield f'{name}1.8 {{d0-d3}}, [r0:256]!'
        yield f'{name}4.32 {{d1[1], d3[1], d5[1], d7[1]}}, [r0:128]'
        yield f'{name}2.16 {{d4, d5}}, [sp]!'


class NeonExecution(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.directory = Path(cls.temporary.name)
        cls.executor = NativeTargetExecutor(build_native_executor(cls.directory / 'executor.so'))

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def assemble(self, forms, isa):
        """The four-byte encodings of ``forms``."""
        source, binary = self.directory / 'form.o', self.directory / 'form.bin'
        text = '\n'.join(('.syntax unified', '.arch armv7-a', '.fpu neon-vfpv4',
                          '.arm' if isa == 'A32' else '.thumb', *forms, ''))
        subprocess.run(['arm-linux-gnueabihf-as', '-o', source, '-'], input=text, text=True,
                       check=True, capture_output=True)
        subprocess.run(['arm-linux-gnueabihf-objcopy', '-O', 'binary', '-j', '.text', source, binary],
                       check=True)
        code = binary.read_bytes()
        self.assertEqual(len(code), 4 * len(forms))
        return [code[at:at + 4] for at in range(0, len(code), 4)]

    def emit(self, isa, encoding, it_cond=None):
        name = decode(isa, encoding, PC, it_cond).mnemonic
        result = emit_fp(TemplateInstance(isa, encoding, it_cond, {'base_mnemonic': name}),
                         TemplateContext.create(3, guest_pc=PC))
        self.assertIsNone(result.trap_code, (isa, encoding.hex()))
        return result

    def execute(self, result, states, pages=()):
        for lines in (result.lines, optimize_instruction(result.lines)[0]):
            yield self.executor.execute(assemble_template(replace(result, lines=lines)), states,
                                        guest_pc=PC, guest_instruction_size=4, pages=pages)

    def states(self, seed, count=4, base=None):
        rng = random.Random(seed)
        for index in range(count):
            core = [rng.getrandbits(32) for _ in range(15)]
            if base is not None:
                core[0], core[1], core[13] = base, (8, 0xffffffe0, 0, 24)[index % 4], base
            vectors = struct.pack('<64I', *(rng.choice(WORDS) if rng.random() < .6 else rng.getrandbits(32)
                                            for _ in range(64)))
            yield SrExecutionState(tuple(core), rng.getrandbits(4),
                                   (0, 0x03000000, 0x00c00000, 0x08000010)[index % 4], 0, 0, vectors)

    def check(self, forms, base=None):
        import unicorn
        from unicorn import arm_const as arm
        core = [getattr(arm, f'UC_ARM_REG_R{i}') for i in range(13)] + [arm.UC_ARM_REG_SP, arm.UC_ARM_REG_LR]
        vectors = [getattr(arm, f'UC_ARM_REG_Q{i}') for i in range(16)]
        pages = [SrMappedPage(HEAP, PAGE)] if base is not None else []
        for isa, mode in (('A32', unicorn.UC_MODE_ARM), ('T32', unicorn.UC_MODE_THUMB)):
            source = unicorn.Uc(unicorn.UC_ARCH_ARM, mode)
            source.mem_map(PC & ~4095, 4096)
            source.mem_map(HEAP, 4096)
            for seed, (form, encoding) in enumerate(zip(forms, self.assemble(forms, isa), strict=True)):
                states = tuple(self.states(seed, base=base))
                expected = []
                for state in states:
                    source.mem_write(PC, encoding)
                    source.ctl_remove_cache(PC & ~4095, (PC & ~4095) + 4096)
                    source.mem_write(HEAP, PAGE)
                    source.reg_write(arm.UC_ARM_REG_CPSR, (0x10 if isa == 'A32' else 0x30) | state.nzcv << 28)
                    source.reg_write(arm.UC_ARM_REG_FPEXC, 0x40000000)
                    source.reg_write(arm.UC_ARM_REG_FPSCR, state.fpscr)
                    for register, value in zip(core, state.core):
                        source.reg_write(register, value)
                    for index, register in enumerate(vectors):
                        source.reg_write(register, int.from_bytes(state.vectors[16*index:16*index+16], 'little'))
                    source.emu_start(PC | (isa != 'A32'), PC + 4, count=1)
                    memory = source.mem_read(HEAP, 4096)
                    expected.append((1, tuple(map(source.reg_read, core)), state.nzcv,
                        source.reg_read(arm.UC_ARM_REG_FPSCR),
                        b''.join(source.reg_read(r).to_bytes(16, 'little') for r in vectors).hex(),
                        tuple((HEAP + i, b) for i, b in enumerate(memory) if b != PAGE[i])))
                for observed in self.execute(self.emit(isa, encoding), states, pages):
                    self.assertEqual([(o.outcome, tuple(o.core[:15]), o.nzcv, o.fpscr, o.vectors.hex(),
                                       tuple(o.memory_delta)) for o in observed], expected, (isa, form))

    def test_data_processing_matches_arm(self):
        self.check(list(data_forms()))

    def test_structure_memory_matches_arm(self):
        self.check(list(memory_forms()), base=HEAP + 2048)

    def test_doubleword_shift_and_saturating_subtract_match_the_definition(self):
        mask = (1 << 64) - 1

        def signed(value):
            return value - (value >> 63 << 64)

        def shift(value, by, is_signed):
            by = (by & 255) - (by >> 7 & 1) * 256
            value = signed(value) if is_signed else value
            return (0 if by > 63 else value << by if by >= 0 else value >> min(-by, 64)) & mask, False

        def subtract(left, right, is_signed):
            exact = signed(left) - signed(right) if is_signed else left - right
            low, high = (-(1 << 63), (1 << 63) - 1) if is_signed else (0, mask)
            result = min(max(exact, low), high)
            return result & mask, result != exact

        edges = (0, 1, 63, 64, 128, 193, 255, 1 << 63, (1 << 63) - 1, mask, 0x123456789abcdef0)
        for name, operation in (('vshl', shift), ('vqsub', subtract)):
            for sign in 'su':
                form = f'{name}.{sign}64 d17, d30, d17'
                states = []
                for left in edges:
                    for right in edges:
                        vectors = bytearray(256)
                        struct.pack_into('<Q', vectors, 8 * 30, left)
                        struct.pack_into('<Q', vectors, 8 * 17, right)
                        states.append(SrExecutionState((0,) * 15, 0, 0, 0, 0, bytes(vectors)))
                for observed in self.execute(self.emit('A32', self.assemble([form], 'A32')[0]), states):
                    for state, actual in zip(states, observed, strict=True):
                        left, right = (struct.unpack_from('<Q', state.vectors, 8 * n)[0] for n in (30, 17))
                        value, saturated = operation(left, right, sign == 's')
                        expected = bytearray(state.vectors)
                        struct.pack_into('<Q', expected, 8 * 17, value)
                        self.assertEqual((actual.vectors, actual.fpscr),
                                         (bytes(expected), saturated << 27), (form, left, right))

    def test_predicated_forms_change_nothing_when_the_condition_fails(self):
        forms = ['vmull.s16 q0, d2, d3', 'vswp d0, d1', 'vadd.f32 q0, q1, q2', 'vst3.8 {d0-d2}, [r0]!']
        for form, encoding in zip(forms, self.assemble(forms, 'T32')):
            states = [replace(state, nzcv=0) for state in self.states(1, base=HEAP + 64)]
            for observed in self.execute(self.emit('T32', encoding, 'eq'), states, [SrMappedPage(HEAP, PAGE)]):
                for state, actual in zip(states, observed):
                    self.assertEqual((tuple(actual.core[:15]), actual.vectors, actual.fpscr, actual.memory_delta),
                                     (state.core, state.vectors, state.fpscr, ()), form)

    def test_faulting_and_misaligned_transfers_keep_registers(self):
        # One-lane loads fault on their first element here: ARM leaves loaded
        # registers UNKNOWN after an abort, and later elements follow it.
        end = HEAP + 4096
        cases = [('vld3.8 {d0-d2}, [r0]!', end - 23), ('vst3.8 {d0-d2}, [r0]!', end - 23),
                 ('vld4.16 {d1, d3, d5, d7}, [r0], r1', end - 9), ('vld2.32 {d0[1], d1[1]}, [r0]!', end - 3),
                 ('vst4.8 {d0[7], d1[7], d2[7], d3[7]}, [r0]!', end - 2), ('vld1.32 {d0[]}, [r0]!', end - 1),
                 ('vld1.8 {d0-d3}, [r0:256]!', HEAP + 16), ('vld4.32 {d0[], d1[], d2[], d3[]}, [r0:128]!', HEAP + 8),
                 ('vst2.16 {d1[1], d3[1]}, [r0:32]!', HEAP + 2)]
        for (form, base), encoding in zip(cases, self.assemble([form for form, _ in cases], 'A32')):
            states = tuple(self.states(2, count=2, base=base))
            for observed in self.execute(self.emit('A32', encoding), states, [SrMappedPage(HEAP, PAGE)]):
                for state, actual in zip(states, observed):
                    self.assertNotEqual(actual.outcome, 1, form)
                    self.assertEqual((tuple(actual.core[:15]), actual.vectors), (state.core, state.vectors), form)
                    self.assertTrue(all(base <= address < end for address, _ in actual.memory_delta), form)


if __name__ == '__main__':
    unittest.main()
