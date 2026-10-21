"""Exact source behavior and product delivery for guest call status deferral."""
from dataclasses import replace
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from elftools.elf.elffile import ELFFile

from armport.sr_fp_liveness import lower_lazy_status, materialize_status
from armport.sr_template_core import TemplateContext, TemplateInstance
from armport.sr_templates_ctl import bind_control, control_template, decode_instance
from armport.sr_target_exec import (AssembledTemplate, NativeTargetExecutor, SrMappedPage,
    build_native_executor, deterministic_selftest_state)
from armport.sr_verify_struct import _Violations, _audit_transfer_rules
from tests.test_sr_verify_struct import SrStructuralVerifierTests


def source_words(lines):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root/'source.s').write_text('.syntax unified\n.arch armv7-a\n.fpu neon-vfpv4\n'
                                    '.arm\n.text\n'+'\n'.join(lines)+'\n')
        subprocess.run(['arm-linux-gnueabihf-as', '-o', str(root/'source.o'),
                        str(root/'source.s')], check=True, capture_output=True)
        with (root/'source.o').open('rb') as stream:
            raw = ELFFile(stream).get_section_by_name('.text').data()
    return [int.from_bytes(raw[i:i+4], 'little') for i in range(0, len(raw), 4)]


class GuestCallStatusTests(unittest.TestCase):
    def test_only_bound_guest_transfers_with_the_runtime_contract_defer(self):
        from types import SimpleNamespace
        call, ret = [SimpleNamespace(rva=0x1000+4*i, encoding=word.to_bytes(4, 'little'))
                     for i, word in enumerate(source_words(['bl 1f', 'bx lr', '1: nop'])[:2])]
        results, decoded = {}, {}
        for pc in (call, ret):
            instance = TemplateInstance('A32', pc.encoding, None, {})
            context = TemplateContext.create(pc.rva, guest_pc=0x10000000+pc.rva)
            decoded[pc.rva] = decode_instance(instance, context.guest_pc)
            results[pc.rva] = bind_control(control_template(instance, context), (), skip_label='.Lskip')
        for pc, body, transfer in (
                (call, ('bl sr_f_10001008',), 'call'),
                (ret, ('ret',), 'return'),
                (ret, ('brk #5', '.word 0x10001004'), 'local_subroutine_return')):
            result, instruction = results[pc.rva], decoded[pc.rva]
            self.assertEqual(lower_lazy_status(pc, body, result, instruction,
                transfer=transfer)[1], 'fp-status-observation')
            lowered, rule = lower_lazy_status(pc, body, result, instruction,
                transfer=transfer, guest_transfers=True)
            self.assertEqual((lowered, rule), (body, 'lazy-guest-transfer'))
        for body, transfer in ((('bl native',), 'call'),
                (('bl sr_f_10001008',), 'call_import'),
                (('blr x16',), 'call'), (('bl sr_dispatch_call',), 'dispatch_call'),
                (('msr fpsr, x11', 'ret'), 'return'),
                (('msr fpcr, x11', 'ret'), 'return'), (('ret',), None)):
            self.assertEqual(lower_lazy_status(call, body, results[call.rva],
                decoded[call.rva], transfer=transfer, guest_transfers=True)[1],
                'fp-status-observation')

    def test_product_call_and_return_bindings_keep_guards_and_remove_commits(self):
        words = source_words(['push {r4,lr}', 'bl 1f', 'pop {r4,pc}',
                              '1: vdiv.f32 s3,s3,s4', 'bx lr'])
        with tempfile.TemporaryDirectory() as directory:
            owner, emitted, _, _, entries, private = SrStructuralVerifierTests()._product_fixture(
                Path(directory), 0x1000, words,
                {0x1008, 0x1010}, engine_lowering_version='region-v2',
                fp_status_liveness=True)
            transfers = [r for r in emitted.records if r['transfer'] in
                         {'call', 'local_call', 'return', 'local_subroutine_return'}]
            self.assertEqual(len(transfers), 3)
            self.assertTrue(all(r.get('fp_status_liveness') == 'lazy-guest-transfer'
                                for r in transfers))
            self.assertEqual(emitted.engine_counts['lazy_guest_transfers'], 3)
            self.assertNotIn('mrs x11, fpsr', emitted.text)
            violations = _Violations()
            admitted = _audit_transfer_rules(owner, emitted.records, emitted.text, violations,
                product_entries={r['symbol'] for r in entries}, local_subroutines=private,
                require_product_bindings=True)
            self.assertEqual(violations.total, 0, violations.first)
            self.assertTrue({r['rva'] for r in transfers} <= admitted)
            # Removing the status fold must not weaken the independent return
            # guard proof or admit an unexpected native call in the binding.
            for changed in (emitted.text.replace('cbnz w17,', 'cbz w17,'),
                            emitted.text.replace('eor w17, w17, w16', 'bl native')):
                rejected = _Violations()
                _audit_transfer_rules(owner, emitted.records, changed, rejected,
                    product_entries={r['symbol'] for r in entries}, local_subroutines=private,
                    require_product_bindings=True)
                self.assertGreater(rejected.total, 0)

    def test_emitted_nested_calls_match_independent_arm_without_fpscr_masks(self):
        import unicorn
        from unicorn import arm_const as arm

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            executor = NativeTargetExecutor(build_native_executor(root/'exec.so'))
            for condition in ('', 'eq', 'ne'):
                source = ['push {r4,lr}', 'vdiv.f32 s3,s3,s4', f'bl{condition} 1f',
                    'vadd.f32 s5,s3,s4', 'pop {r4,pc}',
                    '1: vcvt.s32.f32 s6,s3', 'vfma.f32 s7,s3,s4', 'bx lr']
                words = source_words(source)
                owner, emitted, _, _, _, _ = SrStructuralVerifierTests()._product_fixture(
                    root, 0x1000, words,
                    {0x1010, 0x101c}, engine_lowering_version='region-v2',
                    fp_status_liveness=True)
                pcs = owner.pcs
                # Execute the actual product frame and private call activation.
                # The wrapper is the native return observation used by runtime
                # entry, preserving the executor's own frame and return address.
                wrapper = root/'wrapper.s'
                wrapper.write_text('\n'.join(('.text', '.global sr_test_start', 'sr_test_start:',
                    'stp x29, x30, [sp, #-16]!', f'bl {emitted.symbol}',
                    *materialize_status('.Ltest_native_return'),
                    'ldp x29, x30, [sp], #16', 'ret', emitted.text)))
                subprocess.run(['aarch64-linux-gnu-as', '-o', str(root/'wrapper.o'), str(wrapper)],
                               check=True, capture_output=True)
                subprocess.run(['aarch64-linux-gnu-ld', '-Ttext=0', '-e', 'sr_test_start',
                    '-o', str(root/'linked'), str(root/'wrapper.o')], check=True, capture_output=True)
                with (root/'linked').open('rb') as stream:
                    native = ELFFile(stream).get_section_by_name('.text').data()
                code = AssembledTemplate(code=native+b'\xc0\x03\x5f\xd6', template_size=len(native))
                reference = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
                reference.mem_map(0x10001000, 4096)
                reference.mem_write(0x10001000, b''.join(p.encoding for p in pcs))
                reference.mem_map(0x28000000, 4096)
                end = 0x10001000+len(pcs)*4
                states = []
                for mode in range(16):
                    for bits in (1, 0x7f800001, 0x7f7fffff, 0x3f800001, 0x80000000):
                        for initial in (0, 0x80, 0x0800009f):
                            state = deterministic_selftest_state(len(states))
                            core = list(state.core)
                            core[13:15] = [0x28000f00, end]
                            states.append(replace(state, core=tuple(core), nzcv=len(states)%16,
                                fpscr=0xa0000000 | ((mode&3)<<22) | ((mode>>2)<<24) | initial,
                                vectors=struct.pack('<I', bits)*64))
                actual = executor.execute(code, states, guest_pc=0x10001000,
                    guest_instruction_size=4, pages=[SrMappedPage(0x28000000, bytes(4096))])
                registers = [getattr(arm, f'UC_ARM_REG_R{i}') for i in range(15)]
                for state, result in zip(states, actual):
                    reference.mem_write(0x28000000, bytes(4096))
                    reference.reg_write(arm.UC_ARM_REG_CPSR, 0x10 | (state.nzcv<<28))
                    reference.reg_write(arm.UC_ARM_REG_FPEXC, 0x40000000)
                    reference.reg_write(arm.UC_ARM_REG_FPSCR, state.fpscr)
                    for register, value in zip(registers, state.core):
                        reference.reg_write(register, value)
                    for q in range(16):
                        reference.reg_write(getattr(arm, f'UC_ARM_REG_Q{q}'),
                            int.from_bytes(state.vectors[q*16:q*16+16], 'little'))
                    reference.emu_start(0x10001000, end, count=100)
                    self.assertEqual(result.outcome, 1)
                    self.assertEqual(result.core[:15], tuple(reference.reg_read(r) for r in registers))
                    self.assertEqual(result.fpscr, reference.reg_read(arm.UC_ARM_REG_FPSCR))
                    self.assertEqual(result.nzcv, reference.reg_read(arm.UC_ARM_REG_CPSR)>>28)
                    self.assertEqual(result.vectors, b''.join(reference.reg_read(
                        getattr(arm, f'UC_ARM_REG_Q{q}')).to_bytes(16, 'little') for q in range(16)))
                    self.assertEqual(result.memory_delta, tuple((0x28000000+i, byte)
                        for i, byte in enumerate(reference.mem_read(0x28000000, 4096)) if byte))


if __name__ == '__main__':
    unittest.main()
