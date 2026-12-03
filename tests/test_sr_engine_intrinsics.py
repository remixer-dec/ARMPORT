"""Helper contracts, source binding coverage and double conversion boundaries."""
from dataclasses import replace
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from types import SimpleNamespace

from armport.sr_decode import decode
from armport.sr_engine_intrinsics import IntrinsicContract, StackWrite, lower_calls, native_body
from armport.sr_target_exec import (NativeTargetExecutor, SrMappedPage, assemble_template,
    build_native_executor, deterministic_selftest_state)
from armport.sr_template_core import TemplateContext, TemplateInstance, TemplateResult
from armport.sr_templates_int import emit_integer
from armport.sr_templates_mem import emit_memory
from tools.sr_engine_helper_audit import audit


class EngineIntrinsicTests(unittest.TestCase):
    def test_call_admission_uses_guest_reads_and_unconditional_kills(self):
        symbol = 'sr_f_10002000'
        contract = IntrinsicContract('sdiv32', symbol,
            frozenset({'r1', 'r2', 'r3', 'r12', 'nzcv'}), source_bound=True)
        kills = (0xe3a01000, 0xe3a02000, 0xe3a03000, 0xe3a0c000, 0xe3500000)
        cases = (
            ('all killed', kills, None),
            ('ip read', (0xe080000c, *kills), 'read'),  # add r0, r0, ip
            ('carry read', (0xe1a04060, *kills), 'read'),  # rrx r4, r0
            ('memory can fault', (0xe5904000, *kills), 'memory'),  # ldr r4, [r0]
            ('conditional kill', (0xe3500000, *kills[:3], 0x0094c005), 'boundary'),  # addseq ip, r4, r5
        )
        for name, words, rejection in cases:
            with self.subTest(name=name):
                pcs = [SimpleNamespace(rva=0x1000 + 4*i, size=4) for i in range(len(words) + 1)]
                decoded, results = {}, {}
                call = (f'bl {symbol}',)
                bodies = [call]
                for pc, word in zip(pcs[1:], words, strict=True):
                    encoding = word.to_bytes(4, 'little')
                    insn = decode('A32', encoding, pc.rva)
                    decoded[pc.rva] = insn
                    instance = TemplateInstance('A32', encoding, None, {'base_mnemonic': insn.mnemonic})
                    emit = emit_memory if insn.mnemonic == 'ldr' else emit_integer
                    result = emit(instance, TemplateContext.create(pc.rva, guest_pc=pc.rva))
                    self.assertIsNone(result.trap_code)
                    results[pc.rva] = result
                    bodies.append(result.lines)
                counts, regions = {}, {}
                output, rules = lower_calls(pcs, bodies, results, decoded, {symbol: contract},
                                            set(), region_metadata=regions, counts=counts)
                self.assertEqual(counts['native_intrinsic_candidates'], 1)
                if rejection is None:
                    self.assertEqual(rules, {pcs[0].rva: 'sdiv32'})
                    self.assertEqual(regions[0]['cold_symbol'], 'sr_region_cold_00001000')
                    self.assertEqual(output[0][-1], call[0])
                else:
                    self.assertEqual(rules, {})
                    self.assertEqual(output, tuple(bodies))
                    self.assertEqual(counts['native_intrinsic_rejected_by_' + rejection], 1)

    def test_liveness_proof_admits_calls_whose_clobbers_are_dead(self):
        symbol = 'sr_f_10002000'
        contract = IntrinsicContract('sdiv32', symbol,
            frozenset({'r1', 'r2', 'r3', 'r12', 'nzcv'}), source_bound=True)
        pcs = [SimpleNamespace(rva=0x1000, size=4), SimpleNamespace(rva=0x1004, size=4)]
        encoding = (0xe5904000).to_bytes(4, 'little')  # ldr r4, [r0]: can fault
        insn = decode('A32', encoding, 0x1004)
        result = emit_memory(TemplateInstance('A32', encoding, None, {'base_mnemonic': 'ldr'}),
                             TemplateContext.create(0x1004, guest_pc=0x1004))
        bodies = [(f'bl {symbol}',), result.lines]
        dead = frozenset({'r1', 'r2', 'r3', 'r12', 'nzcv'})
        for name, call_dead, admitted in (
                ('all dead', {0x1000: dead}, True),
                # Near misses: one live clobber, or a proof for another PC.
                ('r12 live', {0x1000: dead - {'r12'}}, False),
                ('flags live', {0x1000: dead - {'nzcv'}}, False),
                ('other pc', {0x1004: dead}, False)):
            with self.subTest(name=name):
                counts = {}
                _, rules = lower_calls(pcs, bodies, {0x1004: result}, {0x1004: insn},
                                       {symbol: contract}, set(), region_metadata={},
                                       counts=counts, call_dead=call_dead)
                self.assertEqual(bool(rules), admitted)
                self.assertEqual(counts.get('native_intrinsic_dead_by_liveness', 0), int(admitted))
                if not admitted:
                    self.assertEqual(counts['native_intrinsic_rejected_by_memory'], 1)

    def test_double_conversions_preserve_source_stack_and_fallback_before_writes(self):
        with tempfile.TemporaryDirectory() as name:
            executor = NativeTargetExecutor(build_native_executor(Path(name)/'exec.so'))
            data = bytes([0xa5])*4096
            for operation in ('s32-to-f64','s64-to-f64'):
                contract = IntrinsicContract(operation,'sr_f_10001000',
                    frozenset({'r2','r3','r12','nzcv'}),source_bound=True,
                    stack_writes=(StackWrite(-12,'r4'),StackWrite(-8,'r5'),StackWrite(-4,'lr')))
                lines = []
                for line in native_body(contract,slow='.Lslow'):
                    if line=='adrp x11, :got:sr_rt_window_permissions':line='adr x11, .Lbits'
                    elif ':got_lo12:sr_rt_window_permissions' in line:line='nop'
                    elif line in ('ldr x11, [x11, #0]','ldr x11, [x11, #8]'):line='nop'
                    lines.append(line)
                code=assemble_template(TemplateResult(lines=(*lines,'b .Ldone','.Lslow:',
                    'mov w0, #123','b .Ldone','.p2align 3','.Lbits:','.quad -1','.Ldone:')))
                for value in (0,1,-1,0x7fffffff,-0x80000000,(1<<53)+1,(1<<63)-1,-(1<<63)):
                    n=value
                    if operation=='s32-to-f64':
                        n=(value&0x7fffffff)-(value&0x80000000)
                    for mode in (0,0x3000000,0x400000,0x100,0x8000):
                        state=deterministic_selftest_state(7)
                        state=replace(state,core=(value&0xffffffff,(value>>32)&0xffffffff,
                            *state.core[2:13],0x3000,0x10002000),fpscr=mode|0x6000009f)
                        observed=executor.execute(code,[state],guest_pc=0x10001000,
                            guest_instruction_size=4,pages=[SrMappedPage(0x2000,data)])[0]
                        slow=not n or bool(mode&0xc09f00)
                        wanted=list(state.core)
                        expected=bytearray(data)
                        if slow:wanted[0]=123
                        else:
                            wanted[:2]=struct.unpack('<II',struct.pack('<d',float(n)))
                            expected[-12:]=struct.pack('<III',state.core[4],state.core[5],state.core[14])
                        delta=tuple((0x2000+i,b) for i,b in enumerate(expected) if b!=data[i])
                        self.assertEqual(observed.outcome,1)
                        self.assertEqual(observed.core[:15],tuple(wanted),(operation,value,mode))
                        self.assertEqual(tuple(observed.memory_delta),delta)
                        self.assertEqual((observed.vectors,observed.fpscr,observed.nzcv),
                                         (state.vectors,state.fpscr,state.nzcv))

    def test_helper_audit_detects_missing_binding_and_missing_target_export(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name)
            config={'libraries':[]}
            for library,body in (
                ('caller.so','bl __aeabi_idiv\nbl __aeabi_memcpy\nbx lr'),
                ('target.so','.globl __aeabi_idiv\n__aeabi_idiv:\nbx lr'),
                ('libsr_guest_support.so','.globl __aeabi_memcpy\n__aeabi_memcpy:\nb memcpy')):
                source=root/(library+'.s');obj=source.with_suffix('.o');elf=root/library
                source.write_text('.syntax unified\n.arm\n.text\n'+body+'\n')
                subprocess.run(['arm-linux-gnueabihf-as','-o',str(obj),str(source)],check=True,capture_output=True)
                subprocess.run(['arm-linux-gnueabihf-ld','-shared','-o',str(elf),str(obj)],check=True,capture_output=True)
                config['libraries'].append(dict(name=library,source=str(elf)))
            bindings=[dict(symbol='__aeabi_idiv',class_='G2G',target_image='target.so',target_symbol='__aeabi_idiv'),
                      dict(symbol='__aeabi_memcpy',class_='G2G',target_image='sr_guest_support',target_symbol='__aeabi_memcpy')]
            for row in bindings:row['class']=row.pop('class_')
            self.assertEqual(audit(config,{'bindings':bindings})['decision'],'PASS')
            missing=audit(config,{'bindings':bindings[:1]})
            self.assertEqual(missing['decision'],'STOP')
            self.assertEqual(missing['counts']['missing'],1)
            bindings[0]['target_symbol']='absent_division'
            self.assertEqual(audit(config,{'bindings':bindings})['decision'],'STOP')


if __name__=='__main__':
    unittest.main()
