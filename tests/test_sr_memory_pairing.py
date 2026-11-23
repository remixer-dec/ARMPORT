"""Adjacent memory lowering checked against independent ARM execution."""
from dataclasses import replace
from pathlib import Path
import struct
import signal
import tempfile
from types import SimpleNamespace
import unittest

from armport.sr_engine_ir import force_cold_region_guards
from armport.sr_engine_memory import lower_memory_regions
from armport.sr_engine_labels import clone_private_labels
from armport.sr_range_optimizer import optimize_template
from armport.sr_target_exec import (NativeTargetExecutor, SrMappedPage, assemble_template,
    build_native_executor, deterministic_selftest_state)
from armport.sr_template_core import TemplateContext, TemplateInstance, TemplateResult
from armport.sr_templates_ctl import decode_instance
from armport.sr_templates_fp import emit_fp
from armport.sr_vfp_alignment import relax_vfp_alignment


def fixture(kind, count, *, load=True, first=0, host=True):
    pcs, bodies, results, decoded = [], [], {}, {}
    width = 4 if kind == 's' else 8
    for index in range(count):
        n = first+index
        field = ((n//2)<<12 | (n%2)<<22) if kind == 's' else ((n%16)<<12 | (n//16)<<22)
        word = 0xed800a00 | int(load)<<20 | (kind == 'd')<<8 | field | index*width//4
        pc = SimpleNamespace(isa='A32', encoding=struct.pack('<I', word), rva=0x1000+4*index, size=4)
        instance = TemplateInstance('A32', pc.encoding, None, {'base_mnemonic':'vldr' if load else 'vstr'})
        context = TemplateContext.create(index+1, guest_pc=0x10000000+pc.rva)
        instruction = decode_instance(instance, context.guest_pc)
        result = emit_fp(instance, context)
        if host:
            result, _ = relax_vfp_alignment(result, instruction, context)
        result = optimize_template(result, instance, context, version='v2').result
        pcs.append(pc)
        bodies.append(result.lines)
        results[pc.rva] = result
        decoded[pc.rva] = instruction
    pcs.append(SimpleNamespace(isa='A32', encoding=bytes.fromhex('0000a0e1'), rva=0x1000+4*count, size=4))
    bodies.append(('nop',))
    return pcs, bodies, results, decoded


def assemble(pcs, bodies, policy):
    lines = []
    for pc, body in zip(pcs, bodies):
        bound = body if policy else force_cold_region_guards(body)
        lines.extend((f'.Lg_{pc.rva:08x}:', *bound, f'.Lge_{pc.rva:08x}:'))
    return assemble_template(TemplateResult(lines=tuple(lines)))


class MemoryPairingContracts(unittest.TestCase):
    def test_private_label_clones_rebind_only_defined_targets(self):
        original = ('cbz w0, .Lguard', 'b .Lguard_long', '.Lguard:',
                    'b .Lg_external', '.Lguard_long:', 'nop')
        copied = clone_private_labels(original, '_fast')
        self.assertEqual(copied, ('cbz w0, .Lguard_fast', 'b .Lguard_long_fast',
            '.Lguard_fast:', 'b .Lg_external', '.Lguard_long_fast:', 'nop'))
        for unsupported in (('public:', 'nop'), ('1:', 'b 1b'),
                            ('.Lguard:', '.Lguard:')):
            self.assertIsNone(clone_private_labels(unsupported, '_fast'))

    def test_memory_regions_reject_nonprivate_label_definitions(self):
        pcs, bodies, results, decoded = fixture('s', 8, first=8)
        bodies[0] = (*bodies[0][:-2], 'public_entry:', *bodies[0][-2:])
        changed = lower_memory_regions(pcs,bodies,results,decoded,set())
        self.assertNotIn(0, changed[2])
        self.assertEqual(changed[0][0], bodies[0])

    def test_pairs_generalize_and_near_misses_retain_original_fault_order(self):
        for kind, count, first, host in (('s',8,8,True), ('s',4,12,True), ('d',4,24,True)):
            pcs, bodies, results, decoded = fixture(kind,count,first=first,host=host)
            changed, rules, regions, counts = lower_memory_regions(pcs,bodies,results,decoded,set())
            self.assertEqual(counts.get('adjacent_memory_source_pcs'),count, (kind,count,first,host))
            self.assertEqual(len(regions),count)
            self.assertTrue(rules)
            stopped = lower_memory_regions(pcs,bodies,results,decoded,{pcs[1].rva})
            self.assertNotIn(0, stopped[2])
            bad = dict(decoded)
            bad[pcs[1].rva] = replace(decoded[pcs[1].rva], operands=(
                decoded[pcs[1].rva].operands[0], replace(decoded[pcs[1].rva].operands[1],base=1)))
            stopped = lower_memory_regions(pcs,bodies,results,bad,set())
            self.assertNotIn(0,stopped[2])
        for kind, first in (('d',18), ('s',6)):
            pcs,bodies,results,decoded = fixture(kind,2,first=first,host=False)
            # The single-word guard makes a naturally ordered pair profitable.
            lowered, _, regions, counts = lower_memory_regions(pcs,bodies,results,decoded,set())
            self.assertEqual(set(regions), {0, 1})
            self.assertEqual(lowered[0][:2], ('sr_region_guard_00001000:', 'nop'))
            self.assertGreater(counts['adjacent_memory_common_path_saved'], 0)
            pcs,bodies,results,decoded = fixture(kind,2,first=first+1,host=False)
            # These registers cross a packing boundary.
            stopped = lower_memory_regions(pcs,bodies,results,decoded,set())
            self.assertEqual(stopped[0],tuple(bodies))
            self.assertFalse(stopped[2])


class MemoryPairingExecution(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.executor = NativeTargetExecutor(build_native_executor(Path(cls.temp.name)/'exec.so'))

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_misaligned_fast_and_cold_entries_fault_before_widened_memory(self):
        # Unicorn permits these unaligned VFP transfers. Assert the mandatory
        # ARMv7 SIGBUS contract directly rather than treating it as an oracle
        # for this case (also observed by the retained native ARM32 campaign).
        page = SrMappedPage(0x28000000, bytes(4096))
        for load in (True, False):
            for kind,count,first in (('s',8,8),('s',4,12),('d',4,24)):
                pcs,bodies,results,decoded = fixture(kind,count,load=load,first=first)
                lowered, _, _, _ = lower_memory_regions(pcs,bodies,results,decoded,set())
                for policy in (0, 1):
                    for offset in (1, 2, 3):
                        state = deterministic_selftest_state(offset)
                        address = page.guest_address+0x80+offset
                        state = replace(state, core=(address,*state.core[1:]))
                        observed = self.executor.execute(assemble(pcs,lowered,policy),[state],
                            guest_pc=0x10001000,guest_instruction_size=4,pages=[page])[0]
                        self.assertEqual((observed.outcome,observed.signal_number,
                            observed.guest_pc,observed.fault_guest_address),
                            (3,signal.SIGBUS,0x10001000,address))
                        self.assertEqual(observed.memory_delta, ())
                        self.assertEqual(observed.vectors,state.vectors)
                        self.assertEqual(observed.core[:15],state.core)
                        self.assertEqual(observed.nzcv,state.nzcv)

    def test_fast_cold_and_cross_page_faults_match_independent_arm(self):
        import unicorn
        from unicorn import arm_const
        contents = bytes((index*31+7)%256 for index in range(4096))
        page = SrMappedPage(0x28000000,contents)
        for load in (True,False):
            for kind,count,first in (('s',8,8),('s',4,12),('d',4,24)):
                pcs,bodies,results,decoded = fixture(kind,count,load=load,first=first)
                lowered, _, _, counts = lower_memory_regions(pcs,bodies,results,decoded,set())
                self.assertEqual(counts.get('adjacent_memory_source_pcs'),count)
                for address in (0x28000080,0x28000ff8,0x28001000):
                    state = deterministic_selftest_state(address&255)
                    state = replace(state, core=(address,*state.core[1:]),fpscr=0x6300009f)
                    source = unicorn.Uc(unicorn.UC_ARCH_ARM,unicorn.UC_MODE_ARM)
                    source.mem_map(0x10001000,4096)
                    source.mem_write(0x10001000,b''.join(pc.encoding for pc in pcs))
                    source.mem_map(page.guest_address,4096)
                    source.mem_write(page.guest_address,contents)
                    source.reg_write(arm_const.UC_ARM_REG_CPSR,0x10|state.nzcv<<28)
                    source.reg_write(arm_const.UC_ARM_REG_FPEXC,0x40000000)
                    source.reg_write(arm_const.UC_ARM_REG_FPSCR,state.fpscr)
                    source.reg_write(arm_const.UC_ARM_REG_R0,address)
                    for q in range(16):
                        source.reg_write(getattr(arm_const,f'UC_ARM_REG_Q{q}'),int.from_bytes(state.vectors[q*16:q*16+16],'little'))
                    fault = False
                    try:
                        source.emu_start(0x10001000,0x10001000+4*(count+1),count=count+1)
                    except unicorn.UcError:
                        fault = True
                    vectors=b''.join(source.reg_read(getattr(arm_const,f'UC_ARM_REG_Q{q}')).to_bytes(16,'little') for q in range(16))
                    memory=bytes(source.mem_read(page.guest_address,4096))
                    delta=tuple((page.guest_address+i,b) for i,b in enumerate(memory) if b!=contents[i])
                    for policy in (0,1):
                        observed=self.executor.execute(assemble(pcs,lowered,policy),[state],
                            guest_pc=0x10001000,guest_instruction_size=4,pages=[page])[0]
                        self.assertEqual(observed.outcome==1,not fault,(load,kind,count,address,policy))
                        self.assertEqual(observed.vectors,vectors)
                        self.assertEqual(tuple(observed.memory_delta),delta)
                        self.assertEqual(observed.fpscr,state.fpscr)
                        self.assertEqual(observed.nzcv,state.nzcv)
                        self.assertEqual(observed.core[:15],state.core)
