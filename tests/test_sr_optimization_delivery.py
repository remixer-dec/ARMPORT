"""Delivery gates: inspect emitted paths and compare independent ARM behavior."""
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
import gzip
import json
import struct
import signal
import subprocess
import tempfile
import unittest

from elftools.elf.elffile import ELFFile

from armport.sr_engine_ir import force_cold_region_guards
from armport.sr_function import product_registry
from armport.sr_fp_liveness import lower_lazy_status, materialize_status
from armport.sr_engine_lowering import lower_regions
from armport.sr_engine_outline import cold_falls_through, outline_cold_fragments
from armport.sr_template_core import TemplateContext, TemplateInstance, TemplateResult
from armport.sr_templates_ctl import decode_instance, control_template, bind_control
from armport.sr_target_exec import (NativeTargetExecutor, SrMappedPage, assemble_template,
    build_native_executor, deterministic_selftest_state)


def source_sequence(lines):
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory)/'source.s'
        obj = source.with_suffix('.o')
        source.write_text('.syntax unified\n.arch armv7-a\n.fpu neon-vfpv4\n.arm\n.text\n'
                          +'\n'.join(lines)+'\n')
        subprocess.run(['arm-linux-gnueabihf-as', '-o', str(obj), str(source)],
                       check=True, capture_output=True)
        with obj.open('rb') as stream:
            code = ELFFile(stream).get_section_by_name('.text').data()
    pcs, results, decoded, bindings = [], {}, {}, {}
    registry = product_registry()
    for offset in range(0, len(code), 4):
        pc = SimpleNamespace(rva=0x1000+offset, isa='A32', size=4,
                             encoding=code[offset:offset+4], it_cond=None)
        instance = TemplateInstance('A32', pc.encoding, None, {})
        instruction = decode_instance(instance, 0x10000000+pc.rva)
        instance = replace(instance, form_key={'base_mnemonic':instruction.mnemonic})
        context = TemplateContext.create(pc.rva, guest_pc=0x10000000+pc.rva)
        if instruction.control is None:
            result, transfer = registry.emit(instance, context), 'template'
        else:
            template = control_template(instance, context)
            target = (template.static_target & ~1)-0x10000000
            result = bind_control(template, (f'b .Lg_{target:08x}',),
                                  skip_label=f'.Lskip_{pc.rva:08x}')
            transfer = 'local'
        pcs.append(pc)
        results[pc.rva], decoded[pc.rva] = result, instruction
        bindings[pc.rva] = result, instruction, transfer
    return pcs, results, decoded, bindings


def address_loop_source(offset=4):
    address = f'[r0,#{offset}]'
    accesses = [f'ldr r1,{address}', f'str r4,{address}', f'ldr r2,{address}'] * 2
    return ['str r7,[r5]', '1: '+accesses[0], *accesses[1:], f'streq r3,{address}',
            *accesses, 'subs r6,r6,#1', 'bgt 1b', 'nop']


class ObserverDelivery(unittest.TestCase):
    def test_nzcv_reader_and_eager_commit_coalescing_preserve_full_state_against_arm(self):
        # No register regions: exercise the independent-PC status contract.
        pcs,results,decoded,bindings=source_sequence([
            'vadd.f32 s3,s3,s3','vcvt.s32.f32 s4,s3','vcmpe.f32 s3,s4',
            'vmrs APSR_nzcv,fpscr','vmrs r2,fpscr'])
        plan=lower_regions(pcs,[results[p.rva].lines for p in pcs],{},decoded={},
            version='region-v2',fp_status_liveness=True,status_bindings=bindings)
        self.assertIn('lazy-scalar-status', plan.rules[1])
        self.assertFalse(any('fp-status-observation' in r for r in plan.rules[1:4]))
        self.assertEqual(sum(s=='mrs x11, fpsr' for b in plan.bodies for s in b),1)
        pages=[]
        states=[replace(deterministic_selftest_state(i),fpscr=mode|0x68000080,
            vectors=struct.pack('<I',value)*64) for i,(mode,value) in enumerate(
                (m,v) for m in (0,0x1000000,0x2000000,0xc00000)
                for v in (1,0x7f7fffff,0x7f812345,0x80000000,0x3f800001))]
        with tempfile.TemporaryDirectory() as directory:
            checker=AllocationDelivery()
            checker.executor=NativeTargetExecutor(build_native_executor(Path(directory)/'exec.so'))
            checker.check_arm(pcs,plan,states,pages)

    def test_predicated_status_markers_preserve_taken_and_skipped_state(self):
        for kind, width in (('s',32),('d',64)):
            pcs,results,decoded,bindings=source_sequence([
                f'vadd.f{width} {kind}3,{kind}3,{kind}3',
                f'vaddne.f{width} {kind}4,{kind}4,{kind}3',
                f'vcmpeeq.f{width} {kind}3,{kind}4',
                'vmrs APSR_nzcv,fpscr','vmrs r2,fpscr'])
            plan=lower_regions(pcs,[results[p.rva].lines for p in pcs],{},decoded={},
                version='region-v2',fp_status_liveness=True,status_bindings=bindings)
            self.assertIn('lazy-scalar-status',plan.rules[1])
            self.assertIn('lazy-compare-status',plan.rules[2])
            self.assertEqual(plan.bodies[1][0],results[pcs[1].rva].lines[0])
            values=(1,0x7f812345,0x3f800001) if width==32 else (1,0x7ff0000000000001,0x3ff0000000000001)
            states=[replace(deterministic_selftest_state(i),nzcv=i%16,
                fpscr=mode|0x68000080,vectors=struct.pack('<I' if width==32 else '<Q',value)*(256//(width//8)))
                for i,(mode,value) in enumerate((m,v) for m in (0,0x1000000,0xc00000) for v in values)]
            with tempfile.TemporaryDirectory() as directory:
                checker=AllocationDelivery()
                checker.executor=NativeTargetExecutor(build_native_executor(Path(directory)/'exec.so'))
                checker.check_arm(pcs,plan,states)
            # A lookalike branch or a second entrance to the predicate's skip
            # label is not the compiler's complete guard contract.
            original=results[pcs[1].rva]
            for lines in ((original.lines[0].replace('b.eq','b.gt'),*original.lines[1:]),
                          (original.lines[0], 'b '+original.lines[-1][:-1], *original.lines[1:])):
                lowered,rule=lower_lazy_status(pcs[1],lines,original,decoded[pcs[1].rva])
                self.assertEqual(rule,'fp-status-observation')

    def test_deferred_compare_status_is_exact_on_interruption_and_following_fault(self):
        from armport.sr_engine_ir import Lowering
        for tail in ('nop','vldr s4,[r4]'):
            pcs,results,decoded,bindings=source_sequence([
                'vadd.f32 s3,s3,s3','vcmpe.f32 s3,s4',tail])
            bodies=[results[p.rva].lines for p in pcs]
            lazy=lower_regions(pcs,bodies,{},decoded={},version='region-v2',
                fp_status_liveness=True,status_bindings=bindings)
            eager=Lowering(tuple(bodies),tuple(() for _ in pcs),{})
            states=[]
            for i,bits in enumerate((1,0x7f812345,0x7f7fffff,0x3f800001)):
                state=deterministic_selftest_state(i)
                core=list(state.core);core[4]=0x28000000
                states.append(replace(state,core=tuple(core),fpscr=0x68000080,
                                      vectors=struct.pack('<I',bits)*64))
            with tempfile.TemporaryDirectory() as directory:
                executor=NativeTargetExecutor(build_native_executor(Path(directory)/'exec.so'))
                for interrupted in (1,None):
                    old,new=[executor.execute(executable_plan(pcs,p,interrupt_after=interrupted),
                        states,guest_pc=0x10001000,guest_instruction_size=4) for p in (eager,lazy)]
                    self.assertEqual(new,old)

    def test_range_v2_compare_forwarding_is_selected_and_keeps_full_fpscr(self):
        from armport.sr_range_optimizer import optimize_template
        pcs,results,decoded,_=source_sequence(['vcmpe.f32 s3,s4','vmrs APSR_nzcv,fpscr',
                                              'mov r0,r0','vmrs r2,fpscr'])
        for p in pcs:
            result=results[p.rva]
            results[p.rva]=optimize_template(result,TemplateInstance(p.isa,p.encoding,None,{}),
                TemplateContext.create(p.rva,guest_pc=0x10000000+p.rva),version='v2').result
        plan=lower_regions(pcs,[results[p.rva].lines for p in pcs],results,decoded=decoded,
            version='region-v2',fp_status_liveness=True,outline_cold=True)
        self.assertEqual(plan.counts['compare_pairs'],1)
        states=[replace(deterministic_selftest_state(i),fpscr=mode|0x68000080,
            vectors=struct.pack('<I',value)*64) for i,(mode,value) in enumerate(
                (m,v) for m in (0,0x1000000,0x2000000,0xc00000)
                for v in (1,0x7f7fffff,0x7f812345,0x80000000))]
        with tempfile.TemporaryDirectory() as directory:
            checker=AllocationDelivery()
            checker.executor=NativeTargetExecutor(build_native_executor(Path(directory)/'exec.so'))
            checker.check_arm(pcs,plan,states)
        # An independently patchable VMRS entry may not depend on x17.
        near=lower_regions(pcs,[results[p.rva].lines for p in pcs],results,decoded=decoded,
            entries={pcs[1].rva},version='region-v2',fp_status_liveness=True)
        self.assertEqual(near.counts.get('compare_pairs',0),0)

    def test_local_edges_nzcv_and_alignment_are_transparent_but_native_edges_observe(self):
        pcs, results, decoded, bindings = source_sequence([
            'movs r0,r0,lsl #1', 'beq 1f', 'ldr r1,[r2]', 'vldr s3,[r2]', '1: nop'])
        # Status-only metadata remains available even outside an owned packet;
        # it must not accidentally admit a cross-PC register region.
        lowered = lower_regions(pcs, [results[p.rva].lines for p in pcs], {},
            decoded={}, version='region-v2', fp_status_liveness=True,
            status_bindings=bindings)
        self.assertFalse(any('mrs x11, fpsr' in s for b in lowered.bodies for s in b))
        self.assertFalse(lowered.regions)
        self.assertTrue(any(s.startswith('msr nzcv') for s in lowered.bodies[0]))
        self.assertIn('brk #32800', lowered.bodies[3])
        branch = pcs[1]
        for kind in (None, 'call', 'call_import', 'return', 'dispatch_jump_or_return'):
            after, rule = lower_lazy_status(branch, results[branch.rva].lines,
                results[branch.rva], decoded[branch.rva], transfer=kind)
            self.assertEqual(rule, 'fp-status-observation')
            self.assertIn('mrs x11, fpsr', after)
        unknown = replace(results[pcs[0].rva], lines=('msr fpcr, x11',))
        self.assertEqual(lower_lazy_status(pcs[0], unknown.lines, unknown,
            decoded[pcs[0].rva])[1], 'fp-status-observation')

    def test_branching_lazy_path_preserves_full_fpscr_and_integer_flags_against_arm(self):
        import unicorn
        from unicorn import arm_const as arm
        pcs, results, decoded, bindings = source_sequence([
            'vadd.f32 s3,s3,s3', 'cmp r0,#0', 'beq 1f', 'adds r1,r1,#1',
            '1: vadd.f32 s3,s3,s3', 'vmrs r2,fpscr'])
        lowered = lower_regions(pcs, [results[p.rva].lines for p in pcs], {},
            version='region-v2', fp_status_liveness=True, status_bindings=bindings)
        self.assertEqual(sum('fp-status-observation' in r for r in lowered.rules), 1)
        lines = tuple(s for p, body in zip(pcs, lowered.bodies)
                      for s in (f'.Lg_{p.rva:08x}:', *body))
        lines += materialize_status('.Lfinal')
        states = [replace(deterministic_selftest_state(i),
                    core=(branch, 0xffffffff, *deterministic_selftest_state(i).core[2:]),
                    fpscr=mode|0x60000080, vectors=struct.pack('<I',bits)*64)
                  for i, (mode,bits,branch) in enumerate(
                      (m,b,c) for m in (0,0x1000000,0x2000000,0xc00000)
                      for b in (1,0x7f7fffff,0x7f812345,0x80000000) for c in (0,1))]
        source = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
        source.mem_map(0x10001000,4096)
        source.mem_write(0x10001000,b''.join(p.encoding for p in pcs))
        with tempfile.TemporaryDirectory() as directory:
            executor = NativeTargetExecutor(build_native_executor(Path(directory)/'exec.so'))
            actual = executor.execute(assemble_template(TemplateResult(lines=lines)),states,
                guest_pc=0x10001000, guest_instruction_size=4)
        for state, observed in zip(states,actual):
            source.reg_write(arm.UC_ARM_REG_CPSR,0x10|state.nzcv<<28)
            source.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
            source.reg_write(arm.UC_ARM_REG_FPSCR,state.fpscr)
            for r in range(15):
                source.reg_write(getattr(arm,f'UC_ARM_REG_R{r}'),state.core[r])
            for q in range(16):
                source.reg_write(getattr(arm,f'UC_ARM_REG_Q{q}'),
                    int.from_bytes(state.vectors[q*16:q*16+16],'little'))
            source.emu_start(0x10001000,0x10001000+len(pcs)*4,count=32)
            self.assertEqual(observed.outcome,1)
            self.assertEqual(observed.fpscr,source.reg_read(arm.UC_ARM_REG_FPSCR))
            self.assertEqual(observed.nzcv,source.reg_read(arm.UC_ARM_REG_CPSR)>>28)
            self.assertEqual(observed.core[2],source.reg_read(arm.UC_ARM_REG_R2))
            self.assertEqual(observed.vectors,b''.join(source.reg_read(
                getattr(arm,f'UC_ARM_REG_Q{q}')).to_bytes(16,'little') for q in range(16)))


def executable_plan(pcs, lowering, *, enabled=True, cold_entry=None, prefix=(), interrupt_after=None):
    lines = list(prefix)
    if cold_entry is not None:
        index=next(i for i,p in enumerate(pcs) if p.rva==cold_entry)
        lines.append('b '+lowering.regions[index]['cold_symbol'])
    for index,(pc, body) in enumerate(zip(pcs,lowering.bodies)):
        if not enabled:
            body = force_cold_region_guards(body)
        if index==interrupt_after:
            probe=('brk #0x5350',f'.word 0x{0x10000000+pc.rva:08x}')
            tail=1 if body and body[-1]==f'b .Lge_{pc.rva:08x}' else 0
            at=len(body)-tail
            body=(*body[:at],*probe,*body[at:])
        lines.extend((f'.Lg_{pc.rva:08x}:',*body))
        lines.append(f'.Lge_{pc.rva:08x}:')
    lines.extend((*materialize_status('.Lfinal'),'b .Ldone'))
    for i in sorted(lowering.cold_bodies):
        body=lowering.cold_bodies[i]
        if i==interrupt_after:
            # Probe the same completed source PC on fallback as on the hot
            # path. A wrap/alignment guard can legitimately choose cold code.
            last=max(j for j,line in enumerate(body) if not line.endswith(':'))
            at=last if body[last].startswith('b ') else last+1
            body=(*body[:at],'brk #0x5350',f'.word 0x{0x10000000+pcs[i].rva:08x}',*body[at:])
        lines.extend(body)
    lines.append('.Ldone:')
    return assemble_template(TemplateResult(lines=tuple(lines)))


class AllocationDelivery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory()
        cls.executor=NativeTargetExecutor(build_native_executor(Path(cls.temp.name)/'exec.so'))

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def plan(self,source,**kwargs):
        pcs,results,decoded,_=source_sequence(source)
        plan=lower_regions(pcs,[results[p.rva].lines for p in pcs],results,
            decoded=decoded,version='region-v2',fp_status_liveness=True,outline_cold=True,**kwargs)
        return pcs,plan

    def check_arm(self,pcs,plan,states,pages=(),prefix=(),max_steps=None, cold_entry=None, fpscr_mask=0xffffffff):
        import unicorn
        from unicorn import arm_const as arm
        reference=unicorn.Uc(unicorn.UC_ARCH_ARM,unicorn.UC_MODE_ARM)
        reference.mem_map(0x10001000,4096)
        code=b''.join(p.encoding for p in pcs)
        reference.mem_write(0x10001000,code)
        registers=[getattr(arm,f'UC_ARM_REG_R{i}') for i in range(13)]+[arm.UC_ARM_REG_SP,arm.UC_ARM_REG_LR]
        for page in pages:
            reference.mem_map(page.guest_address,len(page.contents))
        for enabled in (False,True):
            observations=self.executor.execute(executable_plan(
                pcs, plan, enabled=enabled, prefix=prefix, cold_entry=cold_entry),
                states,guest_pc=0x10001000,guest_instruction_size=4,pages=pages)
            for state,actual in zip(states,observations):
                for page in pages: reference.mem_write(page.guest_address,page.contents)
                reference.reg_write(arm.UC_ARM_REG_CPSR,0x10|state.nzcv<<28)
                for reg,value in zip(registers,state.core): reference.reg_write(reg,value)
                reference.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
                reference.reg_write(arm.UC_ARM_REG_FPSCR,state.fpscr)
                for q in range(16):
                    reference.reg_write(getattr(arm,f'UC_ARM_REG_Q{q}'),
                        int.from_bytes(state.vectors[q*16:q*16+16],'little'))
                reference.emu_start(0x10000000+(cold_entry if cold_entry is not None else pcs[0].rva),
                                    0x10001000+len(code), count=max_steps or len(pcs))
                self.assertEqual(reference.reg_read(arm.UC_ARM_REG_PC),0x10001000+len(code))
                self.assertEqual(actual.outcome,1)
                self.assertEqual(actual.core[:15],tuple(reference.reg_read(reg) for reg in registers))
                self.assertEqual(actual.fpscr&fpscr_mask,reference.reg_read(arm.UC_ARM_REG_FPSCR)&fpscr_mask)
                self.assertEqual(actual.nzcv,reference.reg_read(arm.UC_ARM_REG_CPSR)>>28)
                self.assertEqual(actual.vectors,b''.join(reference.reg_read(
                    getattr(arm,f'UC_ARM_REG_Q{q}')).to_bytes(16,'little') for q in range(16)))
                for address,value in actual.memory_delta:
                    self.assertEqual(reference.mem_read(address,1),bytes([value]))
                expected_delta=tuple((page.guest_address+i,value) for page in pages
                    for i,value in enumerate(reference.mem_read(page.guest_address,len(page.contents)))
                    if value!=page.contents[i])
                self.assertEqual(actual.memory_delta,expected_delta)

    def test_memory_only_promotion_is_delivered_and_preserves_full_fpscr_on_signals(self):
        pcs,plan=self.plan(['vldr s3,[r4,#4]','vstr s3,[r5,#8]']*20)
        self.assertEqual(plan.counts['promoted_memory_only_regions'],1)
        self.assertGreater(plan.counts['cached_address_instructions_saved'],0)
        self.assertFalse(any('mrs x11, fpsr' in s for b in plan.bodies for s in b))
        pages=[SrMappedPage(0x28000000,bytes(range(256))*16),
               SrMappedPage(0x28001000,bytes(4096))]
        states=[]
        for i,mode in enumerate((0,0x1000000,0x2000000,0xc00000)):
            state=deterministic_selftest_state(i)
            core=list(state.core);core[4:6]=[0x28000080,0x28001080]
            states.append(replace(state,core=tuple(core),fpscr=mode|0xa800009f))
        self.check_arm(pcs,plan,states,pages)
        for pending in (False,True):
            # A real exact scalar operation seeds incoming lazy status. Mode 2
            # must leave context flags alone; mode 3 must recover host FPSR.
            prefix=()
            if pending:
                p,r,d,_=source_sequence(['vadd.f32 s7,s7,s7'])
                prefix=lower_lazy_status(p[0],r[p[0].rva].lines,r[p[0].rva],d[p[0].rva])[0]
            fast=self.executor.execute(executable_plan(pcs,plan,prefix=prefix,interrupt_after=0),
                states,guest_pc=0x10001000,guest_instruction_size=4,pages=pages)
            cold=self.executor.execute(executable_plan(pcs,plan,prefix=prefix,enabled=False,interrupt_after=0),
                states,guest_pc=0x10001000,guest_instruction_size=4,pages=pages)
            for actual,expected in zip(fast,cold):
                # A cold chain skips interior instrumentation; its final state
                # has the same vector result, but also completed the stores.
                self.assertEqual(actual.vectors,expected.vectors)
                self.assertEqual(actual.fpscr,expected.fpscr)
                self.assertEqual(actual.nzcv,expected.nzcv)
                self.assertEqual(actual.memory_delta,())
        for offset in (1,2,3):
            state=states[0];core=list(state.core);core[5]+=offset
            state=replace(state,core=tuple(core))
            outcomes=[self.executor.execute(executable_plan(pcs,plan,enabled=enabled),[state],
                guest_pc=0x10001000,guest_instruction_size=4,pages=pages)[0] for enabled in (False,True)]
            self.assertEqual(outcomes[0],outcomes[1])
            self.assertEqual((outcomes[0].signal_number,outcomes[0].guest_pc,
                outcomes[0].fault_guest_address),(signal.SIGBUS,0x10001004,core[5]+8))

    def test_fixed_layout_reconstructs_only_written_lanes_on_interrupt_and_fault(self):
        from armport.sr_engine_ir import Lowering

        source = ['cmp r0,#0'] + ['vaddne.f32 s31,s31,s29']*8 + ['vstr s31,[r4]']
        pcs, plan = self.plan(source)
        self.assertEqual(plan.counts['promoted_homes'], 2)
        self.assertEqual(plan.counts['promoted_signal_lane_descriptors'], 1)
        self.assertEqual(plan.counts['promoted_readonly_writebacks_removed'], 1)
        _, results, _, _ = source_sequence(source)
        eager = Lowering(tuple(results[pc.rva].lines for pc in pcs), ((),)*len(pcs), {})
        states = []
        for value in (0, 1):
            state = deterministic_selftest_state(value)
            core = list(state.core)
            core[0], core[4] = value, 0x28000080
            vectors = struct.pack('<4f', 1.25, 2.5, 3.75, 4.0)*16
            states.append(replace(state, core=tuple(core), vectors=vectors, fpscr=0xa8000080))
        page = SrMappedPage(0x28000000, bytes(4096))
        self.check_arm(pcs, plan, states, [page])
        for stop in (0, 1, 8):
            old, new = [self.executor.execute(executable_plan(pcs, item, interrupt_after=stop),
                states, guest_pc=0x10001000, guest_instruction_size=4, pages=[page])
                for item in (eager, plan)]
            self.assertEqual(new, old)
        old, new = [self.executor.execute(executable_plan(pcs, item),
            states, guest_pc=0x10001000, guest_instruction_size=4) for item in (eager, plan)]
        self.assertEqual(new, old)
        for actual in new:
            self.assertEqual((actual.signal_number, actual.fault_guest_address),
                             (signal.SIGSEGV, 0x28000080))

    def test_integer_address_regions_and_sd_alias_boundaries_match_independent_arm(self):
        pcs,plan=self.plan(['ldr r0,[r4,#4]','str r0,[r5,#8]']*20)
        self.assertEqual(plan.counts['address_value_regions'],1)
        self.assertGreater(plan.counts['address_value_common_path_saved'],0)
        self.assertFalse(any('add x12, x28' in s for b in plan.bodies for s in b))
        state=deterministic_selftest_state(1)
        for address in (0x28000080,0xfffffffc):
            core=list(state.core);core[4:6]=[address,0x28001080]
            page_address=(address+4)&0xfffff000
            pages=[SrMappedPage(page_address,bytes(range(256))*16),SrMappedPage(0x28001000,bytes(4096))]
            self.check_arm(pcs,plan,[replace(state,core=tuple(core))],pages)
        pcs,plan=self.plan(['vadd.f32 s3,s3,s3']*12+['vadd.f64 d1,d1,d1']*12
                          +['vadd.f32 s3,s3,s3']*12)
        self.assertEqual(plan.counts['promoted_regions'],1)
        self.check_arm(pcs,plan,[replace(deterministic_selftest_state(i),fpscr=mode|0x80000080,
            vectors=struct.pack('<I',bits)*64) for i,(mode,bits) in enumerate(
                (m,b) for m in (0,0x1000000,0xc00000) for b in (1,0x7f812345,0x3f800001))])
        # An independently addressable second PC cannot depend on the prior
        # layout even when its register spelling aliases the same D home.
        pcs,results,decoded,_=source_sequence(['vadd.f32 s3,s3,s3','vadd.f64 d1,d1,d1'])
        near=lower_regions(pcs,[results[p.rva].lines for p in pcs],results,
            decoded=decoded,entries={pcs[1].rva},version='region-v2',fp_status_liveness=True)
        self.assertFalse(near.regions)

    def test_literal_address_reuse_reads_live_bytes_and_keeps_independent_entry(self):
        source = ['ldr r4,[pc,#-64]', 'ldrsh r5,[pc,#-64]']
        pcs, plan = self.plan(source)
        self.assertEqual(set(plan.regions), {0, 1})
        self.assertGreater(plan.counts['cached_address_instructions_saved'], 0)
        self.assertEqual(sum('x28' in line for body in plan.bodies for line in body), 1)
        state = deterministic_selftest_state(3)
        for word, halfword in ((0x12345678, -32768), (0x87654321, -1)):
            data = bytearray(4096)
            struct.pack_into('<Ih', data, 0xFC8, word, halfword)
            page = SrMappedPage(0x10000000, bytes(data))
            self.check_arm(pcs, plan, [state], [page])
            entered, = self.executor.execute(executable_plan(pcs, plan, cold_entry=pcs[1].rva),
                [state], guest_pc=0x10001004, guest_instruction_size=4, pages=[page])
            self.assertEqual(entered.core[4:6], (state.core[4], halfword & 0xFFFF_FFFF))

        pcs, results, decoded, _ = source_sequence(source)
        split = lower_regions(pcs, [results[pc.rva].lines for pc in pcs], results,
            decoded=decoded, entries={pcs[1].rva}, version='region-v2', outline_cold=True)
        self.assertFalse(split.regions)

    def test_reentrant_regions_keep_literal_loads_local(self):
        # Re-entry recipes cannot rebuild a window-relative literal base. A
        # shared literal base must not reject the guest-base plan around it.
        source = ['ldr r0,[r1]', 'ldr r2,[r1,#4]', 'ldr r3,[r1,#8]',
                  'ldr r4,[pc,#-64]', 'ldr r5,[pc,#-64]', 'ldr r6,[r1,#12]']
        pcs, plan = self.plan(source, reentrant=True)
        self.assertEqual(sorted(plan.reentry), list(range(len(pcs))))
        self.assertNotIn('address_reentry_rejections', plan.counts)
        self.assertFalse(any(f'x{reg}, x28, w{reg}, uxtw' in line for body in plan.bodies
                             for line in body for reg in range(4, 8)))

    def test_literal_address_reuse_keeps_a_cross_page_fault_after_the_first_load(self):
        pcs, plan = self.plan(['ldr r4,[pc,#-28]', 'ldr r5,[pc,#-13]'])
        self.assertEqual(set(plan.regions), {0, 1})
        data = bytearray(4096)
        struct.pack_into('<I', data, 0xFEC, 0x12345678)
        page = SrMappedPage(0x10000000, bytes(data))
        state = deterministic_selftest_state(5)
        cold, hot = [self.executor.execute(executable_plan(pcs, plan, enabled=enabled),
            [state], guest_pc=0x10001000, guest_instruction_size=4, pages=[page])[0]
            for enabled in (False, True)]
        self.assertEqual(hot, cold)
        self.assertEqual(hot.signal_number, signal.SIGSEGV)
        self.assertEqual(hot.fault_guest_address, 0x10001000)
        self.assertEqual(hot.core[4:6], (0x12345678, state.core[5]))

    def test_loop_addresses_preserve_wrap_predicates_and_independent_cold_entries(self):
        state = deterministic_selftest_state(3)
        store_page = SrMappedPage(0x28001000, bytes(4096))
        for offset, wrap_base, wrapped in ((4, 0xfffffffc, 0), (-4, 0, 0xfffffffc)):
            with self.subTest(offset=offset):
                source = address_loop_source(offset)
                pcs, plan = self.plan(source, entries={0x1000, 0x1004}, allocation_entries={0x1000})
                self.assertEqual(set(plan.regions), set(range(1, len(pcs)-1)))
                self.assertEqual(plan.counts['address_loop_pcs'], len(pcs)-2)
                self.assertGreater(plan.counts['address_loop_cycle_instructions_saved'], 0)
                self.assertEqual(plan.bodies[-2], (f'.Lsr_address_fast_{pcs[-2].rva:08x}:',
                                                  'b.gt .Lsr_address_fast_00001004'))
                self.assertIn('b.gt .Lsr_address_cold_00001004', plan.cold_bodies[len(pcs)-2])
                core = list(state.core)
                core[0], core[5], core[6], core[7] = wrap_base, store_page.guest_address, 3, 0x12345678
                wrapped_page = SrMappedPage(wrapped & ~4095, bytes(range(256))*16)
                states = [replace(state, core=tuple(core), nzcv=flags) for flags in (0, 6)]
                pages = sorted((wrapped_page, store_page), key=lambda page: page.guest_address)
                self.check_arm(pcs, plan, states, pages, max_steps=64)
                for index in plan.regions:
                    self.check_arm(pcs, plan, states, pages,
                                   max_steps=64, cold_entry=pcs[index].rva)
                # With the wrapped address unmapped, the preceding store
                # commits and the first load still faults at the wrapped address.
                hot, cold = [self.executor.execute(executable_plan(pcs, plan, enabled=enabled),
                    states[:1], guest_pc=0x10001000, guest_instruction_size=4,
                    pages=[store_page])[0] for enabled in (True, False)]
                self.assertEqual(hot, cold)
                self.assertEqual((hot.signal_number, hot.fault_guest_address), (signal.SIGSEGV, wrapped))
                self.assertEqual(hot.core[1], core[1])
                self.assertEqual(hot.memory_delta, tuple(
                    (store_page.guest_address+i, value)
                    for i, value in enumerate(struct.pack('<I', core[7]))))

    def test_loop_address_reuse_rejects_conditional_writes_and_interior_entries(self):
        source = address_loop_source()
        pcs, results, decoded, _ = source_sequence(source)
        bodies = [results[p.rva].lines for p in pcs]
        for constraint in ({'allocation_entries': {pcs[2].rva}}, {'patchable_pcs': {2}}):
            options = dict(entries={0x1000, 0x1004}, allocation_entries={0x1000})
            plan = lower_regions(pcs, bodies, results, decoded=decoded, outline_cold=True,
                                 **(options | constraint))
            self.assertFalse(plan.counts.get('address_loop_regions'))
        source.insert(-3, 'addeq r0,r0,#4')
        _, plan = self.plan(source, entries={0x1000, 0x1004}, allocation_entries={0x1000})
        self.assertFalse(plan.counts.get('address_loop_regions'))

    def test_loop_addresses_keep_alignment_fault_at_the_vfp_member(self):
        store = 'strb r7,[r0,#4]'
        pcs, plan = self.plan(['1: '+store, *([store]*5), 'vldreq s1,[r0,#4]', *([store]*6),
                              'subs r6,r6,#1', 'bgt 1b', 'nop'])
        self.assertEqual(plan.counts['address_loop_pcs'], len(pcs)-1)
        page = SrMappedPage(0x28001000, bytes(4096))
        state = deterministic_selftest_state(3)
        core = list(state.core)
        core[0], core[6], core[7] = page.guest_address+1, 3, 0x7f
        state = replace(state, core=tuple(core), nzcv=6)
        cold, hot = [self.executor.execute(executable_plan(pcs, plan, enabled=enabled),
            [state], guest_pc=0x10001000, guest_instruction_size=4, pages=[page])[0]
            for enabled in (False, True)]
        self.assertEqual(hot, cold)
        self.assertEqual((hot.signal_number, hot.guest_pc, hot.fault_guest_address),
                         (signal.SIGBUS, 0x10000000+pcs[6].rva, core[0]+4))
        self.assertEqual(hot.memory_delta, ((core[0]+4, core[7]),))

    def test_loop_address_budget_counts_the_retained_scalar_path(self):
        source = ['1: ldr r1,[r0,#4]', 'str r4,[r0,#4]', 'ldr r2,[r0,#4]',
                  'streq r3,[r0,#4]', 'subs r6,r6,#1', 'bgt 1b', 'nop']
        pcs, results, decoded, _ = source_sequence(source)
        bodies = [results[p.rva].lines for p in pcs]
        options = dict(decoded=decoded, outline_cold=True)
        plan = lower_regions(pcs, bodies, results, **options)
        baseline = lower_regions(pcs, bodies, results, loop_addresses=False, **options)
        self.assertEqual(plan.counts['address_loop_size_rejections'], 1)
        self.assertEqual((plan.bodies, plan.cold_bodies, plan.regions),
                         (baseline.bodies, baseline.cold_bodies, baseline.regions))
        pcs, plan = self.plan(address_loop_source(), entries={0x1000, 0x1004}, allocation_entries={0x1000})
        self.assertEqual(plan.counts['address_loop_pcs'], len(pcs)-2)

    def test_cold_address_and_lane_cleanup_keeps_independent_entries(self):
        state = deterministic_selftest_state(5)
        page = SrMappedPage(0x28000000, bytes(range(256))*16)
        core = list(state.core)
        core[4], core[5] = page.guest_address+64, page.guest_address+128
        state = replace(state, core=tuple(core))
        fixtures = (
            (['ldr r0,[r4]', 'ldr r1,[r4]', 'str r1,[r4]', 'nop'],
             0, 'ldr w4, [x28, w8, uxtw]'),
            (['vldr s1,[r4]', 'vmov s2,s1', 'vmov s3,s2', 'vstr s3,[r5]', 'nop'],
             1, 'mov v0.s[2], v0.s[1]'),
        )
        for source, index, line in fixtures:
            with self.subTest(line=line):
                pcs, plan = self.plan(source)
                self.assertGreater(plan.counts['cold_local_instructions_saved'], 0)
                self.assertIn(line, plan.cold_bodies[index])
                self.check_arm(pcs, plan, [state], [page], cold_entry=pcs[index].rva)
        # A local alignment trap must still receive the effective x12 address.
        pcs, plan = self.plan(fixtures[1][0])
        core[4] += 1
        fault = self.executor.execute(executable_plan(pcs, plan, cold_entry=pcs[0].rva),
            [replace(state, core=tuple(core))], guest_pc=0x10001000, guest_instruction_size=4,
            pages=[page])[0]
        self.assertEqual((fault.signal_number, fault.guest_pc, fault.fault_guest_address),
                         (signal.SIGBUS, 0x10001000, core[4]))

    def test_aligned_neon_copy_and_fill_loops_preserve_overlap_and_state(self):
        from armport.sr_engine_outline import size_bound
        from armport.sr_instruction_optimizer import optimize_instruction

        page = SrMappedPage(0x28000000, bytes(range(251))*16 + bytes(80))
        state = deterministic_selftest_state(3)
        for copy in (False, True):
            transfers = ['vld1.8 {d1-d4},[r0:128]!'] if copy else []
            transfers.append('vst1.8 {d1-d4},[r1:128]!')
            source = ['1: '+transfers[0], *transfers[1:], 'subs r2,r2,#1', 'bne 1b', 'nop']
            pcs, plan = self.plan(source)
            self.assertTrue(any(line.startswith('stp d') for body in plan.bodies for line in body))
            self.assertEqual(any(line.startswith('ldp d') for body in plan.bodies for line in body), copy)
            _, results, _, _ = source_sequence(source)
            for i, pc in enumerate(pcs[:len(transfers)]):
                scalar = optimize_instruction(results[pc.rva].lines)[0]
                self.assertLess(size_bound(plan.bodies[i]), size_bound(scalar))
                self.assertNotIn(i, plan.regions)
            states = [replace(state, core=(page.guest_address+64, page.guest_address+64+delta,
                                           3, *state.core[3:])) for delta in (-16, 0, 16, 512)]
            self.check_arm(pcs, plan, states, [page], max_steps=64)
            _, near = self.plan([line.replace(':128', ':64') for line in source])
            self.assertFalse(any(line.startswith(('ldp d', 'stp d'))
                                 for body in near.bodies for line in body))

    def test_aligned_neon_pair_keeps_first_and_second_page_faults(self):
        page = SrMappedPage(0x28000000, bytes(range(256))*16)
        initial = deterministic_selftest_state(5)
        for mnemonic in ('vld1', 'vst1'):
            source = [f'{mnemonic}.32 {{d7-d10}},[r0:128]!']
            pcs, plan = self.plan(source)
            _, results, _, _ = source_sequence(source)
            bodies = (results[pcs[0].rva].lines, plan.bodies[0])
            self.assertTrue(any(line.startswith(('ldp d', 'stp d')) for line in bodies[1]))
            for offset, expected_signal, fault_address in (
                    (4097, signal.SIGBUS, page.guest_address+4097),
                    (4096, signal.SIGSEGV, page.guest_address+4096),
                    (4080, signal.SIGSEGV, page.guest_address+4096)):
                with self.subTest(mnemonic=mnemonic, offset=offset):
                    state = replace(initial, core=(page.guest_address+offset, *initial.core[1:]))
                    original, widened = [
                        self.executor.execute(assemble_template(TemplateResult(lines=body)),
                            [state], guest_pc=0x10001000, guest_instruction_size=4, pages=[page])[0]
                        for body in bodies]
                    self.assertEqual(original, widened)
                    self.assertEqual((widened.signal_number, widened.guest_pc, widened.fault_guest_address),
                                     (expected_signal, 0x10001000, fault_address))

    def test_mixed_sd_and_multi_transfer_continuity_keeps_siblings_signals_and_faults(self):
        from armport.sr_engine_ir import Lowering
        sources=(['vldr s2,[r4]','vadd.f64 d1,d1,d1','vadd.f32 s3,s3,s2','vstr d1,[r5]']*8,
                 ['vldmia r4!,{s2,s3}','vadd.f64 d1,d1,d1','vstmia r5!,{d1}']*12)
        for source in sources:
            pcs,results,decoded,_=source_sequence(source)
            plan=lower_regions(pcs,[results[p.rva].lines for p in pcs],results,
                decoded=decoded,version='region-v2',fp_status_liveness=True,outline_cold=True)
            self.assertEqual(plan.counts['promoted_regions'],1)
            state=deterministic_selftest_state(2)
            core=list(state.core);core[4:6]=[0x28000080,0x28001080]
            state=replace(state,core=tuple(core),fpscr=0xa800009f)
            pages=[SrMappedPage(0x28000000,struct.pack('<d',1.25)*512),
                   SrMappedPage(0x28001000,bytes(4096))]
            self.check_arm(pcs,plan,[state],pages)
            eager=Lowering(tuple(results[p.rva].lines for p in pcs),tuple(() for _ in pcs),{})
            for stop in (0,1,2,3):
                old,new=[self.executor.execute(executable_plan(pcs,p,interrupt_after=stop),
                    [state],guest_pc=0x10001000,guest_instruction_size=4,pages=pages)
                    for p in (eager,plan)]
                self.assertEqual(old,new)
            # A fault on the second scalar transfer must retain the first
            # destination and every completed writeback, as the cold body does.
            core[4]=0x28000ffc
            fault=replace(state,core=tuple(core))
            old,new=[self.executor.execute(executable_plan(pcs,p),[fault],
                guest_pc=0x10001000,guest_instruction_size=4,pages=pages[:1])
                for p in (eager,plan)]
            self.assertEqual(old,new)
        # Unknown wider vector operations end the cache; they never reinterpret
        # a fixed D descriptor as Q storage across independently observable PCs.
        _,near=self.plan(['vadd.f32 s3,s3,s3']*12+['vorr q0,q1,q2']+
                         ['vadd.f64 d1,d1,d1']*12)
        self.assertNotIn(12,near.regions)
        self.assertNotEqual(near.regions[0]['entry_rva'],near.regions[13]['entry_rva'])

    def test_constant_reuse_has_real_savings_and_rejects_pressure(self):
        from armport.sr_engine_values import hoist_region_constants
        for width,shift in (('w',16),('x',48)):
            bodies={i:(f'movz {width}8, #4660',f'movk {width}8, #22136, lsl #{shift}',
                       f'eor {width}11, {width}11, {width}8','mov w0, w11') for i in range(20)}
            after,setup,saved=hoist_region_constants(bodies)
            self.assertEqual(saved,38)
            self.assertEqual(len(setup),2)
            for lines in after.values(): self.assertEqual(len(lines),2)
            codes=[assemble_template(TemplateResult(lines=('mov w11, w1',*lines))) for lines in (
                [s for b in bodies.values() for s in b],
                [*setup,*(s for b in after.values() for s in b)])]
            states=[deterministic_selftest_state(i) for i in range(4)]
            self.assertEqual(*[self.executor.execute(code,states,guest_pc=0x10001000,
                guest_instruction_size=4) for code in codes])
            pressured={**bodies,-1:tuple(f'mov w0, w{i}' for i in range(4,8))}
            self.assertEqual(hoist_region_constants(pressured),(pressured,(),0))
        # A real ARM immediate becomes a one-word logical constant. Reusing
        # its home must eliminate materialization rather than replace it by MOV.
        pcs,plan=self.plan(['add r0,r1,#0x80000001','eor r2,r3,#0x80000001']*12)
        self.assertGreater(plan.counts['hoisted_constant_instructions_saved'],0)
        self.check_arm(pcs,plan,[replace(deterministic_selftest_state(i),nzcv=i)
                                for i in range(16)])

    def test_regional_live_scratch_survives_local_load_and_store_folding(self):
        for kind,width in (('s','32'),('d','64')):
            pcs,plan=self.plan([f'vldr {kind}0,[r4]']+
                [f'vadd.f{width} {kind}7,{kind}7,{kind}7']*12+
                [f'vadd.f{width} {kind}1,{kind}0,{kind}7',f'vstr {kind}1,[r5]'])
            self.assertGreater(plan.counts['promoted_regions'],0)
            state=deterministic_selftest_state(3)
            core=list(state.core);core[4:6]=[0x28000000,0x28001000]
            pages=[SrMappedPage(0x28000000,struct.pack('<d',1.25)*512),
                   SrMappedPage(0x28001000,bytes(4096))]
            self.check_arm(pcs,plan,[replace(state,core=tuple(core),fpscr=0x80000080)],pages)
        # Independent-PC code may still use the single-instruction fold;
        # a declared cross-PC live temporary must keep its defining load.
        from armport.sr_instruction_optimizer import optimize_instruction
        lines=('ldr s21, [x12]','mov v0.s[0], v21.s[0]')
        self.assertEqual(optimize_instruction(lines)[0],('ld1 {v0.s}[0], [x12]',))
        self.assertEqual(optimize_instruction(lines,live_out={53})[0],lines)

    def test_cached_address_does_not_remove_a_stored_address_value(self):
        from armport.sr_engine_addresses import cache_region_addresses
        pcs=[SimpleNamespace(rva=0x1000+4*i) for i in range(12)]
        results={p.rva:SimpleNamespace(writes=frozenset()) for p in pcs}
        bodies={i:('add x12, x28, w0, uxtw',f'str {kind}12, [x12]')
                for i,kind in enumerate(['w','x']*6)}
        after,setup,saved=cache_region_addresses(bodies,results,pcs,'.Lcold')
        # x12 is both the effective address and the stored data. Its definition
        # cannot disappear merely because there is one textual consumer line.
        # Caching would save nothing once these definitions are retained.
        self.assertEqual((after,setup,saved),(bodies,(),0))

    def test_broader_memory_offsets_and_constant_scratch_preserve_exact_outputs(self):
        for op in ('ldrb','ldrsb','ldrh','ldrsh','ldr'):
            pcs,plan=self.plan([f'{op} r0,[r4,#4]','str r0,[r5,#8]']*12)
            self.assertGreater(plan.counts.get('cached_address_instructions_saved',0),0)
            state=deterministic_selftest_state(3)
            core=list(state.core);core[4:6]=[0x28000080,0x28001080]
            pages=[SrMappedPage(0x28000000,bytes(range(256))*16),SrMappedPage(0x28001000,bytes(4096))]
            self.check_arm(pcs,plan,[replace(state,core=tuple(core))],pages)
        from armport.sr_engine_values import hoist_region_constants
        for kind in ('w','x'):
            for op,value in (('mov',-1),('movn',0),('movz',4660)):
                bodies={i:('mov w8, w1', f'{op} {kind}11, #{value}',f'eor {kind}12, {kind}8, {kind}11',
                           'mov w0, w12') for i in range(12)}
                after,setup,saved=hoist_region_constants(bodies)
                self.assertGreater(saved,0)
                states=[deterministic_selftest_state(i) for i in range(4)]
                codes=[assemble_template(TemplateResult(lines=tuple(lines))) for lines in (
                    [s for b in bodies.values() for s in b],
                    [*setup,*(s for b in after.values() for s in b)])]
                self.assertEqual(*[self.executor.execute(code,states,guest_pc=0x10001000,
                    guest_instruction_size=4) for code in codes])

    def test_future_use_eviction_retains_near_values_and_preserves_alias_boundaries(self):
        from armport.sr_engine_lanes import future_home_uses, rewrite_scalar_region
        a,b,c = (0,'s',1),(1,'s',2),(2,'s',3)
        # Two cached values, one new extract. The old first-victim policy
        # evicts A, although A is used next and B is dead.
        fragments=[(0,('mov s16, v2.s[3]','str s16, [x12]'),
                    [('extract',16,(),c),('scalar',None,(16,),None)]),
                   (1,('mov s16, v0.s[1]','str s16, [x12]'),
                    [('extract',16,(),a),('scalar',None,(16,),None)])]
        uses=future_home_uses(fragments)
        cache={a:24,b:25}
        self.assertIsNotNone(rewrite_scalar_region(fragments[0][1],cache,(24,25),future_uses=uses[0]))
        self.assertEqual(cache[a],24)
        rewritten,saved=rewrite_scalar_region(fragments[1][1],cache,(24,25),future_uses=uses[1])
        self.assertEqual((rewritten,saved),(('str s24, [x12]',),1))
        # A write to D0 invalidates the old S1 value before a later S1 read.
        near=[fragments[0],(1,(),[('insert',None,(16,),(0,'d',0))]),
              (2,fragments[1][1],fragments[1][2])]
        self.assertNotIn(a,future_home_uses(near)[0])
        source=[f'vldr s{i},[r4,#{4*i}]' for i in range(24)]
        source += [f'vadd.f32 s{i},s{i},s{(i+23)%24}' for i in range(24)]*2
        source += [f'vstr s{i},[r5,#{4*i}]' for i in range(24)]
        pcs,plan=self.plan(source)
        self.assertGreater(plan.counts.get('promoted_regions',0),0)
        state=deterministic_selftest_state(6)
        core=list(state.core);core[4:6]=[0x28000000,0x28001000]
        pages=[SrMappedPage(0x28000000,struct.pack('<f',1.25)*1024),
               SrMappedPage(0x28001000,bytes(4096))]
        self.check_arm(pcs,plan,[replace(state,core=tuple(core),fpscr=0xa800009f)],pages)

    def test_address_reuse_rejects_modified_bases_and_preserves_mixed_width_wrapping(self):
        sources=(['ldr r0,[r4,#4]!','strh r0,[r5,#2]']*12,
                 ['ldrsb r0,[r4,#-1]','ldrh r1,[r4,#2]','strb r0,[r5,#3]',
                  'strh r1,[r5,#4]','add r4,r4,#4']*8)
        state=deterministic_selftest_state(7)
        core=list(state.core);core[4:6]=[0x28000080,0x28001080]
        pages=[SrMappedPage(0x28000000,bytes(range(256))*16),SrMappedPage(0x28001000,bytes(4096))]
        for source in sources:
            pcs,plan=self.plan(source)
            self.check_arm(pcs,plan,[replace(state,core=tuple(core))],pages)
        for base,offset in ((0xfffffffb,4),(0xfffffffc,4),(2,-4)):
            pcs,plan=self.plan([f'ldrb r0,[r4,#{offset}]','strb r0,[r5,#7]']*12)
            if offset > 0:
                self.assertTrue(any(line.startswith('tbnz x11, #32,')
                                    for body in plan.bodies for line in body))
            core[4]=base
            address=(base+offset)&0xffffffff
            wrapped=[SrMappedPage(address&~4095,bytes(range(256))*16),pages[1]]
            self.check_arm(pcs,plan,[replace(state,core=tuple(core))],wrapped)
        # An unfamiliar address observer must keep its exact producer.
        from armport.sr_engine_addresses import cache_region_addresses
        fake=[SimpleNamespace(rva=0x1000+4*i) for i in range(12)]
        results={p.rva:SimpleNamespace(writes=frozenset()) for p in fake}
        bodies={i:('add x12, x28, w0, uxtw','eor x11, x12, x1') for i in range(12)}
        self.assertEqual(cache_region_addresses(bodies,results,fake,'.Lcold'),(bodies,(),0))

    def test_constant_reuse_keeps_width_and_live_consumers_separate(self):
        from armport.sr_engine_values import hoist_region_constants
        bodies={i:('mov w13, w1',f'movz {kind}8, #65535',f'movk {kind}8, #65535, lsl #16',
                   f'eor {kind}11, {kind}8, {kind}13','mov w0, w11')
                for i,kind in enumerate(['w','x']*8)}
        after,setup,saved=hoist_region_constants(bodies)
        self.assertGreater(saved,0)
        states=[deterministic_selftest_state(i) for i in range(5)]
        def run(lines):
            return self.executor.execute(assemble_template(TemplateResult(lines=tuple(lines))),
                states,guest_pc=0x10001000,guest_instruction_size=4)
        self.assertEqual(run([s for b in bodies.values() for s in b]),
                         run([*setup,*(s for b in after.values() for s in b)]))
        # One-word constants cannot be forwarded when a later consumer still
        # needs the old register or reads its other width.
        for tail in (('eor w11, w8, w1','add w0, w8, w11'),
                     ('eor x11, x8, x1','mov w0, w11')):
            near={i:('mov w8, #255',*tail) for i in range(12)}
            self.assertEqual(hoist_region_constants(near),(near,(),0))


class OutlineDelivery(unittest.TestCase):
    def emitted_fixture(self,source,root,**options):
        from armport.sr_assembly import _attach_host_ranges
        from armport.sr_emitter import FunctionEmitter
        from armport.sr_program import EmitLibrary, _Function, _Pc, _Resolver
        from armport.sr_contract import get_sr_contract
        pcs,results,decoded,_=source_sequence(source)
        function=_Function(0,'fixture','fixture',0x1000,'arm',
            [_Pc(p.rva,p.isa,p.size,p.encoding,None,'owned_packet') for p in pcs],
            [(0x1000,'arm','primary_function_entry')])
        library=EmitLibrary('fixture',Path('/unused'),Path('/unused'),Path('/unused'),0x10000000)
        resolver=_Resolver(library,[function],{},{});resolver.build()
        census={(p.isa,p.encoding.hex(),None):dict(instance_key=dict(isa=p.isa,
            encoding=p.encoding.hex(),it_cond=None),form_key=dict(base_mnemonic=decoded[p.rva].mnemonic))
            for p in pcs}
        emitted=FunctionEmitter(resolver,function,census,product_registry(),get_sr_contract(),
            engine_lowering_version='region-v2',fp_status_liveness=True,**options).emit()
        (root/'source.s').write_text(emitted.text)
        subprocess.run(['aarch64-linux-gnu-as','-o',str(root/(emitted.symbol+'.o')),str(root/'source.s')],
                       check=True,capture_output=True)
        for row in emitted.records:row['symbol']=emitted.symbol
        _attach_host_ranges(root,emitted.records)
        return emitted

    def test_emitted_fold_shortens_without_changing_identity_or_live_literal(self):
        from armport.sr_emitter import template_identity_hash
        from armport.sr_image_constants import Fold, fold_lines

        value = 0x00ff00ff
        source = ['vldr s3,[pc,#128]', 'ldr r4,[pc,#128]', 'nop']
        with tempfile.TemporaryDirectory() as directory:
            emitted = self.emitted_fixture(source, Path(directory),
                guest_facts={'image_words': SimpleNamespace(read=lambda *_: value)})
        fp, integer = emitted.records[:2]
        self.assertIn('orr w11, wzr, #16711935', emitted.text)
        self.assertEqual(fp['folded_words'], [0x10001088])
        # Opt-in image words fold integer and FP literals alike. The mod patch
        # layer rejects edits to every recorded word.
        self.assertEqual(integer['folded_words'], [0x1000108c])
        # Product image constants fold only the address and load live bytes.
        with tempfile.TemporaryDirectory() as directory:
            live = self.emitted_fixture(source, Path(directory),
                guest_facts={'patch_safe_image_constants': True})
        self.assertFalse(any('folded_words' in row for row in live.records))
        self.assertIn('ldr', live.text.split('.Lg_00001004:\n')[1].split('.Lge_00001004:')[0])
        fold = Fold('s', 3, value, (0x10001088,), 0)
        canonical = TemplateResult(lines=fold_lines(fold), writes=frozenset({'s3'}))
        self.assertTrue(fp['template_hash'] == template_identity_hash(canonical, fp['guest_pc']))

    def test_atomic_and_erased_move_maps_survive_coverage_and_symbolization(self):
        from armport.sr_b3 import load_target_map_index
        from armport.sr_coverage_fn import instrument_coverage_source,link_coverage_image
        from armport.sr_target_fn import SrProductFunctionImage
        from armport.sr_engine_observation import observation_records
        from armport.sr_symbolizer import build_function_table,symbolize_pc,SR_SYMBOLIZER_SCHEMA_VERSION
        sources=([f'vadd.f32 s{i},s{i},s{i+4}' for i in range(4)]+['nop'],
                 ['vadd.f32 s3,s3,s3']*6+['vmov s3,s3']+['vadd.f32 s3,s3,s3']*6)
        for source in sources:
            with tempfile.TemporaryDirectory() as directory:
                root=Path(directory);emitted=self.emitted_fixture(source,root)
                rows=emitted.records
                if 'vmov s3,s3' in source:
                    self.assertEqual(emitted.engine_counts['hot_placeholder_nops'],1)
                else:
                    self.assertIn('observation_offset',rows[0]['engine_region'])
                for row in rows:row['function_entry']=0x10001000
                artifact=dict(schema_version=SR_SYMBOLIZER_SCHEMA_VERSION,build_id='delivery',
                    libraries=[dict(library='fixture',functions=build_function_table(rows),instructions=rows)])
                for row in rows:
                    for span in observation_records(row):
                        for pc in range(span['host_start'],span['host_end']):
                            self.assertEqual(symbolize_pc(artifact,library='fixture',pc=pc)['guest_pc'],span['guest_pc'])
                with gzip.open(root/'sr-map.jsonl.gz','wt') as stream:
                    for row in rows:stream.write(json.dumps(row)+'\n')
                original=load_target_map_index(root)
                instrumented,_=instrument_coverage_source(emitted.text,rows,entry_rvas=[0x1000])
                (root/'coverage.s').write_text(instrumented)
                subprocess.run(['aarch64-linux-gnu-as','-o',str(root/'coverage.o'),str(root/'coverage.s')],
                               check=True,capture_output=True)
                self.assertEqual(link_coverage_image([root/'coverage.o'],root/'coverage.so'),())
                image=SrProductFunctionImage.__new__(SrProductFunctionImage)
                image._image_path,image._instrumented,image._instruction_ranges=root/'coverage.so',True,None
                ranges=image.instruction_ranges(root,original)[emitted.symbol]
                self.assertEqual(len(ranges),sum(len(observation_records(row)) for row in rows))
                self.assertFalse(any(a[1]>b[0] for a,b in zip(ranges,ranges[1:])))

    def test_unknown_directives_and_distant_guards_retain_interleaved_layout(self):
        from armport.sr_engine_ir import Lowering
        pcs=[SimpleNamespace(rva=0x1000,size=4)]
        for padding in ('.space 16','.word '+','.join(['0']*(1<<18))):
            body=('nop',padding,'sr_region_cold_00001000:','nop')
            plan=Lowering((body,),((),),{},
                {0:dict(entry_rva=0x1000,last_rva=0x1000,cold_symbol='sr_region_cold_00001000')})
            actual=outline_cold_fragments(pcs,plan)
            self.assertEqual(actual.bodies,plan.bodies)
            self.assertEqual(actual.cold_bodies,{})
            self.assertEqual(actual.counts['outline_distance_rejections'],1)

    def test_hot_fallthrough_and_retained_cold_entries_execute_exactly(self):
        pcs, results, decoded, _ = source_sequence(['vadd.f32 s3,s3,s3']*12+['nop'])
        original = lower_regions(pcs,[results[p.rva].lines for p in pcs],results,
            decoded=decoded,version='region-v2',fp_status_liveness=True)
        outlined = outline_cold_fragments(pcs,original)
        self.assertEqual(outlined.counts['hot_routing_branches_removed'],13)
        self.assertEqual(len(outlined.cold_bodies),13)
        self.assertFalse(any(s.startswith('b .Lsr_promoted_') for body in outlined.bodies for s in body))
        states = [replace(deterministic_selftest_state(i),fpscr=mode|0x60000080,
            vectors=struct.pack('<I',value)*64) for i,(mode,value) in enumerate(
                (m,v) for m in (0,0x1000000,0x2000000,0xc00000)
                for v in (1,0x7f7fffff,0x7f812345,0x3f800001))]
        with tempfile.TemporaryDirectory() as directory:
            executor=NativeTargetExecutor(build_native_executor(Path(directory)/'exec.so'))
            expected=executor.execute(executable_plan(pcs,original),states,
                guest_pc=0x10001000,guest_instruction_size=4)
            for enabled in (False,True):
                actual=executor.execute(executable_plan(pcs,outlined,enabled=enabled),states,
                    guest_pc=0x10001000,guest_instruction_size=4)
                self.assertEqual([(o.outcome,o.fpscr,o.nzcv,o.vectors) for o in actual],
                                 [(o.outcome,o.fpscr,o.nzcv,o.vectors) for o in expected])
            for index in (1,5,11):
                expected=executor.execute(executable_plan(pcs,original,cold_entry=pcs[index].rva),
                    states,guest_pc=0x10001000,guest_instruction_size=4)
                actual=executor.execute(executable_plan(pcs,outlined,cold_entry=pcs[index].rva),
                    states,guest_pc=0x10001000,guest_instruction_size=4)
                self.assertEqual([(o.outcome,o.fpscr,o.vectors) for o in actual],
                                 [(o.outcome,o.fpscr,o.vectors) for o in expected])

    def test_cold_fallthrough_requires_adjacent_member_and_a_patch_word(self):
        from armport.sr_engine_ir import Lowering
        pcs = [SimpleNamespace(rva=rva, size=4) for rva in (0x1000, 0x1004)]
        target = '.Lsr_address_cold_00001004'
        first = ('nop', 'b .Lge_00001000', 'sr_region_cold_00001000:',
                 '.Lsr_address_cold_00001000:')
        following = ('nop', 'b .Lge_00001004', 'sr_region_cold_00001004:', target+':', 'nop')
        regions = {i: dict(entry_rva=0x1000, last_rva=0x1004, cold_symbol=f'sr_region_cold_{pc.rva:08x}')
                   for i, pc in enumerate(pcs)}
        for reason in ('adjacent', 'no patch word', 'padding', 'other region', 'guest gap'):
            with self.subTest(reason=reason):
                current = first if reason == 'no patch word' else (*first, 'nop')
                next_body = (*following[:3], '.p2align 2', *following[3:]) if reason == 'padding' else following
                metadata = dict(regions)
                if reason == 'other region':
                    metadata[0] = dict(regions[0], last_rva=0x1000)
                    metadata[1] = dict(regions[1], entry_rva=0x1004)
                source_pcs = [pcs[0], SimpleNamespace(rva=0x1008, size=4)] if reason == 'guest gap' else pcs
                plan = Lowering(((*current, f'b {target}'), next_body), ((), ()), {}, metadata)
                outlined = outline_cold_fragments(source_pcs, plan)
                self.assertEqual(outlined.counts['cold_routing_branches_removed'], int(reason == 'adjacent'))
                self.assertEqual(f'b {target}' in outlined.cold_bodies[0], reason != 'adjacent')
                # The emitter rejects a falling body without its next cold entry.
                self.assertEqual(cold_falls_through(outlined.cold_bodies[0]), reason == 'adjacent')
        for body, falls in ((('nop', 'sr_region_cold_end_00001000:'), True),
                            (('nop', 'b .Lge_00001000', 'sr_region_cold_end_00001000:'), False),
                            (('brk #0x1', '.word 0x10001000', 'sr_region_cold_end_00001000:'), False),
                            (('b.eq .Lge_00001000', 'sr_region_cold_end_00001000:'), True)):
            self.assertEqual(cold_falls_through(body), falls)

    def test_production_emitter_binds_nonlocal_cold_signal_and_mod_maps(self):
        emitted = self.check_production_maps(['vadd.f32 s3,s3,s3']*12+['nop'])
        self.assertGreater(emitted.engine_counts['lane_descriptor_instructions_saved'], 0)

    def test_cold_owner_is_the_outermost_linked_body(self):
        from tools.sr_mod_patch_binding_audit import outer_function_owner
        owner_at = outer_function_owner(((0x100, 0x200), (0x110, 0x120), (0x200, 0x240)))
        self.assertEqual(owner_at(0x118), (0x100, 0x200))
        self.assertEqual(owner_at(0x180), (0x100, 0x200))  # after the nested entry ends
        self.assertEqual(owner_at(0x200), (0x200, 0x240))
        self.assertIsNone(owner_at(0x240))
        with self.assertRaisesRegex(ValueError, 'OVERLAPPING_LINKED_FUNCTIONS'):
            outer_function_owner(((0x100, 0x200), (0x180, 0x220)))

    def test_write_through_production_maps_keep_native_patch_transactions(self):
        source = []
        for i in range(7):
            source += [f'vldr s{4*i+1},[r4,#{4*i}]', *([f'vmov s30,s{4*i+1}']*3)]
        self.check_production_maps(source+['vstr s30,[r5]'], write_through=True)

    def test_unobserved_status_production_maps_retain_contract_and_cold_entries(self):
        self.check_production_maps(['vadd.f32 s3,s3,s3']*5+['nop'],
                                   unobserved=True, write_through=True)

    def test_address_lifetimes_keep_production_patch_transactions(self):
        source=['mov r1,r4']+[f'ldr r0,[r1,#{off}]' for off in range(0,128,4)]
        source+=['mov r1,r5']+[f'ldr r0,[r1,#{off}]' for off in range(0,128,4)]
        self.check_production_maps(source,address_lifetimes=True)

    def test_literal_address_regions_keep_production_patch_transactions(self):
        self.check_production_maps(
            ['ldr r0,[pc,#48]', 'ldr r1,[pc,#48]', 'ldrsh r2,[pc,#48]'], patch_safe_constants=True)

    def test_loop_addresses_keep_production_patch_transactions_and_coverage(self):
        self.check_production_maps(address_loop_source(), loop_addresses=True)

    def check_production_maps(self, source, *, write_through=False, unobserved=False,
                              address_lifetimes=False, patch_safe_constants=False, loop_addresses=False):
        from armport.sr_assembly import _attach_host_ranges
        from armport.sr_emitter import FunctionEmitter
        from armport.sr_program import EmitLibrary, _Function, _Pc, _Resolver
        from armport.sr_contract import get_sr_contract
        from armport.sr_engine_observation import observation_records
        from tools.sr_mod_code_map import build_rows
        from armport.sr_engine_lowering import lowering_contract
        pcs, results, decoded, _ = source_sequence(source)
        function=_Function(0,'fixture','fixture',0x1000,'arm',
            [_Pc(p.rva,p.isa,p.size,p.encoding,None,'owned_packet') for p in pcs],
            [(0x1000,'arm','primary_function_entry')])
        library=EmitLibrary('fixture',Path('/unused'),Path('/unused'),Path('/unused'),0x10000000)
        resolver=_Resolver(library,[function],{},{}); resolver.build()
        census={(p.isa,p.encoding.hex(),None):dict(instance_key=dict(isa=p.isa,
            encoding=p.encoding.hex(),it_cond=None),form_key=dict(base_mnemonic=decoded[p.rva].mnemonic))
            for p in pcs}
        emitted=FunctionEmitter(resolver,function,census,product_registry(),get_sr_contract(),
            engine_lowering_version='region-v2',fp_status_liveness=True,
            fp_status_unobserved=unobserved,
            guest_facts={'patch_safe_image_constants': True} if patch_safe_constants else None).emit()
        if patch_safe_constants:
            self.assertFalse(any('folded_words' in row for row in emitted.records))
            self.assertGreater(emitted.engine_counts['cached_address_instructions_saved'], 0)
        if unobserved:
            self.assertNotIn('mrs x11, fpsr', emitted.text)
            self.assertTrue(all(r.get('fp_status_liveness') == 'unobserved-status'
                for r in emitted.records if r['instruction'] == 'vadd'))
        if address_lifetimes:
            self.assertGreater(emitted.engine_counts.get('address_lifetime_partitions',0),0)
            self.assertGreater(emitted.engine_counts['hot_routing_branches_removed'],len(pcs)//2)
        elif loop_addresses:
            self.assertEqual(emitted.engine_counts['address_loop_pcs'], len(pcs)-2)
            self.assertEqual(emitted.engine_counts['hot_routing_branches_removed'], len(pcs)-2)
            self.assertEqual(emitted.engine_counts['cold_routing_branches_removed'], len(pcs)-3)
        else:
            self.assertEqual(emitted.engine_counts['hot_routing_branches_removed'], len(pcs))
        if write_through:
            self.assertGreater(emitted.engine_counts.get('write_through_regions', 0), 0)
            if not unobserved:
                self.assertGreater(emitted.engine_counts.get('cold_local_instructions_saved', 0), 0)
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            (root/'source.s').write_text(emitted.text)
            obj=root/(emitted.symbol+'.o')
            subprocess.run(['aarch64-linux-gnu-as','-o',str(obj),str(root/'source.s')],
                           check=True,capture_output=True)
            for r in emitted.records: r['symbol']=emitted.symbol
            _attach_host_ranges(root,emitted.records)
            with obj.open('rb') as stream:
                emitted_code=ELFFile(stream).get_section_by_name('.text').data()
            if loop_addresses:
                from armport.sr_coverage_fn import instrument_coverage_source
                instrumented, blocks = instrument_coverage_source(
                    emitted.text, [dict(row, function='fixture') for row in emitted.records])
                self.assertEqual([block.rva for block in blocks], [0x1000, 0x1004, pcs[-1].rva])
                for path in ('fast', 'cold'):
                    self.assertIn(f'.Lsr_address_{path}_00001004:\nstp x11, x13, [sp, #-32]!',
                                  instrumented)
                (root/'coverage.s').write_text(instrumented)
                subprocess.run(['aarch64-linux-gnu-as','-o',str(root/'coverage.o'),
                                str(root/'coverage.s')], check=True, capture_output=True)
        spans=[]
        for row in emitted.records:
            spans.extend(observation_records(row))
            if 'engine_region' in row:
                self.assertGreaterEqual(row['engine_region']['cold_offset'],row['host_end']-row['host_start'])
        spans.sort(key=lambda r:r['host_start'])
        self.assertFalse(any(a['host_end']>b['host_start'] for a,b in zip(spans,spans[1:])))
        if loop_addresses:
            from armport.sr_engine_observation import cold_extent
            cold_ranges = [cold_extent(row) for row in emitted.records if 'engine_region' in row]
            self.assertTrue(all(start < end for start, end in cold_ranges))
            self.assertTrue(all(left[1] == right[0] for left, right in zip(cold_ranges, cold_ranges[1:])))
        summary=dict(version='region-v2',contract=lowering_contract('region-v2'),
            changed_pc_copies=sum(bool(r.get('engine_lowering')) for r in emitted.records))
        blob,_=build_rows(emitted.records,engine_lowering=summary,scoped_regions=True)
        self.assertEqual(struct.unpack_from('<I',blob,4)[0],5)
        # Join the real emitter, packed map, native binder and transactional
        # planner. The previous tests only inspected the map's version and
        # missed both producer/consumer regressions in the shipped product.
        from tools.sr_mod_patch_binding_audit import inspect_binding, native_bind
        loads = ((0, len(emitted_code), emitted_code),)
        inspection = inspect_binding(blob, loads)
        self.assertEqual(inspection['runtime_layout_issues'], {})
        self.assertGreater(inspection['region_guards'], 0)
        self.assertEqual(inspection['guard_encodings'],
                         {'patchable_nop': inspection['region_guards']})
        guard = next(row['host_start'] for row in emitted.records
                     if 'guard_offset' in row.get('engine_region', {}))
        changed = bytearray(emitted_code)
        struct.pack_into('<I', changed, guard, 0x14000000)  # B to self
        rejected = inspect_binding(blob, ((0, len(changed), changed),))
        self.assertEqual(rejected['runtime_layout_issues'], {'guard_encoding_rejected': 1})
        # Cold extents belong to the outermost linked body: a nested entry
        # stub ending before the region keeps hot and cold PCs with its parent.
        from tools.sr_mod_patch_binding_audit import decode_map
        body = (0, len(emitted_code))
        nested = inspect_binding(blob, loads, (body, (4, 8)))
        self.assertEqual(nested['runtime_layout_issues'], {})
        # Near miss: a function boundary between a hot PC and its cold extent.
        split = decode_map(blob)[4][0][1]
        divided = inspect_binding(blob, loads, ((0, split), (split, len(emitted_code))))
        self.assertGreater(divided['runtime_layout_issues'].get('cold_function_owner_mismatch', 0), 0)
        from tests.configured_paths import MOD_CPP_DIR, available
        if not available(MOD_CPP_DIR):
            self.skipTest('the native binder requires ARMPORT_MOD_CPP_DIR')
        with tempfile.TemporaryDirectory() as directory:
            header=Path(directory)/'binding.h'
            header.write_text('sr_product_guest_base = 0x10000000;\n'
                'sr_product_entries[] = {{0x10001000, 0x0}};\n')
            checked=native_bind(blob,loads,header,MOD_CPP_DIR)
        self.assertEqual(checked['result'],'ACCEPTED')
        self.assertEqual(checked['patch_transactions'], 'PASS', checked['patch_failure'])
        self.assertGreater(checked['patch_sites'],1)
        return emitted
