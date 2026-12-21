"""Control-flow allocation delivery and independent architectural replay."""
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
import signal
import struct
import tempfile
import unittest

from armport.sr_engine_cfg import AllocationCFG, guarded_fragment, local_branch
from armport.sr_engine_ir import Lowering
from armport.sr_engine_lanes import optimize_scalar_fragments
from armport.sr_engine_lowering import lower_regions
from armport.sr_target_exec import (NativeTargetExecutor, SrMappedPage,
    build_native_executor, deterministic_selftest_state)
from armport.sr_templates_ctl import bind_control, control_template
from armport.sr_template_core import TemplateContext, TemplateInstance
from tests import test_sr_optimization_delivery as delivery


def plans(source):
    pcs, results, decoded, bindings = delivery.source_sequence(source)
    entries = {((i.control.target.address-0x10000000) & 0xffffffff)
               for i in decoded.values() if i.control is not None and i.control.target is not None}
    bodies = [results[p.rva].lines for p in pcs]
    options = dict(decoded=decoded, entries=entries, version='region-v2',
                   fp_status_liveness=True, status_bindings=bindings, outline_cold=True)
    baseline = lower_regions(pcs, bodies, results, **options)
    candidate = lower_regions(pcs, bodies, results, allocation_entries=frozenset(), **options)
    return pcs, results, decoded, baseline, candidate


def states(branches=(0, 1)):
    output = []
    for rounding in range(4):
        for fz in range(2):
            for dn in range(2):
                for bits in (1, 0x7f812345, 0x7f7fffff, 0x80000000):
                    for branch in branches:
                        state = deterministic_selftest_state(len(output))
                        core = list(state.core)
                        core[0] = branch
                        core[4:6] = (0x28000080, 0x28001080)
                        output.append(replace(state, core=tuple(core),
                            fpscr=(rounding<<22) | (fz<<24) | (dn<<25) | 0x68000080,
                            vectors=struct.pack('<I', bits)*64))
    return output


class AllocationCFGConstruction(unittest.TestCase):
    def test_complete_bindings_follow_decoded_conditions_and_reject_near_misses(self):
        pcs, results, decoded, _ = delivery.source_sequence(
            ['cmp r0,#0', 'beq 1f', 'nop', '1: nop'])
        pc, instruction = pcs[1], decoded[pcs[1].rva]
        target = pcs[3].rva
        for condition in ('eq','ne','cs','cc','mi','pl','vs','vc','hi','ls','ge','lt','gt','le'):
            decoded_branch = replace(instruction, cond=condition)
            self.assertEqual(local_branch(pc, (f'b.{condition} .Lg_{target:08x}',),
                                          decoded_branch), target)
        instance = TemplateInstance(pc.isa, pc.encoding, None, {})
        template = control_template(instance, TemplateContext.create(pc.rva, guest_pc=instruction.address))
        long = bind_control(template, (f'b .Lg_{target:08x}',), skip_label='.Lskip', long_form=True)
        self.assertEqual(local_branch(pc,long.lines,instruction), target)
        for body in ((f'b.ne .Lg_{target:08x}',), ('nop',),
                     ('b.eq .Lskip', f'b .Lg_{target:08x}', '.Lskip:'),
                     (*long.lines, '.Lalias:'), (*long.lines, 'str w0, [x15]'),
                     ('b.eq .Lg_00001000', f'b .Lg_{target:08x}')):
            self.assertIsNone(local_branch(pc,body,instruction))
        self.assertIsNone(local_branch(pc,results[pc.rva].lines,
            replace(instruction,control=replace(instruction.control,link=True))))
        self.assertIsNone(local_branch(pc,results[pc.rva].lines,
            replace(instruction,control=replace(instruction.control,
                target=replace(instruction.control.target,isa='thumb')))))
        # Thumb's 16/32-bit instruction sizes are one ISA, not distinct states.
        thumb_pcs = [SimpleNamespace(rva=p.rva,isa='T16' if i%2 else 'T32',size=p.size)
                     for i,p in enumerate(pcs)]
        thumb = replace(instruction,isa='T16',control=replace(instruction.control,
            target=replace(instruction.control.target,isa='thumb')))
        graph = AllocationCFG.build(thumb_pcs,[results[p.rva].lines for p in pcs],
                                    results,{pc.rva:thumb},())
        self.assertEqual(graph.branches,{1:target})

    def test_calls_opaque_bindings_protected_entries_and_open_edges_are_boundaries(self):
        source = (['bl 2f'] + ['vadd.f32 s3,s3,s3']*12 + ['cmp r0,#0','beq 1f']
                  + ['vadd.f32 s3,s3,s3']*12 + ['1: vadd.f32 s3,s3,s3']
                  + ['vadd.f32 s3,s3,s3']*11 + ['2: vadd.f32 s3,s3,s3']
                  + ['vadd.f32 s3,s3,s3']*11)
        pcs, results, decoded, _ = delivery.source_sequence(source)
        bodies = [results[p.rva].lines for p in pcs]
        graph = AllocationCFG.build(pcs,bodies,results,decoded,())
        call_target = (decoded[pcs[0].rva].control.target.address-0x10000000)&0xffffffff
        self.assertIn(call_target,graph.entries)
        run = [(i,(),()) for i in range(1,len(pcs))]
        self.assertFalse(graph.closed(run,pcs))
        branch = next(i for i in graph.branches)
        bodies[branch] = (bodies[branch][0].replace('b.eq','b.ne'),)
        near = AllocationCFG.build(pcs,bodies,results,decoded,())
        self.assertNotIn(branch,near.branches)
        self.assertIn(graph.branches[branch],near.entries)
        # A recognizable branch outside the span also prevents entry into
        # its interior; branch-only admission is not proof of ownership.
        graph = AllocationCFG.build(pcs,[results[p.rva].lines for p in pcs],results,decoded,())
        self.assertFalse(graph.closed([(i,(),()) for i in range(branch+1,len(pcs))],pcs))
        self.assertFalse(graph.closed([(i,(),()) for i in range(1,branch+1)],pcs))

    def test_cfg_liveness_retains_scratch_consumed_on_a_backedge(self):
        first = ('str s24, [x13]',)
        load = ('ldr s24, [x12]', 'mov v0.s[0], v24.s[0]', 'b .Lhead')
        actual, counts = optimize_scalar_fragments({0:first,1:load}, (),
                                                   labels={0:'.Lhead',1:'.Ltail'})
        self.assertEqual(actual[1],load)
        self.assertEqual(counts.get('lane-load',0),0)
        dead = {0:('ldr s24, [x12]', 'mov v0.s[0], v24.s[0]'),1:('b .Lhead',)}
        actual, counts = optimize_scalar_fragments(dead, (),labels={0:'.Lhead',1:'.Ltail'})
        self.assertEqual(actual[0],('ld1 {v0.s}[0], [x12]',))
        self.assertEqual(counts['lane-load'],1)

    def test_predicate_requires_its_complete_decoded_guard(self):
        pcs,results,decoded,_ = delivery.source_sequence(['vaddne.f32 s3,s3,s2'])
        body,instruction = results[pcs[0].rva].lines,decoded[pcs[0].rva]
        self.assertTrue(guarded_fragment(body,instruction))
        for near in ((body[0].replace('b.eq','b.gt'),*body[1:]),body[:-1],
                     (body[0],body[-1][:-1],*body[1:])):
            self.assertFalse(guarded_fragment(near,instruction))

    def test_partition_keeps_closed_inner_diamond_beside_an_external_exit(self):
        pcs,results,decoded,_ = delivery.source_sequence([
            'cmp r0,#0','beq 3f','cmp r1,#0','beq 1f','vadd.f32 s3,s3,s3',
            'b 2f','1: vadd.f32 s2,s2,s3','2: vadd.f32 s3,s2,s3',
            'vmrs r2,fpscr','3: nop'])
        graph = AllocationCFG.build(pcs,[results[p.rva].lines for p in pcs],results,decoded,())
        run = [(i,(),()) for i,p in enumerate(pcs) if p.rva<pcs[-2].rva]
        parts = graph.partition(run,pcs)
        self.assertTrue(all(graph.closed(part,pcs) for part in parts))
        members = [i for part in parts for i,_,_ in part]
        self.assertEqual(len(members),len(set(members)))
        self.assertNotIn(1,members)  # The external exit stays materialized.
        self.assertTrue(any({3,5} <= {i for i,_,_ in part} for part in parts))


class AllocationCFGExecution(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.executor = NativeTargetExecutor(build_native_executor(Path(cls.temp.name)/'exec.so'))

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def assert_delivery(self, pcs, before, after, inputs, pages=(), max_steps=None):
        self.assertGreater(after.counts.get('promoted_cfg_regions',0),0)
        # Selection maximizes common-path savings. Descriptor compaction runs
        # after it, so the static size can tie or exceed the split layout.
        self.assertGreater(after.counts.get('promoted_common_path_saved',0),
                           before.counts.get('promoted_common_path_saved',0))
        checker = delivery.AllocationDelivery()
        checker.executor = self.executor
        checker.check_arm(pcs,after,inputs,pages,max_steps=max_steps)

    def test_diamond_preserves_sd_aliases_status_memory_signals_and_independent_cold_entries(self):
        source = (['vadd.f32 s2,s2,s3']*10 + ['cmp r0,#0','beq 1f']
                  + ['vadd.f32 s3,s3,s2']*10 + ['b 2f']
                  + ['1: vadd.f64 d1,d1,d1'] + ['vadd.f64 d1,d1,d1']*9
                  + ['2: vadd.f32 s3,s2,s3'] + ['vadd.f32 s3,s2,s3']*9
                  + ['vstr s3,[r5]'])
        pcs, results, decoded, before, after = plans(source)
        inputs = states()
        pages = [SrMappedPage(0x28001000,bytes(4096))]
        self.assert_delivery(pcs,before,after,inputs,pages)
        eager = Lowering(tuple(results[p.rva].lines for p in pcs),tuple(() for _ in pcs),{})
        stops = {0,len(pcs)-2}
        stops.update(i for i,p in enumerate(pcs) if decoded[p.rva].control is not None)
        for stop in sorted(stops):
            old,new = [self.executor.execute(delivery.executable_plan(pcs,p,interrupt_after=stop),
                inputs[:8],guest_pc=0x10001000,guest_instruction_size=4,pages=pages)
                for p in (eager,after)]
            self.assertEqual(new,old)
        for index in (0,12,23,len(pcs)-1):
            self.assertIn(index,after.regions)
            old = self.executor.execute(delivery.executable_plan(pcs,eager,
                prefix=(f'b .Lg_{pcs[index].rva:08x}',)),inputs[:8],
                guest_pc=0x10001000,guest_instruction_size=4,pages=pages)
            new = self.executor.execute(delivery.executable_plan(pcs,after,cold_entry=pcs[index].rva),
                inputs[:8],guest_pc=0x10001000,guest_instruction_size=4,pages=pages)
            self.assertEqual(new,old)

    def test_loop_keeps_fixed_homes_across_backedge_and_updates_both_s_siblings(self):
        source = (['vadd.f32 s2,s2,s3']*10 + ['1: vadd.f32 s2,s2,s3']
                  + ['vadd.f32 s3,s3,s2','vadd.f64 d1,d1,d1']*8
                  + ['subs r0,r0,#1','bne 1b'] + ['vadd.f32 s2,s2,s3']*12)
        pcs, _, _, before, after = plans(source)
        self.assert_delivery(pcs,before,after,states((1,2,4)),max_steps=1024)

    def test_untaken_memory_arm_never_faults_and_taken_faults_keep_completed_state(self):
        source = (['vadd.f32 s3,s3,s3']*12 + ['cmp r0,#0','beq 1f']
                  + ['vldr s2,[r4]','vadd.f32 s3,s3,s2']*8
                  + ['1: vadd.f32 s3,s3,s3'] + ['vadd.f32 s3,s3,s3']*11)
        pcs, results, _, before, after = plans(source)
        inputs = states()
        pages = [SrMappedPage(0x28000000,bytes(range(256))*16)]
        self.assert_delivery(pcs,before,after,inputs,pages)
        eager = Lowering(tuple(results[p.rva].lines for p in pcs),tuple(() for _ in pcs),{})
        for branch in (0,1):
            for address,number in ((0x28000081,signal.SIGBUS),(0x28002000,signal.SIGSEGV)):
                state=inputs[0];core=list(state.core);core[0]=branch;core[4]=address
                observations=[self.executor.execute(delivery.executable_plan(pcs,p),
                    [replace(state,core=tuple(core))],guest_pc=0x10001000,
                    guest_instruction_size=4,pages=pages)[0] for p in (eager,after)]
                self.assertEqual(*observations)
                self.assertEqual(observations[0].signal_number,number if branch else 0)

    def test_q_access_and_independent_join_entry_materialize_the_shared_layout(self):
        source = (['vadd.f32 s3,s3,s3']*12 + ['cmp r0,#0','beq 1f','vorr q0,q1,q1']
                  + ['1: vadd.f32 s3,s3,s3'] + ['vadd.f32 s3,s3,s3']*11)
        pcs,results,decoded,before,after = plans(source)
        q_index = next(i for i,p in enumerate(pcs) if decoded[p.rva].mnemonic=='vorr')
        self.assertNotIn(q_index,after.regions)
        checker = delivery.AllocationDelivery(); checker.executor = self.executor
        checker.check_arm(pcs,after,states())
        # The same guest join, when independently callable, starts its own
        # guard even if every ordinary incoming branch is locally decoded.
        source = (['vadd.f32 s3,s3,s3']*12 + ['cmp r0,#0','beq 1f']
                  + ['vadd.f32 s3,s3,s3']*12 + ['1: vadd.f32 s3,s3,s3']
                  + ['vadd.f32 s3,s3,s3']*11)
        pcs,results,decoded,before,after = plans(source)
        target = next(i.control.target.address-0x10000000 for i in decoded.values()
                      if i.control is not None)
        boundary = lower_regions(pcs,[results[p.rva].lines for p in pcs],results,
            decoded=decoded,entries={target},allocation_entries={target},
            version='region-v2',fp_status_liveness=True,outline_cold=True)
        self.assertEqual(boundary.counts.get('promoted_cfg_regions',0),0)
        checker.check_arm(pcs,boundary,states())
        for index,region in boundary.regions.items():
            if pcs[index].rva>=target:
                self.assertGreaterEqual(region['entry_rva'],target)

    def test_fault_after_backedge_preserves_preceding_iterations_and_descriptor_state(self):
        source = (['vadd.f32 s3,s3,s3']*12 + ['1: vldr s2,[r4]']
                  + ['vadd.f32 s3,s3,s2']*12 + ['add r4,r4,#4','subs r0,r0,#1','bne 1b']
                  + ['vadd.f32 s3,s3,s3']*12)
        pcs,results,_,before,after = plans(source)
        self.assertGreater(after.counts.get('promoted_cfg_regions',0),0)
        eager = Lowering(tuple(results[p.rva].lines for p in pcs),tuple(() for _ in pcs),{})
        pages = [SrMappedPage(0x28000000,bytes(range(256))*16)]
        inputs = []
        for state in states((2,))[::16]:
            core=list(state.core);core[4]=0x28000ffc
            inputs.append(replace(state,core=tuple(core)))
        old,new = [self.executor.execute(delivery.executable_plan(pcs,p),inputs,
            guest_pc=0x10001000,guest_instruction_size=4,pages=pages) for p in (eager,after)]
        self.assertEqual(new,old)
        for observation in new:
            self.assertEqual((observation.signal_number,observation.fault_guest_address),
                             (signal.SIGSEGV,0x28001000))

    def test_predicated_alias_updates_keep_taken_and_skipped_values_and_full_status(self):
        source = (['vadd.f32 s2,s2,s3']*12 + ['cmp r0,#0','vaddne.f32 s3,s3,s2',
                  'vmovne.f32 s2,s5','vaddeq.f64 d1,d1,d2']
                  + ['vadd.f32 s3,s3,s2']*12 + ['vstr s3,[r5]'])
        pcs,results,_,before,after = plans(source)
        self.assertGreater(after.counts.get('promoted_cfg_predicates',0),0)
        inputs = states()
        pages = [SrMappedPage(0x28001000,bytes(4096))]
        checker = delivery.AllocationDelivery(); checker.executor = self.executor
        checker.check_arm(pcs,after,inputs,pages)
        entries = {after.regions[i]['entry_rva'] for i in (13,14,15)}
        self.assertEqual(len(entries),1)
        eager = Lowering(tuple(results[p.rva].lines for p in pcs),tuple(() for _ in pcs),{})
        for stop in (13,14,15):
            old,new = [self.executor.execute(delivery.executable_plan(pcs,p,interrupt_after=stop),
                inputs[:8],guest_pc=0x10001000,guest_instruction_size=4,pages=pages)
                for p in (eager,after)]
            self.assertEqual(new,old)

    def test_closed_diamond_next_to_open_exit_retains_exact_observation(self):
        source = (['vadd.f32 s3,s3,s3']*12 + ['cmp r0,#0','beq 3f']
                  + ['vadd.f32 s3,s3,s3']*12 + ['cmp r1,#0','beq 1f']
                  + ['vadd.f32 s2,s2,s3']*12 + ['b 2f','1: vadd.f64 d1,d1,d1']
                  + ['vadd.f64 d1,d1,d1']*11 + ['2: vadd.f32 s3,s2,s3']
                  + ['vadd.f32 s3,s2,s3']*11 + ['vmrs r2,fpscr','3: vadd.f32 s3,s3,s3']
                  + ['vadd.f32 s3,s3,s3']*11)
        pcs,_,_,before,after = plans(source)
        inputs = []
        for index,state in enumerate(states()):
            core=list(state.core);core[1]=(index//2)%2
            inputs.append(replace(state,core=tuple(core)))
        self.assert_delivery(pcs,before,after,inputs)


if __name__ == '__main__':
    unittest.main()
