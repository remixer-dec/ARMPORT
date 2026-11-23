"""Profile-driven reuse: wrapping, aliases, patch entries and exact faults."""
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
import signal
import tempfile
import unittest

from armport.sr_engine_addresses import cache_region_addresses, _reuse_exact_addresses, _reuse_alignment_checks
from armport.sr_engine_ir import Lowering
from armport.sr_engine_lowering import lower_regions
from armport.sr_instruction_optimizer import optimize_instruction
from armport.sr_target_exec import (NativeTargetExecutor, SrMappedPage,
    build_native_executor, deterministic_selftest_state)
from armport.sr_template_core import TemplateResult
from tests import test_sr_optimization_delivery as delivery
from tests.test_sr_allocation_cfg import states as fp_states


class ProfileReuseContracts(unittest.TestCase):
    def test_exact_addresses_start_after_base_definitions_and_invalidate_aliases(self):
        for base, guest in (('w0', 'r0'), ('w19', 'r4'), ('w27', 'sp'), ('w10', 'lr')):
            for offset in (-4, 4, 4092):
                address = (f'{"sub" if offset < 0 else "add"} w8, {base}, #{abs(offset)}',
                           'add x12, x28, w8, uxtw', 'ldr w2, [x12]')
                pcs = [SimpleNamespace(rva=0x1000+4*i) for i in range(8)]
                bodies = {0: (f'mov {base}, w3',), **{i: address for i in (1, 2, 3)},
                          4: (f'mov {base}, w1',), **{i: address for i in (5, 6, 7)}}
                results = {pc.rva: TemplateResult(lines=bodies[i],
                    writes=frozenset({guest}) if i in (0, 4) else frozenset({'r2'}))
                    for i, pc in enumerate(pcs)}
                after, setup, saved = cache_region_addresses(bodies, results, pcs, '.Lcold')
                self.assertFalse(setup)  # No speculative range/wrap guard.
                self.assertGreater(saved, 0)
                self.assertEqual(after[1][0], address[0])
                self.assertEqual(after[5][0], address[0])
                self.assertEqual(len(after[2]), 1)
                self.assertEqual(len(after[6]), 1)
                # Disjoint base epochs may reuse a scratch home, freshly seeded.
                self.assertEqual(after[1], after[5])

    def test_exact_reuse_retains_alignment_and_refuses_joins_callbacks_and_pressure(self):
        from armport.sr_memory_alignment import memory_alignment_guard
        from armport.sr_template_core import TemplateContext
        pcs = [SimpleNamespace(rva=0x1000+4*i) for i in range(8)]
        bodies = {i: ('add w8, w19, #4', 'add x12, x28, w8, uxtw',
            *memory_alignment_guard(4, TemplateContext.create(i+1, guest_pc=0x10001000+4*i)),
            'ldr s16, [x12]', 'mov v1.s[2], v16.s[0]') for i in range(8)}
        results = {pc.rva: TemplateResult(lines=bodies[i]) for i, pc in enumerate(pcs)}
        after, saved = _reuse_exact_addresses(bodies, results, pcs, ())
        self.assertGreater(saved, 0)
        for i in bodies:
            self.assertEqual(after[i][-7:], bodies[i][-7:])
            self.assertIn('mov x12, x4', after[i])
        for boundary in ('bl callback', 'blr x16', 'unknown_operation',
                         'b .Ljoin', '.Ljoin:', 'cbnz w0, .Lback', 'mov x28, x0'):
            changed = {**bodies, 4: (boundary,)}
            self.assertEqual(_reuse_exact_addresses(changed, results, pcs, ()), (changed, 0))
        self.assertEqual(_reuse_exact_addresses(bodies, results, pcs,
            ('mov x4, x5', 'mov x6, x7')), (bodies, 0))

    def test_alignment_facts_require_same_residue_and_unchanged_base(self):
        from armport.sr_memory_alignment import memory_alignment_guard
        from armport.sr_template_core import TemplateContext
        offsets=(0,4,12,2,6,8)
        pcs=[SimpleNamespace(rva=0x1000+4*i) for i in range(len(offsets))]
        bodies={i:(f'add w8, w19, #{off}', 'add x12, x28, w8, uxtw',
            *memory_alignment_guard(4,TemplateContext.create(i+1,guest_pc=0x10001000+4*i)),
            'ldr s16, [x12]') for i,off in enumerate(offsets)}
        results={pc.rva:TemplateResult(lines=bodies[i]) for i,pc in enumerate(pcs)}
        after,saved=_reuse_alignment_checks(bodies,results,pcs)
        self.assertEqual(saved,9)
        self.assertEqual([i for i,body in after.items() if any('brk' in x for x in body)],[0,3,5])
        for boundary in ('mov w19, w0','mov x19, x0','bl callback','blr x16',
                         'b .Ljoin','.Ljoin:','unknown_operation','mov x28, x0'):
            changed={**bodies,1:(boundary,)}
            output,_=_reuse_alignment_checks(changed,results,pcs)
            self.assertIn('brk #32800',output[2])
        # Architectural aliases must invalidate even if no host write was visible.
        altered={**results,pcs[1].rva:replace(results[pcs[1].rva],writes=frozenset({'r4'}))}
        output,_=_reuse_alignment_checks(bodies,altered,pcs)
        self.assertIn('brk #32800',output[2])

    def test_already_folded_loads_share_guarded_base_without_losing_observers(self):
        from armport.sr_engine_addresses import expose_guest_addresses
        pcs=[SimpleNamespace(rva=0x1000+4*i) for i in range(24)]
        results={pc.rva:TemplateResult(lines=('nop',),writes=frozenset({'r2'})) for pc in pcs}
        for op in ('ldr','str','ldrb','ldrsb','ldrh','ldrsh','strb','strh'):
            bodies={i:(f'add w8, w19, #{4*i}',f'{op} w2, [x28, w8, uxtw]') for i in range(24)}
            output,setup,saved=cache_region_addresses(bodies,results,pcs,'.Lcold')
            self.assertGreater(saved,10)
            self.assertTrue(setup)
            self.assertTrue(all(len(body)==1 for body in output.values()))
        for body in (('ldr w2, [x28, w19, uxtw]','mov w0, w12'),
                     ('ldr w2, [x28, w19, uxtw]','str w2, [x28, w19, uxtw]'),
                     ('ldr w2, [x28, w19, uxtw #2]',)):
            self.assertEqual(expose_guest_addresses(body),body)

    def test_exact_cache_homes_are_reused_for_more_than_four_lifetimes(self):
        bodies={}
        for epoch in range(12):
            bodies[len(bodies)]=('mov w19, w0',)
            for _ in range(3):
                bodies[len(bodies)]=('add w8, w19, #4','add x12, x28, w8, uxtw','ldr w2, [x12]')
        pcs=[SimpleNamespace(rva=0x1000+4*i) for i in bodies]
        results={pc.rva:TemplateResult(lines=bodies[i]) for i,pc in enumerate(pcs)}
        output,saved=_reuse_exact_addresses(bodies,results,pcs,('mov x5, x6','mov x7, x7'))
        self.assertEqual(saved,48)
        for i in range(0,len(bodies),4):
            self.assertIn('add x4, x28, w8, uxtw',output[i+1])
            self.assertEqual(output[i+3],('ldr w2, [x4, #0]',))


class ProfileReuseExecution(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.checker = delivery.AllocationDelivery()
        cls.checker.executor = NativeTargetExecutor(build_native_executor(Path(cls.temporary.name)/'exec.so'))

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def compare_observations(self, pcs, eager, plan, inputs, pages, stops):
        for stop in stops:
            observed = [self.checker.executor.execute(
                delivery.executable_plan(pcs, variant, interrupt_after=stop), inputs,
                guest_pc=0x10001000, guest_instruction_size=4, pages=pages)
                for variant in (eager, plan)]
            self.assertEqual(*observed)
        return observed[0]

    def test_unobserved_status_is_removed_before_optimization_and_layout_selection(self):
        from armport.sr_guest_optimizations import strip_fp_status
        source = ['vadd.f32 s3,s3,s3']*12
        pcs, results, decoded, _ = delivery.source_sequence(source)
        bodies = tuple(results[pc.rva].lines for pc in pcs)
        plan = lower_regions(pcs, bodies, results, decoded=decoded,
            version='region-v2', fp_status_unobserved=True, outline_cold=True)
        self.assertGreater(plan.counts.get('write_through_regions', 0), 0)
        self.assertTrue(all('unobserved-status' in rules for rules in plan.rules))
        self.assertFalse(any('fpsr' in line for body in
            (*plan.bodies, *plan.cold_bodies.values()) for line in body))
        eager = Lowering(tuple(strip_fp_status(body)[0] for body in bodies),
                        tuple(() for _ in pcs), {})
        inputs = fp_states(branches=(0,))
        self.compare_observations(pcs, eager, plan, inputs, (), (0, 5, 12, None))
        # Without the product proof, every cumulative status fold survives.
        observed = lower_regions(pcs, bodies, results, decoded=decoded,
            version='region-v2', outline_cold=True)
        self.assertTrue(any('mrs x11, fpsr' in body for body in observed.bodies))
        self.assertTrue(all(results[pc.rva].lines == body for pc, body in zip(pcs, bodies)))

    def test_exact_address_reuse_preserves_wrap_aliasing_order_and_faults(self):
        source = []
        for base in ('r4', 'r5', 'r4'):
            source += [f'mov r1,{base}']
            source += ['ldr r0,[r1,#4]', 'add r0,r0,#1', 'str r0,[r1,#4]']*3
        pcs, results, decoded, _ = delivery.source_sequence(source)
        bodies = {i: optimize_instruction(results[pc.rva].lines, fold_memory=False)[0]
                  for i, pc in enumerate(pcs)}
        changed, setup, saved = cache_region_addresses(bodies, results, pcs, '.Lcold')
        self.assertFalse(setup)
        self.assertGreater(saved, 0)
        eager = Lowering(tuple(bodies.values()), tuple(() for _ in pcs), {})
        plan = replace(eager, bodies=tuple(changed.values()))
        inputs = []
        for i, (first, second) in enumerate(((0xfffffffc, 0x28000080),
                                            (0x28000080, 0x28000080),
                                            (0x28000080, 0x28000084))):
            state = deterministic_selftest_state(i)
            core = list(state.core)
            core[4:6] = first, second
            inputs.append(replace(state, core=tuple(core)))
        pages = [SrMappedPage(0, bytes(range(256))*16),
                 SrMappedPage(0x28000000, bytes(range(256))*16)]
        self.checker.check_arm(pcs, plan, inputs, pages)
        self.compare_observations(pcs, eager, plan, inputs, pages, (1, 4, 10, 14, None))
        core = list(inputs[0].core)
        core[5] = 0x28000ffc
        observed = self.compare_observations(pcs, eager, plan,
            [replace(inputs[0], core=tuple(core))], pages, (None,))
        self.assertEqual(observed[0].signal_number, signal.SIGSEGV)
        self.assertEqual(observed[0].fault_guest_address, 0x28001000)

    def dead_apsr_bodies(self, source):
        """Product T3 body rewrite: drop the NZCV save where APSR is dead."""
        from armport.sr_guest_flags import FlagSummaries, analyze_function, flag_effects
        from armport.sr_guest_optimizations import drop_dead_flag_save
        from tests.test_sr_guest_optimizations import START, assemble_arm, function_of
        code = assemble_arm([*source, 'bx lr'])
        function, resolver = function_of(code, returns={START+4*len(source)})
        facts = analyze_function(function, resolver, FlagSummaries())
        pcs, results, decoded, _ = delivery.source_sequence(source)
        for index, pc in enumerate(pcs):
            instruction = decoded[pc.rva]
            if (instruction.control is None and not instruction.conditional
                    and facts.live_in[index] == 0 and facts.live_out[index] == 0
                    and flag_effects(instruction) == (0, 0)):
                lines = drop_dead_flag_save(results[pc.rva].lines)[0]
                results[pc.rva] = replace(results[pc.rva], lines=lines)
        return pcs, results, decoded

    def compare_inputs(self, values):
        import struct
        inputs = []
        for i, (first, second) in enumerate(values):
            state = deterministic_selftest_state(i)
            core = list(state.core)
            core[4] = 0x28000080
            inputs.append(replace(state, core=tuple(core), fpscr=0x40000000*(i % 2)))
        data = bytearray(range(256))*16
        pages = []
        for first, second in values:
            page = bytearray(data)
            page[0x90:0x98] = struct.pack('<2I', first, second)
            pages.append(page)
        return inputs, pages

    def test_compare_observer_reuses_flags_inside_guarded_regions(self):
        from armport.sr_guest_optimizations import strip_fp_status
        source = ['ldr r0,[r4,#4]', 'str r0,[r4,#8]']*6 + [
            'vldr s0,[r4,#16]', 'vldr s1,[r4,#20]', 'vcmpe.f32 s0, s1',
            'vmrs APSR_nzcv, fpscr', 'movgt r2, #1', 'movvs r3, #2']
        observer = len(source)-3
        values = ((0x3f800000, 0xc0000000), (0xc0000000, 0x3f800000), (0x3f800000, 0x3f800000),
                  (0x7fc00000, 0), (0x80000000, 0))
        for entries in (frozenset(), None):
            pcs, results, decoded = self.dead_apsr_bodies(source)
            self.assertFalse(any('x14' in line for line in results[pcs[observer-1].rva].lines))
            entries = frozenset({pcs[observer].rva}) if entries is None else entries
            bodies = tuple(results[pc.rva].lines for pc in pcs)
            plan = lower_regions(pcs, bodies, results, decoded=decoded, entries=entries,
                version='region-v2', fp_status_unobserved=True, outline_cold=True)
            fused = (plan.counts.get('address_compare_observers_fused', 0)
                     + plan.counts.get('promoted_compare_observers_fused', 0))
            hot = plan.bodies[observer]
            if entries or plan.counts.get('region_layout_budget_rejections'):
                # An independent entry or extra cold-code weight keeps the
                # complete prior layout and the observer's original reload.
                self.assertEqual(fused, 0)
                self.assertIn('msr nzcv, x11', hot)
                if not entries:
                    self.assertEqual(plan.counts['region_layout_budget_rejections'], 1)
            else:
                self.assertEqual(fused, 1)
                self.assertIn(observer, plan.regions)
                self.assertNotIn('msr nzcv, x11', hot)
                self.assertIn('msr nzcv, x11', plan.cold_bodies[observer])
            eager = Lowering(tuple(strip_fp_status(body)[0] for body in bodies),
                             tuple(() for _ in pcs), {})
            for state, page in zip(*self.compare_inputs(values)):
                pages = [SrMappedPage(0x28000000, bytes(page))]
                self.compare_observations(pcs, eager, plan, [state], pages,
                                          (observer-1, observer, len(pcs)-1, None))
                if state.fpscr == 0 and page[0x93] != 0x7f:
                    # No cumulative exception: the full FPSCR also matches ARM.
                    self.checker.check_arm(pcs, plan, [state], pages)

    def test_compare_layout_can_share_fixed_homes_without_growing_cold_code(self):
        from armport.sr_guest_optimizations import strip_fp_status
        from armport.sr_engine_outline import _size_bound
        # Two fixed-home intervals can repay the extra compare cold copies.
        # This differs from the address-only near miss above in data flow,
        # rather than any special source PC or fixture length.
        for repetitions in (10, 14):
            source = ((['vadd.f32 s0,s0,s1', 'vmul.f32 s2,s2,s3']*repetitions
                       + ['vcmp.f32 s0,s1', 'vmrs APSR_nzcv, fpscr'])*2
                      + ['movgt r2,#1'])
            pcs, results, decoded = self.dead_apsr_bodies(source)
            bodies = tuple(results[pc.rva].lines for pc in pcs)
            options = dict(decoded=decoded, version='region-v2',
                           fp_status_unobserved=True, outline_cold=True)
            plan = lower_regions(pcs, bodies, results, **options)
            boundary = lower_regions(pcs, bodies, results, compare_members=False, **options)
            # The emitted cold-branch expansion can make compare fusion lose
            # the complete-layout budget. Both selected paths must execute
            # correctly; fusion is required only when its layout is admitted.
            self.assertEqual(plan.counts.get('promoted_compare_observers_fused', 0),
                             0 if plan.counts.get('region_layout_budget_rejections') else 2)
            from armport.sr_engine_labels import relax_cold_conditional_branches
            size = lambda p: _size_bound(relax_cold_conditional_branches(
                [line for body in (*p.bodies, *p.cold_bodies.values()) for line in body], 0)[0])
            self.assertLessEqual(size(plan), size(boundary))
            eager = Lowering(tuple(strip_fp_status(body)[0] for body in bodies),
                             tuple(() for _ in pcs), {})
            observer = len(source)-2
            self.compare_observations(pcs, eager, plan,
                [deterministic_selftest_state(0)], (),
                (2*repetitions, 2*repetitions+1, observer-1, observer, None))

    def test_live_apsr_compare_keeps_observer_reload(self):
        from armport.sr_engine_compare import flag_compare
        source = ['ldr r0,[r4,#4]', 'str r0,[r4,#8]']*6 + [
            'vldr s0,[r4,#16]', 'vldr s1,[r4,#20]', 'vcmpe.f32 s0, s1',
            'vmrs APSR_nzcv, fpscr', 'movgt r2, #1']
        # Without the dead-APSR proof the compare restores integer flags.
        pcs, results, decoded, _ = delivery.source_sequence(source)
        compare = pcs[len(source)-3]
        self.assertFalse(flag_compare(decoded[compare.rva], results[compare.rva].lines))
        bodies = tuple(results[pc.rva].lines for pc in pcs)
        plan = lower_regions(pcs, bodies, results, decoded=decoded, version='region-v2',
                             fp_status_unobserved=True, outline_cold=True)
        self.assertEqual(plan.counts.get('address_compare_observers_fused', 0)
                         + plan.counts.get('promoted_compare_observers_fused', 0), 0)
        self.assertIn('msr nzcv, x11', plan.bodies[len(source)-2])

    def test_early_status_removal_cannot_add_short_region_cold_weight(self):
        import struct
        from armport.sr_guest_optimizations import strip_fp_status
        # Compare against the current guard and layout policy. Status removal
        # must not introduce new cold bodies or grow existing ones.
        for field in (0x690, 0x680):
            source = ['ldr r5,[r1]', 'add r6,r6,#1', 'add r5,r5,r2',
                f'add r2,r2,#{field}', 'vldr s0,[r5]', 'vstr s0,[r7]',
                'vldr s2,[r7,#-4]', 'vadd.f32 s0,s0,s2', 'vstr s0,[r7,#-128]',
                'add r7,r7,lr', 'ldr r5,[r0,#2552]', 'cmp r6,r5']
            pcs, results, decoded, _ = delivery.source_sequence(source)
            bodies = tuple(results[pc.rva].lines for pc in pcs)
            plan = lower_regions(pcs, bodies, results, decoded=decoded,
                version='region-v2', fp_status_unobserved=True, outline_cold=True)
            reference = lower_regions(pcs, bodies, results, decoded=decoded,
                version='region-v2', outline_cold=True)
            self.assertTrue(plan.regions.keys() <= reference.regions.keys())
            from armport.sr_engine_outline import line_size
            for start, fragment in plan.cold_bodies.items():
                self.assertLessEqual(sum(map(line_size, fragment)),
                                     sum(map(line_size, reference.cold_bodies[start])))
            eager = Lowering(tuple(strip_fp_status(b)[0] for b in bodies),
                             tuple(() for _ in pcs), {})
            page = bytearray(4096)
            struct.pack_into('<I', page, 0, 0x28000100)
            for offset in (0x140, 0x1fc):
                struct.pack_into('<I', page, offset, 0x3f800000)
            state = deterministic_selftest_state(0)
            core = list(state.core)
            core[0] = core[1] = 0x28000000
            core[2], core[7], core[14] = 0x40, 0x28000200, 4
            state = replace(state, core=tuple(core), fpscr=0)
            pages = [SrMappedPage(0x28000000, bytes(page))]
            self.compare_observations(pcs, eager, plan, [state], pages,
                                      (*range(len(source)), None))
            self.checker.check_arm(pcs, plan, [state], pages)

    def test_address_lifetime_partition_preserves_wrap_faults_and_source_order(self):
        source=[]
        for base in ('r4','r5','r4'):
            source += [f'ldr r1,[{base}]']
            source += [item for off in range(0,96,4) for item in
                (f'ldr r0,[r1,#{off}]','add r0,r0,#1',f'str r0,[r1,#{off}]')]
        pcs,results,decoded,_=delivery.source_sequence(source)
        eager=Lowering(tuple(results[pc.rva].lines for pc in pcs),tuple(() for _ in pcs),{})
        plan=lower_regions(pcs,eager.bodies,results,decoded=decoded,version='region-v2',outline_cold=True)
        self.assertGreater(plan.counts.get('address_lifetime_partitions',0),0)
        self.assertGreater(plan.counts['cached_address_instructions_saved'],50)
        inputs=[]
        for i,ptr in enumerate((0x28000080,0xfffffffc,0x28000ffc)):
            state=deterministic_selftest_state(i)
            core=list(state.core);core[4:6]=0x28000000,0x28000004
            inputs.append(replace(state,core=tuple(core)))
            import struct
            data=bytearray(bytes(range(256))*16)
            data[:8]=struct.pack('<II',ptr,ptr)
            pages=[SrMappedPage(0x28000000,bytes(data)),SrMappedPage(0,bytes(4096)),
                   SrMappedPage(0xfffff000,bytes(4096))]
            self.compare_observations(pcs,eager,plan,inputs[-1:],pages,(1,4,30,74,None))
            if i<2:self.checker.check_arm(pcs,plan,inputs[-1:],pages)
        for index in (2,20,77):
            self.assertIn(index,plan.cold_bodies)
            variants=(replace(eager,bodies=eager.bodies[index:],rules=eager.rules[index:]),plan)
            observed=[self.checker.executor.execute(delivery.executable_plan(
                pcs[index:] if j==0 else pcs,variant,
                cold_entry=None if j==0 else pcs[index].rva),inputs[:1],
                guest_pc=0x10001000,guest_instruction_size=4,pages=pages)
                for j,variant in enumerate(variants)]
            self.assertEqual(*observed)

    def test_loaded_pointer_fp_regions_choose_profitable_lifetime_boundaries(self):
        source=[]
        for base in ('r4','r5'):
            source += [f'mov r1,{base}']
            for off in range(0,128,4):
                source += [f'vldr s3,[r1,#{off}]','vadd.f32 s3,s3,s3',f'vstr s3,[r1,#{off}]']
        pcs,results,decoded,bindings=delivery.source_sequence(source)
        eager=Lowering(tuple(results[pc.rva].lines for pc in pcs),tuple(() for _ in pcs),{})
        plan=lower_regions(pcs,eager.bodies,results,decoded=decoded,version='region-v2',
            fp_status_liveness=True,status_bindings=bindings,outline_cold=True)
        self.assertGreater(plan.counts.get('address_lifetime_allocation_boundaries',0),0)
        state=deterministic_selftest_state(0);core=list(state.core);core[4:6]=0x28000080,0x28000180
        inputs=[replace(state,core=tuple(core),fpscr=0)]
        pages=[SrMappedPage(0x28000000,bytes(range(256))*16)]
        self.checker.check_arm(pcs,plan,inputs,pages)
        self.compare_observations(pcs,eager,plan,inputs,pages,(1,20,100,None))

    def test_alignment_reuse_keeps_first_fault_and_rechecks_new_pointer(self):
        source=['mov r1,r4']
        for base in ('r4','r5'):
            source += [f'mov r1,{base}']
            source += [f'vldr s3,[r1,#{off}]' for off in (0,4,8,12,0,4,8,12)]
        pcs,results,decoded,_=delivery.source_sequence(source)
        bodies={i:optimize_instruction(results[pc.rva].lines,fold_memory=False)[0]
                for i,pc in enumerate(pcs)}
        output,setup,saved=cache_region_addresses(bodies,results,pcs,'.Lcold')
        self.assertFalse(setup)
        self.assertGreater(saved,30)
        self.assertEqual(sum('brk #32800' in body for body in output.values()),2)
        eager=Lowering(tuple(bodies.values()),tuple(() for _ in pcs),{})
        plan=replace(eager,bodies=tuple(output.values()))
        for first,second in ((0x28000080,0x28000090),(0x28000081,0x28000080),
                             (0x28000080,0x28000081),(0xfffffffc,0x28000080),
                             (0x28000ffc,0x28000080)):
            state=deterministic_selftest_state(1);core=list(state.core);core[4:6]=first,second
            inputs=[replace(state,core=tuple(core))]
            pages=[SrMappedPage(0x28000000,bytes(4096)),SrMappedPage(0,bytes(4096)),
                   SrMappedPage(0xfffff000,bytes(4096))]
            self.compare_observations(pcs,eager,plan,inputs,pages,(1,5,11,None))
            if first%4==second%4==0 and first!=0x28000ffc:
                self.checker.check_arm(pcs,plan,inputs,pages)

    def test_write_through_alternative_keeps_lanes_status_faults_and_cold_entries(self):
        # High-lane values are read repeatedly but a fixed layout's descriptor
        # setup/retirement is too expensive for each short lifetime.
        source = []
        for i in range(7):
            home = 4*i+1
            source += [f'vldr s{home},[r4,#{4*i}]']
            source += [f'vmov s30,s{home}']*3
        source += ['vstr s30,[r5]']
        pcs, results, decoded, bindings = delivery.source_sequence(source)
        eager = Lowering(tuple(results[pc.rva].lines for pc in pcs), tuple(() for _ in pcs), {})
        plan = lower_regions(pcs, eager.bodies, results, decoded=decoded,
            version='region-v2', fp_status_liveness=True, status_bindings=bindings, outline_cold=True)
        self.assertGreater(plan.counts.get('write_through_regions', 0), 0)
        self.assertTrue(any('write-through-fp-registers' in row for row in plan.rules))
        inputs = fp_states(branches=(0,))
        pages = [SrMappedPage(0x28000000, bytes(range(256))*16),
                 SrMappedPage(0x28001000, bytes(4096))]
        self.checker.check_arm(pcs, plan, inputs, pages)
        self.compare_observations(pcs, eager, plan, inputs, pages, (0, 3, 12, 27, None))
        for address, number in ((0x28000081, signal.SIGBUS), (0x28000ffc, signal.SIGSEGV)):
            core = list(inputs[0].core)
            core[4] = address
            observations = self.compare_observations(pcs, eager, plan,
                [replace(inputs[0], core=tuple(core))], pages[:1], (None,))
            self.assertEqual(observations[0].signal_number, number)
        # A patch may jump directly into any retained cold PC with arbitrary
        # scratch state; neither cached addresses nor scalar values are needed.
        for index in (1, 8, 20):
            observed = [self.checker.executor.execute(delivery.executable_plan(
                pcs[index:] if variant is eager else pcs,
                replace(eager, bodies=eager.bodies[index:], rules=eager.rules[index:])
                    if variant is eager else plan,
                cold_entry=None if variant is eager else pcs[index].rva), inputs[:2],
                guest_pc=0x10001000, guest_instruction_size=4, pages=pages)
                for variant in (eager, plan)]
            self.assertEqual(*observed)


if __name__ == '__main__':
    unittest.main()
