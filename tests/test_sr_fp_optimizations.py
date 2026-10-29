"""Independent source checks for lazy status and patchable low-lane regions."""
from dataclasses import replace
from types import SimpleNamespace
from pathlib import Path
import struct
import signal
import tempfile
import unittest

from armport.sr_engine_addresses import cache_region_addresses
from armport.sr_engine_observation import observation_records
from armport.sr_engine_lowering import lower_regions, lowering_contract
from armport.sr_decode import UnsupportedEncoding
from armport.sr_fp_liveness import lower_lazy_status, materialize_status, prove_no_status_readers
from armport.sr_template_core import TemplateContext, TemplateInstance, TemplateResult
from armport.sr_templates_ctl import decode_instance
from armport.sr_templates_fp import emit_fp
from armport.sr_target_exec import (NativeTargetExecutor, assemble_template,
    build_native_executor, deterministic_selftest_state, SrMappedPage)
from armport.sr_vfp_alignment import relax_vfp_alignment
from tools.sr_mod_code_map import build_rows

FP_MODES = tuple((rounding<<22)|(fz<<24)|(dn<<25)
                 for rounding in range(4) for fz in range(2) for dn in range(2))

def pc(word, rva=0x1000):
    return SimpleNamespace(isa='A32', encoding=word.to_bytes(4, 'little'),
                           rva=rva, it_cond=None, size=4)


def arithmetic(register, index):
    # vadd.f32 sN, sN, sN, across even and odd architectural lanes.
    word = 0xee300a00 | (register//2)<<12 | (register%2)<<22
    word |= (register//2)<<16 | (register%2)<<7 | (register//2) | (register%2)<<5
    row = pc(word, 0x1000+index*4)
    instance = TemplateInstance(row.isa, row.encoding, None, {'base_mnemonic': 'vadd'})
    context = TemplateContext.create(row.rva, guest_pc=0x10000000+row.rva)
    return row, emit_fp(instance, context), decode_instance(instance, context.guest_pc)


class FpOptimizationContracts(unittest.TestCase):
    def test_simd_groups_reject_dependencies_and_interior_entries(self):
        data = [arithmetic(r,i) for i,r in enumerate((0,1,2,3,8))]
        pcs=[p for p,_,_ in data]
        results={p.rva:r for p,r,_ in data}
        decoded={p.rva:d for p,_,d in data}
        bodies=[r.lines for _,r,_ in data]
        lowered=lower_regions(pcs,bodies,results,decoded=decoded,version='region-v2',entries={0x1000})
        self.assertEqual(lowered.counts['native_simd_groups'],1)
        self.assertIn('fadd v0.4s, v0.4s, v0.4s',lowered.bodies[0])
        self.assertFalse(any('fpcr' in line for body in lowered.bodies for line in body))
        near=lower_regions(pcs,bodies,results,decoded=decoded,version='region-v2',entries={0x1004})
        self.assertEqual(near.counts.get('native_simd_groups',0),0)
        gapped=[arithmetic(r,i) for i,r in enumerate((0,1,2,2,8))]
        near=lower_regions([p for p,_,_ in gapped],[r.lines for _,r,_ in gapped],
            {p.rva:r for p,r,_ in gapped},decoded={p.rva:d for p,_,d in gapped},version='region-v2')
        self.assertEqual(near.counts.get('native_simd_groups',0),0)

    def test_simd_observation_map_has_precise_before_after_and_cold_spans(self):
        row=dict(rva=0x1000,guest_pc=0x10001000,host_start=0x40,host_end=0xc0,
                 isa='A32',size=4,engine_region=dict(cold_offset=64,observation_offset=48,
                 observation_rva=0x1010,observation_isa='A32',observation_size=4))
        spans=observation_records(row)
        self.assertEqual([(p['host_start'],p['host_end'],p['guest_pc']) for p in spans],
            [(0x40,0x70,0x10001000),(0x70,0x80,0x10001010),(0x80,0xc0,0x10001000)])
        row['engine_region']['observation_offset']=65
        with self.assertRaisesRegex(Exception,'SR_ENGINE_OBSERVATION'):
            observation_records(row)

    def test_reader_proof_uses_decoded_instructions_and_fails_closed(self):
        self.assertEqual(prove_no_status_readers([pc(0xeef1fa10)], [])['decision'], 'PROVED')
        for rows, imports in (([pc(0xeef10a10)], []), ([pc(0xf0000000)], []),
                              ([pc(0xee300a00)], ['fetestexcept']),
                              ([pc(0xeee10a10)], [])):
            self.assertEqual(prove_no_status_readers(rows, imports)['decision'], 'EAGER')

    def test_reader_proof_progress_counts_all_inputs_without_changing_evidence(self):
        rows=[pc(0xeef1fa10),pc(0xeef1fa10),pc(0xeef10a10)]
        events=[]
        expected=prove_no_status_readers(rows,[])
        observed=prove_no_status_readers(rows,[],total=len(rows),
            progress_callback=lambda done,total:events.append((done,total)))
        self.assertEqual(observed,expected)
        self.assertEqual(events[0],(0,3))
        self.assertEqual(events[-1],(3,3))

    def test_partial_status_decode_covers_non_fp_fallbacks_without_admitting_vfp(self):
        from armport.sr_decode_status import excludes_fp_status_access
        for condition in range(15):
            for major in range(8):
                for cp in range(16):
                    word = condition<<28 | major<<25 | cp<<8
                    self.assertEqual(excludes_fp_status_access('A32',word.to_bytes(4,'little')),
                                     major<=5 or cp not in {10,11})
        for word in (0x000867dc,0x3d020821,0x38fac3f9,0x000b50f0):
            proof=prove_no_status_readers([pc(word)],[])
            self.assertEqual(proof['decision'],'PROVED')
            self.assertEqual(proof['status_only_instructions'],1)
        for word in (0xee100a10,0xee100b10,0xf0000000):
            self.assertFalse(excludes_fp_status_access('A32',word.to_bytes(4,'little')))
        self.assertEqual(prove_no_status_readers([pc(0xeef10a10)],[])['decision'],'EAGER')
        self.assertFalse(excludes_fp_status_access('T32',bytes.fromhex('f1ee100a')))

    def test_scalar_deferral_retains_special_operations_and_observation_boundaries(self):
        row, result, instruction = arithmetic(3, 0)
        lines, rule = lower_lazy_status(row, (*result.lines, '// optimizer annotation'), result, instruction)
        self.assertEqual(rule, 'lazy-scalar-status')
        self.assertFalse(any('fpsr' in line or 'fpcr' in line for line in lines))
        for word in (0xeee10a10, 0xeef10a10):
            other = pc(word)
            ins = decode_instance(TemplateInstance('A32', other.encoding, None, {}), 0x10001000)
            emitted = emit_fp(TemplateInstance('A32', other.encoding, None,
                {'base_mnemonic':ins.mnemonic}), TemplateContext.create(1))
            after, rule = lower_lazy_status(other, emitted.lines, emitted, ins)
            self.assertNotEqual(rule, 'lazy-scalar-status')
            self.assertIn('mrs x11, fpsr', after)
        after, rule = lower_lazy_status(row, ('bl target',), None, None)
        self.assertEqual(rule, 'fp-status-observation')
        self.assertLess(after.index('mrs x11, fpsr'), after.index('bl target'))

    def test_address_caching_guards_wrap_and_rejects_changed_bases_and_scratch_aliases(self):
        rows = [pc(0, 0x1000+4*i) for i in range(12)]
        bodies = {i:(f'add w8, w19, #{4*i}', 'add x12, x28, w8, uxtw',
                     'ldr s16, [x12]') for i in range(12)}
        results = {p.rva:TemplateResult(lines=('nop',), writes=frozenset()) for p in rows}
        after, setup, saved = cache_region_addresses(bodies, results, rows, '.Lcold')
        self.assertGreater(saved, 0)
        self.assertIn('lsr x11, x11, #32', setup)
        self.assertIn('cbnz x11, .Lcold', setup)
        self.assertIn('add x4, x28, w19, uxtw', setup)
        self.assertEqual(after[5], ('ldr s16, [x4, #20]',))
        results[rows[4].rva] = TemplateResult(lines=('nop',), writes=frozenset({'r4'}))
        self.assertEqual(cache_region_addresses(bodies, results, rows, '.Lcold'), (bodies, (), 0))

    def test_cached_memory_offsets_keep_encoding_limits_and_address_observers(self):
        rows = [pc(0, 0x1000+4*i) for i in range(12)]
        results = {p.rva:TemplateResult(lines=('nop',), writes=frozenset()) for p in rows}
        for offset, opcode, operand in ((-256,'ldur','s16'), (255,'stur','d17'),
                                       (256,'ldr','d17'), (4092,'str','w3')):
            original = 'str' if opcode in ('str','stur') else 'ldr'
            prefix = (f'{"sub" if offset<0 else "add"} w8, w19, #{abs(offset)}',
                      'add x12, x28, w8, uxtw')
            bodies = {i:(*prefix, f'{original} {operand}, [x12]') for i in range(12)}
            after, setup, _ = cache_region_addresses(bodies, results, rows, '.Lcold')
            self.assertEqual(after[0], (f'{opcode} {operand}, [x4, #{offset}]',))
            self.assertTrue(any('.Lcold' in line for line in setup))
        for offset, observed in ((-257,False), (257,False), (20,True)):
            prefix = (f'{"sub" if offset<0 else "add"} w8, w19, #{abs(offset)}',
                      'add x12, x28, w8, uxtw')
            tail = ('cbz x12, .Lcold', 'ldr d17, [x12]') if observed else ('ldr d17, [x12]',)
            bodies = {i:(*prefix,*tail) for i in range(12)}
            after, _, _ = cache_region_addresses(bodies, results, rows, '.Lcold')
            self.assertEqual(after[0],
                (f'{"sub" if offset<0 else "add"} x12, x4, #{abs(offset)}',*tail))

    def test_address_caching_rejects_stack_and_link_register_writes(self):
        rows = [pc(0, 0x1000+4*i) for i in range(12)]
        for host, guest in (('w27', 'r13'), ('w27', 'w27'), ('w27', 'sp'),
                            ('w10', 'r14'), ('w10', 'w10'), ('w19', 'w19')):
            bodies = {i:(f'add w8, {host}, #{4*i}', 'add x12, x28, w8, uxtw',
                         'ldr s16, [x12]') for i in range(12)}
            results = {p.rva:TemplateResult(lines=('nop',), writes=frozenset()) for p in rows}
            self.assertGreater(cache_region_addresses(bodies, results, rows, '.Lcold')[2], 0)
            results[rows[0].rva] = TemplateResult(lines=('nop',), writes=frozenset({guest}))
            self.assertEqual(cache_region_addresses(bodies, results, rows, '.Lcold'), (bodies, (), 0))

    def test_alignment_option_requires_literal_proof_and_keeps_register_faults(self):
        # Generalize across S/D loads/stores, callee-result registers, SP,
        # multi-register transfers, conditions, and Thumb encodings.
        cases = (('000a92ed', 'vldr', 'A32'), ('000b92ed', 'vldr', 'A32'),
                 ('000a82ed', 'vstr', 'A32'), ('000b82ed', 'vstr', 'A32'),
                 ('002bcbed', 'vstr', 'A32'), ('000a9ded', 'vldr', 'A32'),
                 ('020ab2ec', 'vldmia', 'A32'), ('020aa2ec', 'vstmia', 'A32'),
                 ('020a2ded', 'vpush', 'A32'), ('020abdec', 'vpop', 'A32'),
                 ('000a920d', 'vldr', 'A32'), ('92ed000a', 'vldr', 'T32'))
        for encoding, mnemonic, isa in cases:
            context = TemplateContext.create(7, guest_pc=0x10001000)
            instance = TemplateInstance(isa, bytes.fromhex(encoding), None,
                                        {'base_mnemonic':mnemonic})
            result = emit_fp(instance, context)
            self.assertIsNone(result.trap_code, (encoding, mnemonic))
            self.assertTrue(any('brk #32800' in line for line in result.lines))
            if isa=='T32':
                # The strict decoder does not admit Thumb VFP yet. Emitting a
                # template alone cannot supply an alignment proof.
                with self.assertRaises(UnsupportedEncoding):
                    decode_instance(instance,context.guest_pc)
                self.assertEqual(relax_vfp_alignment(result,None,context),(result,False))
                continue
            instruction = decode_instance(instance, context.guest_pc)
            self.assertEqual(relax_vfp_alignment(result, instruction, context), (result, False))
        for isa, encoding, address in (('A32', '000a9fed', 0x10001000),
                                        ('T32', '9fed000a', 0x10001002)):
            context = TemplateContext.create(7, guest_pc=address)
            instance = TemplateInstance(isa, bytes.fromhex(encoding), None,
                                        {'base_mnemonic':'vldr'})
            result = emit_fp(instance, context)
            if isa=='T32':
                self.assertIn('brk #32800',result.lines)
                with self.assertRaises(UnsupportedEncoding):
                    decode_instance(instance,address)
                self.assertEqual(relax_vfp_alignment(result,None,context),(result,False))
                continue
            instruction = decode_instance(instance, address)
            relaxed, changed = relax_vfp_alignment(result, instruction, context)
            self.assertTrue(changed)
            self.assertFalse(any('brk' in line for line in relaxed.lines))
            invalid = replace(instruction, operands=(instruction.operands[0],
                replace(instruction.operands[1], base=0)))
            self.assertEqual(relax_vfp_alignment(result, invalid, context), (result, False))

    def test_region_alignment_checks_are_hoisted_only_for_one_stable_residue(self):
        from armport.sr_memory_alignment import memory_alignment_guard
        rows = [pc(0, 0x1000+4*i) for i in range(12)]
        results = {p.rva:TemplateResult(lines=('nop',), writes=frozenset()) for p in rows}
        for residue in (0, 1, 2, 3):
            bodies = {i:(f'add w8, w19, #{4*i+residue}', 'add x12, x28, w8, uxtw',
                *memory_alignment_guard(4, TemplateContext.create(i+1, guest_pc=0x10000000+p.rva)),
                'ldr s16, [x12]') for i,p in enumerate(rows)}
            after, setup, saved = cache_region_addresses(bodies, results, rows, '.Lcold')
            self.assertGreater(saved, 0)
            self.assertIn('and w11, w19, #3', setup)
            self.assertIn('cbnz w11, .Lcold', setup)
            if residue:
                self.assertIn(f'eor w11, w11, #{(-residue)&3}', setup)
            self.assertFalse(any('brk #' in line for body in after.values() for line in body))
            # Different residues cannot all be aligned. Keep every exact
            # check rather than accepting only the first access's alignment.
            mixed = dict(bodies)
            mixed[1] = (f'add w8, w19, #{5+residue}', *mixed[1][1:])
            after, setup, _ = cache_region_addresses(mixed, results, rows, '.Lcold')
            self.assertNotIn('and w11, w19, #3', setup)
            self.assertEqual(sum('brk #32800' in body for body in after.values()), len(rows))
            results[rows[3].rva] = TemplateResult(lines=('nop',), writes=frozenset({'r4'}))
            self.assertEqual(cache_region_addresses(bodies, results, rows, '.Lcold'), (bodies, (), 0))
            results[rows[3].rva] = TemplateResult(lines=('nop',), writes=frozenset())

    def test_code_map_retains_v1_and_encodes_checked_cold_entries(self):
        row = dict(guest_pc=0x10001000, host_start=0x100, host_end=0x180,
                   isa='A32', size=4, function='f')
        old, _ = build_rows([row])
        self.assertEqual(struct.unpack_from('<I', old, 4)[0], 1)
        row.update(engine_lowering=dict(version='region-v2', rules=['source-ordered-low-lanes']),
                   engine_region=dict(entry_rva=0x1000,last_rva=0x1000,cold_offset=64))
        summary = dict(version='region-v2', contract=lowering_contract('region-v2'),changed_pc_copies=1)
        new, _ = build_rows([row], engine_lowering=summary)
        self.assertEqual(struct.unpack_from('<I', new, 4)[0], 2)
        self.assertEqual(struct.unpack_from('<2I', new, len(new)-8), (0x10001000,0x140))
        for offset in (0, 3, 128):
            row['engine_region']['cold_offset'] = offset
            with self.assertRaisesRegex(ValueError, 'INVALID_COLD_ENTRY'):
                build_rows([row], engine_lowering=summary)
        row.pop('engine_region')
        with self.assertRaisesRegex(ValueError, 'COLD_ENTRY_REQUIRED'):
            build_rows([row], engine_lowering=summary)

    def test_code_map_admits_coalesced_status_marker_regions_only_with_cold_entries(self):
        # lower_status_runs forms guarded regions whose members carry only
        # status rules; they need the same checked cold entry as other regions.
        row = dict(guest_pc=0x10001000, host_start=0x100, host_end=0x180, isa='A32', size=4, function='f',
                   engine_lowering=dict(version='region-v2', rules=['lazy-scalar-status', 'coalesced-status-marker']),
                   engine_region=dict(entry_rva=0x1000, last_rva=0x1000, cold_offset=64))
        summary = dict(version='region-v2', contract=lowering_contract('region-v2'), changed_pc_copies=1)
        blob, _ = build_rows([row], engine_lowering=summary)
        self.assertEqual(struct.unpack_from('<2I', blob, len(blob)-8), (0x10001000, 0x140))
        row.pop('engine_region')
        with self.assertRaisesRegex(ValueError, 'COLD_ENTRY_REQUIRED'):
            build_rows([row], engine_lowering=summary)
        # A lazy status rewrite alone stays an independent PC without a region.
        row['engine_lowering']['rules'] = ['lazy-scalar-status']
        build_rows([row], engine_lowering=summary)

    def test_scoped_code_map_requires_complete_region_entry_metadata(self):
        row=dict(rva=0x2000,guest_pc=0x12002000,host_start=0x80,host_end=0x100,
            isa='A32',size=4,function='other-owner',
            engine_lowering=dict(version='region-v2',rules=['source-ordered-low-lanes']),
            engine_region=dict(entry_rva=0x2000,last_rva=0x2004,cold_offset=64))
        other={**row,'rva':0x2004,'guest_pc':0x12002004,'host_start':0x100,'host_end':0x180}
        summary=dict(version='region-v2',contract=lowering_contract('region-v2'),changed_pc_copies=2)
        blob,_=build_rows([row,other],engine_lowering=summary,scoped_regions=True)
        self.assertEqual(struct.unpack_from('<I',blob,4)[0],3)
        self.assertEqual(struct.unpack_from('<4I',blob,len(blob)-16),(0x12002004,0x140,0x8c,0xc0))
        with self.assertRaisesRegex(ValueError,'REGION_ENTRY_REQUIRED'):
            build_rows([other],engine_lowering={**summary,'changed_pc_copies':1},scoped_regions=True)
        with self.assertRaisesRegex(ValueError,'REGION_RVA_REQUIRED'):
            build_rows([{k:v for k,v in row.items() if k!='rva'}],
                engine_lowering={**summary,'changed_pc_copies':1},scoped_regions=True)


class FpOptimizationExecution(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.executor = NativeTargetExecutor(build_native_executor(Path(cls.temp.name)/'exec.so'))

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_host_alignment_faults_before_memory_effects_for_unknown_call_result(self):
        context = TemplateContext.create(7, guest_pc=0x10001000)
        # VSTR d18, [r11]: the failing campaign shape, with no PC-specific rule.
        instance = TemplateInstance('A32', bytes.fromhex('002bcbed'), None,
                                    {'base_mnemonic':'vstr'})
        result, _ = relax_vfp_alignment(emit_fp(instance, context),
            decode_instance(instance, context.guest_pc), context)
        page = SrMappedPage(0x28000000, bytes(4096))
        for offset in (1, 2, 3):
            initial = deterministic_selftest_state(offset)
            core = list(initial.core)
            core[11] = page.guest_address+0x80+offset
            state = replace(initial, core=tuple(core))
            observed = self.executor.execute(assemble_template(result), [state],
                guest_pc=context.guest_pc, guest_instruction_size=4, pages=[page])[0]
            self.assertEqual((observed.outcome, observed.signal_number,
                observed.guest_pc, observed.fault_guest_address),
                (3, signal.SIGBUS, context.guest_pc, core[11]))
            self.assertEqual(observed.memory_delta, ())
            self.assertEqual(observed.core[:15], state.core)
            self.assertEqual(observed.vectors, state.vectors)
            self.assertEqual(observed.nzcv, state.nzcv)

    def test_hoisted_alignment_uses_exact_cold_fault_order_and_preserves_flags(self):
        from armport.sr_memory_alignment import memory_alignment_guard
        rows = [pc(0, 0x1000+4*i) for i in range(12)]
        bodies = {i:(*(('mov w0, #17',) if i == 0 else ()),
            f'add w8, w19, #{4*i}', 'add x12, x28, w8, uxtw',
            *memory_alignment_guard(4, TemplateContext.create(i+1, guest_pc=0x10000000+p.rva)),
            'str w0, [x12]') for i,p in enumerate(rows)}
        results = {p.rva:TemplateResult(lines=bodies[i],writes=frozenset({'w0'}) if i == 0 else frozenset())
                   for i,p in enumerate(rows)}
        rewritten, setup, saved = cache_region_addresses(bodies, results, rows, '.Lcold')
        self.assertGreater(saved, 0)
        code = (*setup, *(line for i in range(12) for line in rewritten[i]),
                'b .Ldone', '.Lcold:', *(line for i in range(12) for line in bodies[i]), '.Ldone:')
        assembled = assemble_template(TemplateResult(lines=code))
        page = SrMappedPage(0x28000000,bytes(4096))
        for offset in (0,1,2,3):
            initial = deterministic_selftest_state(offset)
            core = list(initial.core)
            core[4] = page.guest_address+0x80+offset
            state = replace(initial,core=tuple(core))
            observed = self.executor.execute(assembled,[state],guest_pc=0x10001000,
                guest_instruction_size=4,pages=[page])[0]
            core[0] = 17
            self.assertEqual(observed.core[:15],tuple(core))
            self.assertEqual(observed.nzcv,state.nzcv)
            if offset:
                self.assertEqual((observed.outcome,observed.signal_number,
                    observed.guest_pc,observed.fault_guest_address),
                    (3,signal.SIGBUS,0x10001000,core[4]))
                self.assertEqual(observed.memory_delta,())
            else:
                self.assertEqual(observed.outcome,1)
                self.assertEqual(tuple(observed.memory_delta),tuple((core[4]+4*i,17) for i in range(12)))

    def test_signal_recovery_restores_callers_fpcr_and_fpsr(self):
        import ctypes
        import subprocess
        root=Path(self.temp.name)
        source=root/'fp_environment.c'
        source.write_text('void read_fp_environment(unsigned long *out) {'
            '__asm__ volatile("mrs %0, fpcr\\n\\tmrs %1, fpsr" : "=r"(out[0]), "=r"(out[1]));}\n')
        lib=root/'fp_environment.so'
        subprocess.run(['gcc','-shared','-fPIC',str(source),'-o',str(lib)],check=True)
        probe=ctypes.CDLL(str(lib)).read_fp_environment
        probe.argtypes=[ctypes.POINTER(ctypes.c_ulong)]
        before=(ctypes.c_ulong*2)()
        probe(before)
        state=replace(deterministic_selftest_state(0),fpscr=(3<<22)|(1<<24)|(1<<25)|0x1f)
        for lines in (('nop',),('brk #0x5350',)):
            self.executor.execute(assemble_template(TemplateResult(lines=lines)),[state],
                guest_pc=0x10001000,guest_instruction_size=4)
            after=(ctypes.c_ulong*2)()
            probe(after)
            self.assertEqual(tuple(after),tuple(before))

    def test_simd_matches_source_outputs_flags_and_atomic_interrupt_snapshots(self):
        import unicorn
        from unicorn import arm_const
        from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
        source=unicorn.Uc(unicorn.UC_ARCH_ARM,unicorn.UC_MODE_ARM)
        source.mem_map(0x10001000,4096)
        data=[arithmetic(r,i) for i,r in enumerate((0,1,2,3,8))]
        pcs=[p for p,_,_ in data]
        results={p.rva:r for p,r,_ in data}
        decoded={p.rva:d for p,_,d in data}
        source.mem_write(0x10001000,b''.join(p.encoding for p in pcs))
        states=[replace(deterministic_selftest_state(i),fpscr=mode|0x60000080,
                        vectors=struct.pack('<I',bits)*64)
                for i,(mode,bits) in enumerate((m,b) for m in FP_MODES
                    for b in (0x3f800001,0x7f7fffff,1,0x80000000,0x7fc12345,0x7f812345))]
        def reference(state,count):
            source.reg_write(arm_const.UC_ARM_REG_CPSR,0x10|state.nzcv<<28)
            source.reg_write(arm_const.UC_ARM_REG_FPEXC,0x40000000)
            source.reg_write(arm_const.UC_ARM_REG_FPSCR,state.fpscr)
            for q in range(16):
                source.reg_write(getattr(arm_const,f'UC_ARM_REG_Q{q}'),
                    int.from_bytes(state.vectors[q*16:q*16+16],'little'))
            if count: source.emu_start(0x10001000,0x10001000+4*count,count=count)
            vectors=b''.join(source.reg_read(getattr(arm_const,f'UC_ARM_REG_Q{q}')).to_bytes(16,'little') for q in range(16))
            return vectors,source.reg_read(arm_const.UC_ARM_REG_FPSCR)
        for lazy in (False,True):
            lowered=lower_regions(pcs,[r.lines for _,r,_ in data],results,decoded=decoded,
                                  version='region-v2',fp_status_liveness=lazy)
            self.assertEqual(lowered.counts['native_simd_groups'],1)
            for cold in (False,True):
                code=[]
                for p,body in zip(pcs,lowered.bodies):
                    bound=tuple('adr x11, .Lpolicy' if line.startswith('adrp x11, :got:sr_rt_region_cache_enabled')
                        else 'nop' if ':got_lo12:sr_rt_region_cache_enabled' in line else line for line in body)
                    code.extend((f'.Lg_{p.rva:08x}:',*bound,f'.Lge_{p.rva:08x}:'))
                code.extend((*materialize_status('.Lobserved'),'b .Lafter_policy',
                    '.Lpolicy:',f'.word {0 if cold else 1}', '.Lafter_policy:'))
                assembled=assemble_template(TemplateResult(lines=tuple(code)))
                actual=self.executor.execute(assembled,states,guest_pc=0x10001000,guest_instruction_size=4)
                for state,observation in zip(states,actual):
                    self.assertEqual(observation.outcome,1)
                    self.assertEqual((observation.vectors,observation.fpscr),reference(state,5),
                                     (hex(state.fpscr),hex(struct.unpack_from('<I',state.vectors)[0]),lazy,cold))
                    self.assertEqual(observation.nzcv,state.nzcv)
                if cold: continue
                vector=next(ins for ins in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(assembled.code,0)
                            if ins.mnemonic=='fadd' and ins.op_str.startswith('v0.4s'))
                for offset,completed in ((vector.address,0),(vector.address+4,4)):
                    # A synchronous checkpoint at either side of the atomic
                    # write exercises the same snapshot materialization as a signal.
                    code=bytearray(assembled.code)
                    code[offset:offset+4]=struct.pack('<I',0xd4200000 | (0x5350<<5))
                    interrupted=self.executor.execute(replace(assembled,code=bytes(code)),states,
                        guest_pc=0x10001000,guest_instruction_size=4)
                    for state,observation in zip(states,interrupted):
                        self.assertNotEqual(observation.outcome,1)
                        self.assertEqual((observation.vectors,observation.fpscr),reference(state,completed),
                            (hex(state.fpscr),hex(struct.unpack_from('<I',state.vectors)[0]),offset,completed))
                        self.assertEqual(observation.nzcv,state.nzcv)

    def test_scattered_simd_retirement_and_each_scatter_snapshot_match_arm(self):
        import unicorn
        from unicorn import arm_const
        from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
        from armport.sr_engine_simd import lower_simd_regions
        for registers in ((0,3,12,31,8), (7,5,6,4,8)):
            data=[arithmetic(r,i) for i,r in enumerate(registers)]
            pcs=[p for p,_,_ in data]
            results={p.rva:r for p,r,_ in data}
            decoded={p.rva:d for p,_,d in data}
            bodies,_,_,counts=lower_simd_regions(pcs,[r.lines for _,r,_ in data],results,decoded,set(),lazy=True)
            lowered=SimpleNamespace(bodies=bodies,counts=counts)
            self.assertEqual(lowered.counts.get('native_simd_groups'),1)
            self.assertEqual(lowered.counts.get('native_simd_pending_groups',0),int(registers[0]==0))
            lines=[]
            for p,body in zip(pcs,lowered.bodies):
                bound=tuple('adr x11, .Lpolicy' if line.startswith('adrp x11, :got:sr_rt_region_cache_enabled')
                    else 'nop' if ':got_lo12:sr_rt_region_cache_enabled' in line else line for line in body)
                lines.extend((f'.Lg_{p.rva:08x}:',*bound,f'.Lge_{p.rva:08x}:'))
            lines.extend((*materialize_status('.Lobserved'),'b .Lafter_policy',
                '.Lpolicy:', '.word 1', '.Lafter_policy:'))
            assembled=assemble_template(TemplateResult(lines=tuple(lines)))
            states=[]
            bits=(0x3f800001,0x7f800001,0x7f800000,0xff800000,1,0x7f7fffff,0x80000000)
            for mode in FP_MODES:
                for seed in range(3):
                    states.append(replace(deterministic_selftest_state(seed),fpscr=mode|0x60000080,
                        vectors=struct.pack('<64I',*(bits[(lane+seed)%len(bits)] for lane in range(64)))))
            def reference(state,count):
                source=unicorn.Uc(unicorn.UC_ARCH_ARM,unicorn.UC_MODE_ARM)
                source.mem_map(0x10001000,4096)
                source.mem_write(0x10001000,b''.join(p.encoding for p in pcs))
                source.reg_write(arm_const.UC_ARM_REG_CPSR,0x10|state.nzcv<<28)
                source.reg_write(arm_const.UC_ARM_REG_FPEXC,0x40000000)
                source.reg_write(arm_const.UC_ARM_REG_FPSCR,state.fpscr)
                for q in range(16):
                    source.reg_write(getattr(arm_const,f'UC_ARM_REG_Q{q}'),int.from_bytes(state.vectors[q*16:q*16+16],'little'))
                if count: source.emu_start(0x10001000,0x10001000+4*count,count=count)
                vectors=b''.join(source.reg_read(getattr(arm_const,f'UC_ARM_REG_Q{q}')).to_bytes(16,'little') for q in range(16))
                return vectors,source.reg_read(arm_const.UC_ARM_REG_FPSCR)
            observed=self.executor.execute(assembled,states,guest_pc=0x10001000,guest_instruction_size=4)
            for state,actual in zip(states,observed):
                self.assertEqual(actual.outcome,1)
                self.assertEqual((actual.vectors,actual.fpscr),reference(state,5))
            if registers[0] != 0:
                continue
            instructions=list(Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(assembled.code,0))
            first=next(i for i,ins in enumerate(instructions) if ins.mnemonic=='fadd')
            retire=next(i for i in range(first+1,len(instructions))
                        if instructions[i].mnemonic=='str' and instructions[i].op_str=='w11, [x15, #0xc]')
            # Every instruction boundary from before arithmetic to after the
            # final lane write must show either the entire old or new group.
            for i in range(first,retire+6):
                offset=instructions[i].address
                code=bytearray(assembled.code)
                code[offset:offset+4]=struct.pack('<I',0xd4200000|(0x5350<<5))
                interrupted=self.executor.execute(replace(assembled,code=bytes(code)),states,
                    guest_pc=0x10001000,guest_instruction_size=4)
                for state,actual in zip(states,interrupted):
                    self.assertEqual((actual.vectors,actual.fpscr),reference(state,0 if i<=retire else 4),
                                     (hex(state.fpscr),i,retire))
                    self.assertEqual(actual.nzcv,state.nzcv)

    def test_simd_gathers_distinct_sources_and_double_precision_match_arm(self):
        import subprocess
        import unicorn
        from unicorn import arm_const
        from elftools.elf.elffile import ELFFile
        from armport.sr_engine_ir import Lowering
        from armport.sr_engine_simd import lower_simd_regions
        cases = (
            ('vsub.f32 s4, s16, s24', 'vsub.f32 s5, s20, s28',
             'vsub.f32 s6, s18, s26', 'vsub.f32 s7, s22, s30', 'vadd.f32 s8, s8, s8'),
            ('vdiv.f64 d8, d20, d24', 'vdiv.f64 d9, d22, d26', 'vadd.f64 d10, d10, d10'),
        )
        for operations in cases:
            path=Path(self.temp.name)/'gather.s'
            path.write_text('.syntax unified\n.fpu neon-vfpv4\n.arm\n.text\n'+'\n'.join(operations)+'\n')
            subprocess.run(['arm-linux-gnueabihf-as','-o',str(path.with_suffix('.o')),str(path)],check=True)
            with path.with_suffix('.o').open('rb') as handle:
                source_code=ELFFile(handle).get_section_by_name('.text').data()
            pcs=[pc(int.from_bytes(source_code[i:i+4],'little'),0x1000+i) for i in range(0,len(source_code),4)]
            instances=[TemplateInstance('A32',p.encoding,None,{'base_mnemonic':operation.split('.')[0]})
                       for p,operation in zip(pcs,operations)]
            results={p.rva:emit_fp(ins,TemplateContext.create(i,guest_pc=0x10000000+p.rva))
                     for i,(p,ins) in enumerate(zip(pcs,instances))}
            decoded={p.rva:decode_instance(ins,0x10000000+p.rva) for p,ins in zip(pcs,instances)}
            # Exercise SIMD itself even when the production cost model now
            # selects a cheaper scalar layout for these scattered operands.
            bodies,rules,regions,counts=lower_simd_regions(pcs,
                [results[p.rva].lines for p in pcs],results,decoded,set(),lazy=True)
            lowered=Lowering(bodies,tuple(rules.get(i,()) for i in range(len(pcs))),counts,regions)
            self.assertEqual(lowered.counts.get('native_simd_groups'),1)
            code=[]
            for p,body in zip(pcs,lowered.bodies):
                bound=tuple('adr x11, .Lpolicy' if line.startswith('adrp x11, :got:sr_rt_region_cache_enabled')
                    else 'nop' if ':got_lo12:sr_rt_region_cache_enabled' in line else line for line in body)
                code.extend((f'.Lg_{p.rva:08x}:',*bound,f'.Lge_{p.rva:08x}:'))
            code.extend((*materialize_status('.Lobserved'),'b .Lafter_policy','.Lpolicy:','.word 1','.Lafter_policy:'))
            assembled=assemble_template(TemplateResult(lines=tuple(code)))
            states=[replace(deterministic_selftest_state(seed),fpscr=mode|0x60000080,
                vectors=struct.pack('<32d',*(i*0.75-10.25+seed/16 for i in range(32))))
                for mode in FP_MODES for seed in range(3)]
            actual=self.executor.execute(assembled,states,guest_pc=0x10001000,guest_instruction_size=4)
            source=unicorn.Uc(unicorn.UC_ARCH_ARM,unicorn.UC_MODE_ARM)
            source.mem_map(0x10001000,4096)
            source.mem_write(0x10001000,source_code)
            for state,observed in zip(states,actual):
                source.reg_write(arm_const.UC_ARM_REG_CPSR,0x10|state.nzcv<<28)
                source.reg_write(arm_const.UC_ARM_REG_FPEXC,0x40000000)
                source.reg_write(arm_const.UC_ARM_REG_FPSCR,state.fpscr)
                for q in range(16):
                    source.reg_write(getattr(arm_const,f'UC_ARM_REG_Q{q}'),int.from_bytes(state.vectors[16*q:16*q+16],'little'))
                source.emu_start(0x10001000,0x10001000+len(source_code),count=len(pcs))
                expected=b''.join(source.reg_read(getattr(arm_const,f'UC_ARM_REG_Q{q}')).to_bytes(16,'little') for q in range(16))
                self.assertEqual(observed.outcome,1)
                self.assertEqual(observed.vectors,expected,hex(state.fpscr))
                self.assertEqual(observed.fpscr,source.reg_read(arm_const.UC_ARM_REG_FPSCR))
                self.assertEqual(observed.nzcv,state.nzcv)

    def test_regions_and_lazy_status_match_independent_arm_flags_and_every_vector_lane(self):
        import unicorn
        from unicorn import arm_const
        source = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
        source.mem_map(0x10001000,4096)
        for register in (0,3,12,31):
            data = [arithmetic(register,i) for i in range(12)]
            pcs = [item[0] for item in data]
            results = {p.rva:r for p,r,_ in data}
            decoded = {p.rva:d for p,_,d in data}
            bodies = [r.lines for _,r,_ in data]
            lowered = lower_regions(pcs,bodies,results,decoded=decoded,version='region-v2',entries={0x1000})
            self.assertEqual(lowered.counts['promoted_regions'],1)
            source_code = b''.join(p.encoding for p in pcs)
            source.mem_write(0x10001000,source_code)
            source.ctl_remove_cache(0x10001000,0x10001000+len(source_code))
            states = []
            for mode in FP_MODES:
                for bits in (0x3f800001, 0x7f7fffff, 0x00000001, 0x80000000, 0x7fc12345, 0x7f812345):
                    state = deterministic_selftest_state(len(states))
                    states.append(replace(state, fpscr=mode|0x60000000|0x80,
                                          vectors=struct.pack('<I',bits)*64))
            for kind in ('lazy','region','cold'):
                code = []
                for p,original in zip(pcs,bodies):
                    body = (lower_lazy_status(p,original,results[p.rva],decoded[p.rva])[0]
                            if kind == 'lazy' else lowered.bodies[pcs.index(p)])
                    # Bind the external policy word locally; all executable
                    # arithmetic, fallback and status instructions stay intact.
                    body = tuple('adr x11, .Lpolicy' if line.startswith('adrp x11, :got:sr_rt_region_cache_enabled')
                        else 'nop' if ':got_lo12:sr_rt_region_cache_enabled' in line else line for line in body)
                    code.extend((f'.Lg_{p.rva:08x}:', *body, f'.Lge_{p.rva:08x}:'))
                code.extend((*materialize_status('.Lobserved'),'b .Lafter_policy',
                             '.Lpolicy:',f'.word {0 if kind == "cold" else 1}', '.Lafter_policy:'))
                observations = self.executor.execute(assemble_template(TemplateResult(lines=tuple(code))),
                    states,guest_pc=0x10001000,guest_instruction_size=4)
                for state, actual in zip(states,observations):
                    source.reg_write(arm_const.UC_ARM_REG_CPSR,0x10|state.nzcv<<28)
                    source.reg_write(arm_const.UC_ARM_REG_FPEXC,0x40000000)
                    source.reg_write(arm_const.UC_ARM_REG_FPSCR,state.fpscr)
                    for q in range(16):
                        source.reg_write(getattr(arm_const,f'UC_ARM_REG_Q{q}'),int.from_bytes(state.vectors[16*q:16*q+16],'little'))
                    source.emu_start(0x10001000,0x10001000+len(source_code),count=len(pcs))
                    expected = b''.join(source.reg_read(getattr(arm_const,f'UC_ARM_REG_Q{q}')).to_bytes(16,'little') for q in range(16))
                    with self.subTest(register=register,kind=kind,mode=state.fpscr):
                        self.assertEqual(actual.outcome,1)
                        self.assertEqual(actual.vectors,expected)
                        self.assertEqual(actual.fpscr,source.reg_read(arm_const.UC_ARM_REG_FPSCR))
                        self.assertEqual(actual.nzcv,state.nzcv)
