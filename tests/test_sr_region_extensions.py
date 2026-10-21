"""Bounded independent ARM checks for region-v2 extensions."""
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
import struct
import re
import subprocess
import tempfile
import unittest

from elftools.elf.elffile import ELFFile

from armport.sr_engine_dag import lower_dag_regions
from armport.sr_engine_lowering import lower_regions
from armport.sr_engine_intrinsics import IntrinsicContract,native_body
from armport.sr_fp_liveness import materialize_status
from armport.sr_template_core import TemplateInstance, TemplateContext, TemplateResult
from armport.sr_templates_ctl import decode_instance
from armport.sr_templates_fp import emit_fp
from armport.sr_target_exec import (NativeTargetExecutor,assemble_template,
    build_native_executor,deterministic_selftest_state,SrMappedPage)


def instructions(lines):
    with tempfile.TemporaryDirectory() as directory:
        source=Path(directory)/'arm.s';obj=source.with_suffix('.o')
        source.write_text('.syntax unified\n.arch armv7-a\n.fpu neon-vfpv4\n.arm\n.text\n'+'\n'.join(lines)+'\nnop\n')
        subprocess.run(['arm-linux-gnueabihf-as','-o',str(obj),str(source)],
                       check=True,capture_output=True)
        with obj.open('rb') as stream:
            code=ELFFile(stream).get_section_by_name('.text').data()
    pcs=[];results={};decoded={}
    for offset in range(0,len(code),4):
        pc=SimpleNamespace(rva=0x1000+offset,isa='A32',size=4,
                           encoding=code[offset:offset+4],it_cond=None)
        instance=TemplateInstance('A32',pc.encoding,None,{})
        ins=decode_instance(instance,0x10000000+pc.rva)
        instance=replace(instance,form_key={'base_mnemonic':ins.mnemonic})
        result=(TemplateResult(lines=('nop',)) if ins.mnemonic=='nop' else
                emit_fp(instance,TemplateContext.create(pc.rva,guest_pc=0x10000000+pc.rva)))
        pcs.append(pc);results[pc.rva]=result;decoded[pc.rva]=ins
    return pcs,results,decoded


class RegionExtensions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory=tempfile.TemporaryDirectory()
        cls.executor=NativeTargetExecutor(build_native_executor(Path(cls.directory.name)/'exec.so'))

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def test_compare_vmrs_region_preserves_exact_status_and_cold_entries(self):
        import unicorn
        from unicorn import arm_const as arm
        pcs,results,decoded=instructions(['vcmpe.f32 s3,s7','vmrs APSR_nzcv,fpscr'])
        lowered=lower_regions(pcs,[results[p.rva].lines for p in pcs],results,
                              decoded=decoded,version='region-v2',fp_status_liveness=True)
        self.assertEqual(lowered.counts.get('compare_pairs'),1)
        values=(0,0x80000000,1,0x3f800000,0x7f800000,0x7fc12345,0x7f812345)
        states=[replace(deterministic_selftest_state(i),fpscr=mode|0x60000080,
            vectors=struct.pack('<64I',*(values[(n+i)%len(values)] for n in range(64))))
            for mode in (0,0x1000000,0x2000000,0x3c00000) for i in range(len(values))]
        source=unicorn.Uc(unicorn.UC_ARCH_ARM,unicorn.UC_MODE_ARM)
        source.mem_map(0x10001000,4096);source.mem_write(0x10001000,b''.join(p.encoding for p in pcs))
        expected=[]
        for s in states:
            source.reg_write(arm.UC_ARM_REG_CPSR,0x10|s.nzcv<<28)
            source.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
            source.reg_write(arm.UC_ARM_REG_FPSCR,s.fpscr)
            for q in range(16):source.reg_write(getattr(arm,f'UC_ARM_REG_Q{q}'),
                int.from_bytes(s.vectors[16*q:16*q+16],'little'))
            source.emu_start(0x10001000,0x10001000+len(pcs)*4,count=len(pcs))
            expected.append((source.reg_read(arm.UC_ARM_REG_FPSCR),source.reg_read(arm.UC_ARM_REG_CPSR)>>28))
        for cold in (False,True):
            lines=[]
            for p,body in zip(pcs,lowered.bodies):
                body=tuple('adr x11, .Lpolicy' if line.startswith('adrp x11, :got:sr_rt_region_cache_enabled')
                    else 'nop' if ':got_lo12:sr_rt_region_cache_enabled' in line else line for line in body)
                lines.extend((f'.Lg_{p.rva:08x}:',*body,f'.Lge_{p.rva:08x}:'))
            lines.extend((*materialize_status('.Lstatus'),'b .Ldone','.Lpolicy:',
                          f'.word {int(not cold)}','.Ldone:'))
            seen=self.executor.execute(assemble_template(TemplateResult(lines=tuple(lines))),states,
                guest_pc=0x10001000,guest_instruction_size=4)
            for s,actual,want in zip(states,seen,expected):
                self.assertEqual(actual.outcome,1)
                self.assertEqual((actual.fpscr,actual.nzcv),want)
                self.assertEqual(actual.vectors,s.vectors)
        blocked=lower_regions(pcs,[results[p.rva].lines for p in pcs],results,
            decoded=decoded,version='region-v2',entries={pcs[1].rva})
        self.assertEqual(blocked.counts.get('compare_pairs',0),0)

    def test_native_helper_primitives_division_conversion_and_exceptions(self):
        for signed in (False,True):
            contract=IntrinsicContract('sdiv32' if signed else 'udiv32','sr_f_10001000',frozenset(),source_bound=True,
                preserved_clobbers=frozenset({'r1','r2','r3','r12','nzcv'}))
            code=native_body(contract,slow='.Lslow')
            built=assemble_template(TemplateResult(lines=(*code,'b .Ldone','.Lslow:',
                'mov w0, #123','.Ldone:')))
            pairs=((0,1),(9,2),(0xffffffff,7),(0x80000000,3),(0x7fffffff,0xffffffff),(42,0),(0x80000000,0xffffffff))
            states=[]
            for i,(a,b) in enumerate(pairs):
                s=deterministic_selftest_state(i)
                states.append(replace(s,core=(a,b,*s.core[2:])))
            actual=self.executor.execute(built,states,guest_pc=0x10001000,guest_instruction_size=4)
            for s,o,(a,b) in zip(states,actual,pairs):
                fallback=not b or signed and (a,b)==(0x80000000,0xffffffff)
                if fallback:want=123
                else:
                    left=a-(1<<32) if signed and a>>31 else a
                    right=b-(1<<32) if signed and b>>31 else b
                    want=((abs(left)//abs(right))*(-1 if (left<0)!=(right<0) else 1))&0xffffffff
                self.assertEqual(o.outcome,1)
                self.assertEqual(o.core[0],want)
                self.assertEqual(o.core[1:15],s.core[1:])
                self.assertEqual((o.fpscr,o.nzcv,o.vectors),(s.fpscr,s.nzcv,s.vectors))
        contract=IntrinsicContract('s64-to-f32','sr_f_10002000',frozenset(),source_bound=True,
            preserved_clobbers=frozenset({'r1','r2','r3','r12','nzcv'}))
        built=assemble_template(TemplateResult(lines=(*native_body(contract,slow='.Lslow_conversion'),
            'b .Lconversion_done','.Lslow_conversion:','mov w0, #123','.Lconversion_done:')))
        for value in (0,1,-1,(1<<24)+1,(1<<53)+1,(1<<63)-1,-(1<<63)):
            for mode in (0,0x3000000,0x3c00000,0x100):
                s=deterministic_selftest_state(5)
                s=replace(s,core=(value&0xffffffff,(value>>32)&0xffffffff,*s.core[2:]),fpscr=mode|0x60000080)
                o=self.executor.execute(built,[s],guest_pc=0x10001000,guest_instruction_size=4)[0]
                # These boundary inputs have an independently exact RNE float
                # representation via integer powers and a separately rounded
                # 24-bit significand (no double-rounding reference).
                magnitude=abs(value);shift=max(0,magnitude.bit_length()-24)
                q,rem=divmod(magnitude,1<<shift)
                if shift and (rem>(1<<(shift-1)) or rem==(1<<(shift-1)) and q&1):q+=1
                rounded=(-q if value<0 else q)*(1<<shift)
                want=struct.unpack('<I',struct.pack('<f',rounded))[0]
                self.assertEqual(o.core[0],123 if mode&0xc09f00 else want)
                self.assertEqual((o.fpscr,o.nzcv,o.vectors),(s.fpscr,s.nzcv,s.vectors))

    def test_region_intrinsic_wiring_is_source_bound_and_keeps_complete_cold_call(self):
        pcs=[SimpleNamespace(rva=0x1000+4*i,size=4,isa='A32') for i in range(3)]
        call=TemplateResult(lines=('bl sr_f_10002000',),control_kind='call')
        results={pcs[0].rva:call}
        bodies=[call.lines,('nop',),('nop',)]
        for operation in ('sdiv32','s64-to-f32','memcpy','memset'):
            contract=IntrinsicContract(operation,'sr_f_10002000',frozenset(),source_bound=True,
                preserved_clobbers=frozenset({'r1','r2','r3','r12','nzcv'}))
            # A preceding source MOV supplies a bounded memory count.
            from armport.sr_decode import Reg,Imm
            results[pcs[0].rva]=TemplateResult(lines=('mov w2, #16',),writes=frozenset({'r2'}))
            results[pcs[1].rva]=call
            decoded={pcs[0].rva:SimpleNamespace(conditional=False,control=None,
                operands=(Reg(2),Imm(16)),mnemonic='mov')}
            local_bodies=[('mov w2, #16',),call.lines,('nop',)]
            lowered=lower_regions(pcs,local_bodies,results,decoded=decoded,version='region-v2',
                                  intrinsic_contracts={'sr_f_10002000':contract})
            self.assertEqual(lowered.counts.get('native_intrinsic_calls'),1)
            self.assertEqual(lowered.regions[1]['cold_symbol'],'sr_region_cold_00001004')
            self.assertEqual(lowered.bodies[1][-1],'bl sr_f_10002000')
            self.assertIn('native-intrinsic:'+operation,lowered.rules[1])
        with self.assertRaisesRegex(Exception,'source-bound'):
            lower_regions(pcs,bodies,{pcs[0].rva:call},version='region-v2',
                intrinsic_contracts={'sr_f_10002000':replace(contract,source_bound=False)})

    def test_fixed_memory_intrinsics_keep_ranges_guest_state_and_cross_page_fallback(self):
        data=bytes(range(256))*32
        for operation,count in (('memcpy',0),('memcpy',7),('memcpy',37),('memcpy',255),
                                ('memset',31),('memset',256)):
            contract=IntrinsicContract(operation,'sr_f_10002000',frozenset(),source_bound=True,
                preserved_clobbers=frozenset({'r1','r2','r3','r12','nzcv'}))
            body=native_body(contract,count=count,slow='.Lslow')
            # Bind the permission-table lookup to a local read/write bitmap;
            # keep the page, overlap and range guards and every real transfer.
            bound=[]
            for line in body:
                if line=='adrp x11, :got:sr_rt_window_permissions':line='adr x11, .Lbits'
                elif ':got_lo12:sr_rt_window_permissions' in line:line='nop'
                elif line in ('ldr x11, [x11, #0]','ldr x11, [x11, #8]'):line='nop'
                bound.append(line)
            built=assemble_template(TemplateResult(lines=(*bound,'b .Ldone','.Lslow:',
                'mov w0, #0xabc','b .Ldone','.p2align 3','.Lbits:','.quad -1','.Ldone:')))
            for destination in (0x2100,0x2ff0):
                state=deterministic_selftest_state(6)
                source=0x2800 if operation=='memcpy' else 0x91
                state=replace(state,core=(destination,source,count,*state.core[3:]))
                actual=self.executor.execute(built,[state],guest_pc=0x10001000,guest_instruction_size=4,
                    pages=[SrMappedPage(0x2000,data)])[0]
                fallback=count and destination%4096+count>4096
                expected=bytearray(data)
                if not fallback:
                    expected[destination-0x2000:destination-0x2000+count]=(
                        data[source-0x2000:source-0x2000+count] if operation=='memcpy' else bytes([source])*count)
                delta=tuple((0x2000+i,value) for i,value in enumerate(expected) if value!=data[i])
                self.assertEqual(actual.outcome,1)
                self.assertEqual(tuple(actual.memory_delta),delta,(operation,count,destination))
                self.assertEqual(actual.core[:15],(0xabc if fallback else destination,*state.core[1:]))
                self.assertEqual((actual.vectors,actual.fpscr,actual.nzcv),
                                 (state.vectors,state.fpscr,state.nzcv))

    def test_simd_dag_matches_independent_arm_and_atomic_snapshots(self):
        import unicorn
        from unicorn import arm_const as arm
        from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
        for kind,reuse in (('s',False),('d',False),('s',True),('d',True),('s','overwrite'),('d','overwrite')):
            width=4 if kind=='s' else 2
            lines=[f'{op}.f{32 if kind=="s" else 64} {kind}{lane}, {kind}{left+lane}, {kind}{right}'
                   for op,left,right in (('vmul',8,12),('vadd',0,16),
                                         ('vmul',0,13),('vadd',0,17))
                   for lane in range(width)]
            if reuse:
                lines=[f'{op}.f{32 if kind=="s" else 64} {kind}{dest+lane}, '
                       f'{kind}{lane*(4 if kind=="s" else 2)}, {kind}{right+lane}'
                       for op,dest,right in (('vmul',0 if reuse=='overwrite' else 16,24),('vadd',20,28)) for lane in range(width)]
                from armport.sr_engine_dag import _schedule
                from armport.sr_engine_ir import _scalar_graph
                from armport.sr_range_optimizer import count_instructions
                p,r,_=instructions(lines)
                shapes=[_scalar_graph(r[pc.rva]) for pc in p[:-1]]
                retained=_schedule(shapes,cache_gathers=True)
                uncached=_schedule(shapes,cache_gathers=False)
                if reuse is True:
                    self.assertLess(count_instructions(retained[0]),count_instructions(uncached[0]))
            pcs,results,decoded=instructions(lines)
            raw=b''.join(p.encoding for p in pcs)
            source=unicorn.Uc(unicorn.UC_ARCH_ARM,unicorn.UC_MODE_ARM)
            source.mem_map(0x10001000,4096);source.mem_write(0x10001000,raw)
            values=(0x3f800001,0x7f800001,0xff800000,1,0x7f7fffff,0x80000000)
            states=[]
            for mode in ((r<<22)|(fz<<24)|(dn<<25)
                         for r in range(4) for fz in range(2) for dn in range(2)):
                for seed in range(3):
                    vector=struct.pack('<64I',*(values[(i+seed)%len(values)] for i in range(64)))
                    states.append(replace(deterministic_selftest_state(seed),vectors=vector,
                                          fpscr=mode|0x60000080))
            def reference(state,count):
                source.reg_write(arm.UC_ARM_REG_CPSR,0x10|state.nzcv<<28)
                source.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
                source.reg_write(arm.UC_ARM_REG_FPSCR,state.fpscr)
                for q in range(16):
                    source.reg_write(getattr(arm,f'UC_ARM_REG_Q{q}'),
                        int.from_bytes(state.vectors[16*q:16*q+16],'little'))
                if count:source.emu_start(0x10001000,0x10001000+4*count,count=count)
                vector=b''.join(source.reg_read(getattr(arm,f'UC_ARM_REG_Q{q}')).to_bytes(16,'little')
                                for q in range(16))
                return vector,source.reg_read(arm.UC_ARM_REG_FPSCR)
            for lazy in (False,True):
                bodies,_,regions,counts=lower_dag_regions(pcs,[results[p.rva].lines for p in pcs],
                    results,decoded,set(),lazy=lazy)
                self.assertEqual(counts.get('native_simd_dag_regions'),1)
                for cold in (False,True):
                    assembly=[]
                    for p,body in zip(pcs,bodies):
                        body=tuple('adr x11, .Lpolicy' if line.startswith('adrp x11, :got:sr_rt_region_cache_enabled')
                            else 'nop' if ':got_lo12:sr_rt_region_cache_enabled' in line else line for line in body)
                        assembly.extend((f'.Lg_{p.rva:08x}:',*body,f'.Lge_{p.rva:08x}:'))
                    addressed_loads = [line for line in assembly if line.startswith('adrp x16, .Lsr_dag_')]
                    self.assertTrue(addressed_loads, 'DAG literals must use range-safe page addresses')
                    # This simulator template has an explicit no-relocation contract.
                    # The generated ADRP/LDR pair is range-checked in production
                    # emission; use equivalent short literal loads here to execute
                    # the same register/data behavior in the independent oracle.
                    executable=[]
                    for line in assembly:
                        if line.startswith('adrp x16, .Lsr_dag_'):
                            continue
                        match=re.fullmatch(r'ldr (\w+), \[x16, :lo12:(\.Lsr_dag_[A-Za-z0-9_]+)(\+8)?\]',line)
                        executable.append(f'ldr {match[1]}, {match[2]}{match[3] or ""}' if match else line)
                    assembly=executable
                    assembly.extend((*materialize_status('.Lend_status'),'b .Lend',
                                     '.Lpolicy:',f'.word {int(not cold)}','.Lend:'))
                    built=assemble_template(TemplateResult(lines=tuple(assembly)))
                    observed=self.executor.execute(built,states,guest_pc=0x10001000,guest_instruction_size=4)
                    expected=[reference(s,len(pcs)) for s in states]
                    for state,actual,want in zip(states,observed,expected):
                        self.assertEqual(actual.outcome,1,(kind,lazy,cold,actual.signal_number,actual.trap_code))
                        self.assertEqual((actual.vectors,actual.fpscr),want,(kind,lazy,cold,hex(state.fpscr)))
                        self.assertEqual(actual.nzcv,state.nzcv)
                        self.assertEqual(actual.core[:15],state.core)
                    if cold or not lazy:continue
                    ins=list(Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(built.code,0))
                    first=next(i for i,v in enumerate(ins) if v.mnemonic.startswith('fmul'))
                    retire=next(i for i in range(first,len(ins))
                        if ins[i].mnemonic=='str' and ins[i].op_str=='w11, [x15, #0xc]')
                    # Every boundary from computation through architectural
                    # scatter must materialize exactly one complete state.
                    for i in range(first,retire+width+1):
                        code=bytearray(built.code)
                        code[ins[i].address:ins[i].address+4]=struct.pack('<I',0xd4200000|(0x5350<<5))
                        snapshots=self.executor.execute(replace(built,code=bytes(code)),states,
                            guest_pc=0x10001000,guest_instruction_size=4)
                        for s,actual in zip(states,snapshots):
                            want=reference(s,0 if i<=retire else len(pcs)-1)
                            self.assertEqual((actual.vectors,actual.fpscr),want,(kind,i,retire))
                for boundary in (pcs[1].rva,pcs[width].rva):
                    _,_,split,_=lower_dag_regions(pcs,[results[p.rva].lines for p in pcs],
                        results,decoded,{boundary},lazy=lazy)
                    self.assertFalse(any(m['entry_rva']<boundary<=m['last_rva'] for m in split.values()))

