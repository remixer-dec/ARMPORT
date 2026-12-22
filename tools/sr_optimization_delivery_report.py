#!/usr/bin/env python3
"""Bounded delivery measurements; does not qualify PCs, accept evidence or build APKs.

Compare named source owners with frozen objects, check every byte of the old
reverse map against the compact C decoder, and time two complete matrix leaves
on the AArch64 build host. All generated binaries live in a temporary directory.
"""
import argparse
from contextlib import ExitStack
from array import array
import ctypes
import importlib.util
from pathlib import Path
import os
import re
import struct
import subprocess
import tempfile
import shutil
from statistics import median

from elftools.elf.elffile import ELFFile
from armport.io import env_setting, read_json
from armport.progress_reporting import ProgressReporter
from armport.sr_coverage_fn import iter_map_groups
from armport.sr_engine_observation import observation_records
from armport.sr_pc_map import encode_map,ISA,HEADER,BLOCK,MAGIC,FORMAT,BLOCK_SIZE
from armport.sr_contract import get_sr_contract
from armport.sr_fp_liveness import library_status_proof
from armport.workflow_progress import WorkflowProgress
from armport.sr_assembly import _attach_host_ranges
from armport.sr_emitter import FunctionEmitter
from armport.sr_function import product_registry
from armport.sr_program import (
    EmitLibrary,
    load_library_functions,
    load_census_instances,
    _Resolver,
    attach_landing_pads,
)
if __package__:
    from .sr_leaf_diagnostic import bind_leaf
else:
    from sr_leaf_diagnostic import bind_leaf

ROOT=Path(__file__).resolve().parents[1]
OWNERS=(
    ('transform_to_parent','_ZNK15rglMatrix_frame19transform_to_parentERKS_'),
    ('matrix_multiply','_ZNK15rglMatrix_framemlERKS_'),
    ('skinning','_ZN11rglSkeleton15deform_mesh_ImpEPS_P7rglMesh'),
    ('interval','_ZN11rglSkeleton17evaluate_intervalERKiS1_S1_'),
    ('quaternion_interval','_ZNK6rglIpoI13rglQuaternionE16get_interval_keyERiRfRKf'),
    ('vector_interval','_ZNK6rglIpoI7rglVec3E16get_interval_keyERiRfRKf'),
)


def object_counts(path):
    with path.open('rb') as handle:
        elf=ELFFile(handle)
        text=elf.get_section_by_name('.text')
        size=text['sh_size']
        symbols=list(elf.get_section_by_name('.symtab').iter_symbols())
        mapping=sorted((s['st_value'],s.name.startswith('$x')) for s in symbols
            if s['st_shndx']==elf.get_section_index('.text') and s.name.startswith(('$x','$d')))
        labels={s.name:int(s['st_value']) for s in symbols}
        rows=elf.get_section_by_name('.sr_map').data()
    prefix=array('I',[0])
    active=False;at=0
    for offset in range(0,size,4):
        while at<len(mapping) and mapping[at][0]<=offset:
            active=mapping[at][1];at+=1
        prefix.append(prefix[-1]+active)
    count=lambda low,high:prefix[high//4]-prefix[low//4]
    hot=cold=pcs=0
    for offset in range(0,len(rows),20):
        guest,_,_,_,low,high=struct.unpack_from('<IBBHII',rows,offset)
        rva=guest-0x10000000
        start=labels.get(f'sr_region_cold_{rva:08x}')
        if start is not None:
            end=labels.get(f'sr_region_cold_end_{rva:08x}',high)
            cold+=count(start,end)
            if low<=start<high: high=start
        hot+=count(low,high);pcs+=1
    return dict(pcs=pcs,hot=hot,cold=cold,total=prefix[-1],bytes=size)


def map_measurement(path,linked,root,reporter):
    source=root/'map-check.c'
    source.write_text('''#include "sr_pc_map.h"
#include <time.h>
static bool flat_lookup(const struct sr_host_map_entry *flat,unsigned n,int64_t pc,
                        struct sr_host_map_entry *out) {
 unsigned low=0,high=n;
 while (low<high) {
  unsigned mid=low+(high-low)/2;
  if (flat[mid].host_offset<=pc) low=mid+1; else high=mid;
 }
 if (!low || pc>=(int64_t)flat[low-1].host_offset+flat[low-1].host_size) return false;
 *out=flat[low-1]; return true;
}
static double now(void) {
 struct timespec ts; clock_gettime(CLOCK_MONOTONIC_RAW,&ts);
 return ts.tv_sec*1e9+ts.tv_nsec;
}
double timing(const void *blob,unsigned n,const struct sr_host_map_entry *flat,
              unsigned iterations,int compact,uint64_t *sum) {
 uint32_t random=0x168b079d; uint64_t checksum=0;
 double start=now();
 for (unsigned i=0;i<iterations;++i) {
  random^=random<<13;random^=random>>17;random^=random<<5;
  unsigned index=random%n;
  int64_t pc=(int64_t)flat[index].host_offset+(random%(flat[index].host_size+4));
  struct sr_host_map_entry result;
  bool found=compact?sr_pc_map_lookup(blob,n,pc,&result):flat_lookup(flat,n,pc,&result);
  checksum+=found?result.guest_pc:1;
 }
 *sum=checksum; return (now()-start)/iterations;
}
int equivalent(const void *blob,unsigned n,const struct sr_host_map_entry *flat) {
 if (!sr_pc_map_validate(blob,n,0,0)) return 1;
 unsigned index=0;
 for (int64_t pc=(int64_t)flat[0].host_offset-4;
      pc<(int64_t)flat[n-1].host_offset+flat[n-1].host_size+4; ++pc) {
  while (index<n && pc>=(int64_t)flat[index].host_offset+flat[index].host_size) ++index;
  int expected=index<n && pc>=flat[index].host_offset;
  struct sr_host_map_entry actual;
  int found=sr_pc_map_lookup(blob,n,pc,&actual);
  if (found!=expected || (found && memcmp(&actual,&flat[index],sizeof(actual)))) return 2;
 }
 return 0;
}
''')
    lib=root/'map-check.so'
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-I'+str(ROOT/'native/sr_runtime'),str(source),'-o',str(lib)],check=True,capture_output=True)
    probe=ctypes.CDLL(str(lib)).equivalent
    probe.argtypes=[ctypes.c_void_p,ctypes.c_uint,ctypes.c_void_p]
    library=ctypes.CDLL(str(lib))
    timing=library.timing
    timing.argtypes=[ctypes.c_void_p,ctypes.c_uint,ctypes.c_void_p,
                     ctypes.c_uint,ctypes.c_int,ctypes.POINTER(ctypes.c_uint64)]
    timing.restype=ctypes.c_double
    with linked.open('rb') as handle:
        symbols={sym.name:int(sym['st_value']) for sym in
                 ELFFile(handle).get_section_by_name('.symtab').iter_symbols()
                 if sym.name.startswith('sr_f_')}
    anchor=min(symbols.values())
    groups=[]
    total=encoded=owners=0
    for symbol,records in iter_map_groups(path):
        rows=sorted((r['host_start'],r['host_end'],r['guest_pc'],ISA[r['isa']],r['size'])
                    for record in records for r in observation_records(record))
        blob=encode_map(rows)
        flat=b''.join(struct.pack('<iIIBBH',lo,hi-lo,guest,isa,size,0)
                      for lo,hi,guest,isa,size in rows)
        if probe(blob,len(rows),flat):raise ValueError('compact lookup differs for '+symbol)
        base=symbols[symbol]-anchor
        linked_flat=b''.join(struct.pack('<iIIBBH',base+lo,hi-lo,guest,isa,size,0)
                             for lo,hi,guest,isa,size in rows)
        groups.append((base,blob,linked_flat))
        # Production relocatable checkpoints are cut at each owner boundary.
        encoded+=len(blob)-32;total+=len(rows);owners+=1
        if owners%250==0:
            reporter.report(stage='Representative measurements',phase='Compact map equivalence',
                progress=85,items_completed=total)
    groups.sort(key=lambda group:group[0])
    blocks=sum(HEADER.unpack_from(blob)[3] for _,blob,_ in groups)
    payload_start=HEADER.size+BLOCK.size*blocks
    headers,payloads=bytearray(),bytearray()
    for base,blob,_ in groups:
        for index in range(HEADER.unpack_from(blob)[3]):
            lo,hi,guest,offset,size,count,isa,reserved=BLOCK.unpack_from(blob,32+24*index)
            headers.extend(BLOCK.pack(base+lo,base+hi,guest,payload_start+len(payloads),
                                      size,count,isa,reserved))
            payloads.extend(blob[offset:offset+size])
    compact=HEADER.pack(MAGIC,FORMAT,total,blocks,encoded+32,BLOCK_SIZE,0,0)+headers+payloads
    flat=b''.join(group[2] for group in groups)
    if len(compact)!=encoded+32:raise ValueError('whole-map size accounting differs')
    reporter.report(stage='Representative measurements',phase='Whole linked-map lookup',progress=87,total=100)
    if probe(bytes(compact),total,flat):raise ValueError('whole linked-map lookup differs')
    samples={};checksums=set()
    for mode in (0,1):
        batches=[]
        for _ in range(5):
            checksum=ctypes.c_uint64()
            batches.append(timing(bytes(compact),total,flat,250000,mode,ctypes.byref(checksum)))
            checksums.add(checksum.value)
        samples['compact' if mode else 'flat']=min(batches)
    if len(checksums)!=1:raise ValueError('lookup timing streams differ')
    return total,total*16,encoded+32,samples


def bench_pair(bench,source,before,after,owner,label,root,iterations,*,observe_status=False,samples=1):
    if not 1 <= samples <= 15:
        raise ValueError('bounded timing sample count')
    root=root/('timing_'+label)
    root.mkdir()
    spec=importlib.util.spec_from_file_location('delivery_bench',bench/'gen.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    module.A32=str(source)
    with source.open('rb') as stream:
        symbols=ELFFile(stream).get_section_by_name('.dynsym').get_symbol_by_name(owner.symbol)
        if len(symbols)!=1:raise ValueError('benchmark source owner is ambiguous')
        size=symbols[0]['st_size']
    _,native=module.ideal(owner.start,size)
    (root/'native.c').write_text(native)
    header=[];table=[]
    for index,(name,path) in enumerate((('before',before),('after',after))):
        code,sites=bind_leaf(path,root/(name+'.elf'))
        header.append('static const unsigned char code%d[]={%s};'%(index,','.join(map(str,code))))
        if sites:header.append('static const unsigned sites%d[]={%s};'%(index,','.join(map(str,sites))))
        table.append('{"%s",code%d,sizeof(code%d),%s,%d}'%(name,index,index,
                     'sites%d'%index if sites else 'NULL',len(sites)))
    header.append('static const struct translated translated[]={%s};'%','.join(table))
    (root/'variants.h').write_text('\n'.join(header)+'\n')
    driver=(bench/'bench.c').read_text()
    for name in ('ideal translation','ideal + guest addressing','ideal + per-op FPSR merge'):
        driver,n=re.subn(r'^    run\("'+re.escape(name)+r'"[^\n]*\n','',driver,flags=re.M)
        if n!=1:raise ValueError('benchmark driver contract changed')
    if samples > 1:
        original='    for (size_t i = 0; i < sizeof translated / sizeof translated[0]; ++i) {'
        replacement=('    for (unsigned sample = 0; sample < %d; ++sample)\n'
            '    for (size_t ordinal = 0; ordinal < sizeof translated / sizeof translated[0]; ++ordinal) {\n'
            '        const size_t i = (sample & 1) ? sizeof translated / sizeof translated[0] - 1 - ordinal : ordinal;') % samples
        if driver.count(original)!=1:raise ValueError('benchmark alternating-loop contract changed')
        driver=driver.replace(original,replacement)
    (root/'bench.c').write_text(driver)
    trampoline=bench/'trampoline.S'
    if observe_status:
        assembly=trampoline.read_text()
        if assembly.count('  blr x16\n')!=1:
            raise ValueError('benchmark return-boundary contract changed')
        assembly=('#include "sr_runtime.h"\n#include "sr_fp_status_asm.h"\n'+
                  assembly.replace('  blr x16\n','  blr x16\n  SR_FP_STATUS_OBSERVE\n'))
        trampoline=root/'trampoline.S'
        trampoline.write_text(assembly)
    subprocess.run(['gcc','-O2','-ffp-contract=off','-DVARIANTS="'+str(root/'variants.h')+'"',
        '-I'+str(ROOT/'native/sr_runtime'),
        '-o',str(root/'bench'),str(root/'bench.c'),str(trampoline),str(root/'native.c')],
        check=True,capture_output=True)
    measured=subprocess.run([str(root/'bench')],env={**os.environ,'ITERS':str(iterations)},
        check=True,capture_output=True,text=True,timeout=60).stdout
    (root/'timing.txt').write_text(measured)
    batches={'before':[], 'after':[]}
    for line in measured.splitlines():
        match=re.match(r'(before|after)\s+\d+ insns\s+([0-9.]+) ns/call',line)
        if match:batches[match[1]].append(float(match[2]))
    if any(len(batch)!=samples for batch in batches.values()):
        raise ValueError('timing output contract differs')
    values={key:median(batch) for key,batch in batches.items()}
    print('timing owner=%s before_ns=%.2f after_ns=%.2f speedup=%.3f host_only=1'%(
        label,values['before'],values['after'],values['before']/values['after']),flush=True)
    return values


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',type=Path,required=True)
    parser.add_argument('--baseline-emission',type=Path,required=True)
    parser.add_argument('--report',type=Path,required=True)
    parser.add_argument('--baseline-library',type=Path,required=True)
    parser.add_argument('--bench-root',type=Path,default=env_setting('ARMPORT_MOD_FP_BENCH_DIR'),
        help='ARM64 floating-point bench harness (default: ARMPORT_MOD_FP_BENCH_DIR)')
    parser.add_argument('--iterations',type=int,default=1000000)
    parser.add_argument('--artifacts',type=Path,
        help='retain assemblies, executables and replay output in a new directory')
    args=parser.parse_args()
    if args.bench_root is None:
        parser.error('set ARMPORT_MOD_FP_BENCH_DIR or pass --bench-root')
    if not 10000<=args.iterations<=5000000:raise ValueError('bounded timing iteration limit')
    config=read_json(args.config)
    if (config.get('engine_lowering')!='region-v2' or config.get('fp_status_liveness')!='auto'
            or config.get('vfp_alignment')!='host'):raise ValueError('explicit performance profile required')
    raw=next(r for r in config['libraries'] if r['name']=='libMBExpMobile.so')
    library=EmitLibrary(**{k:Path(v) if k in {'source','packets','census','executable_ownership'}
                           else v for k,v in raw.items()})
    reporter=ProgressReporter(script_name='SR optimization implementation')
    reporter.report(stage='Representative measurements',progress=76,total=100)
    functions,plt,shared=load_library_functions(library)
    wanted={symbol for _,symbol in OWNERS}
    selected={f.symbol:f for f in functions if f.symbol in wanted}
    if set(selected)!=wanted or sum(len(f.pcs) for f in selected.values())>8192:
        raise ValueError('predeclared bounded source owners differ')
    proof=library_status_proof(functions,library.source,library.image_base,
        progress_callback=lambda done,total:reporter.report(stage='Representative measurements',
            phase='Decoded FP reader proof',progress=77,total=100,items_completed=done,items_total=total))
    if proof['decision']!='PROVED':raise ValueError('reader proof is not proved')
    attach_landing_pads(library,functions)
    resolver=_Resolver(library,functions,plt,shared);resolver.build()
    census=load_census_instances(library.census)
    registry,contract=product_registry(),get_sr_contract()
    for owner in selected.values():
        FunctionEmitter(resolver,owner,census,registry,contract).discover()
    rows=[];timings={}
    with ExitStack() as stack:
        if args.artifacts is None:
            root=Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='sr-delivery-')))
        else:
            root=args.artifacts.resolve()
            root.mkdir(parents=True,exist_ok=False)
        for index,(label,symbol) in enumerate(OWNERS):
            reporter.report(stage='Representative measurements',phase=label,progress=78+index,total=100)
            owner=selected[symbol]
            emitter=FunctionEmitter(resolver,owner,census,registry,contract,
                range_optimizer_version='v2',engine_lowering_version='region-v2',
                fp_status_liveness=True,vfp_alignment='host')
            emitted=emitter.emit()
            assembly=root/(emitted.symbol+'.s');obj=assembly.with_suffix('.o')
            assembly.write_text(emitted.text)
            subprocess.run(['aarch64-linux-gnu-as','-o',str(obj),str(assembly)],check=True,capture_output=True)
            for record in emitted.records:record['symbol']=emitted.symbol
            _attach_host_ranges(root,emitted.records)
            frozen=args.baseline_emission/'functions'/obj.name
            before=root/('before_'+obj.name)
            subprocess.run(['aarch64-linux-gnu-as','-o',str(before),str(frozen.with_suffix('.s'))],
                           check=True,capture_output=True)
            # Product objects intentionally strip .sr_map. Reassembling the
            # retained source supplies diagnostic rows; code must stay exact.
            with before.open('rb') as a,frozen.open('rb') as b:
                if ELFFile(a).get_section_by_name('.text').data()!=ELFFile(b).get_section_by_name('.text').data():
                    raise ValueError('frozen baseline assembly differs from its object')
            old,new=object_counts(before),object_counts(obj)
            new['region_pcs']=sum('engine_region' in r for r in emitted.records)
            new['observer_pcs']=sum(r.get('fp_status_liveness')=='fp-status-observation' for r in emitted.records)
            print('owner=%s pcs=%d hot_insns=%d->%d cold_insns=%d->%d total_insns=%d->%d'%(
                label,new['pcs'],old['hot'],new['hot'],old['cold'],new['cold'],old['total'],new['total']),flush=True)
            rows.append((label,old,new))
            if index<2:
                # The diagnostic compares the actual full leaves before timing.
                for replay_index,(version,path) in enumerate((('before',frozen.with_suffix('.s')),
                                                               ('after',assembly))):
                    # A child replay must publish inside the measured owner's
                    # parent interval. Without this context its standalone
                    # 0–100% event takes over both bars for the entire run.
                    slot=2*(78+index)+replay_index
                    replay_stages=tuple(f'replay-slot-{number}' for number in range(200))
                    replay_progress=WorkflowProgress(
                        root/(label+'_'+version+'_progress.json'),
                        campaign='SR optimization implementation',stages=replay_stages,
                        completed=slot,reporter=reporter)
                    replay=None
                    try:
                        with replay_progress.stage(replay_stages[slot]):
                            replay=subprocess.run(['python3',str(ROOT/'tools/sr_engine_leaf_replay.py'),
                                '--source',str(library.source),'--symbol',symbol,'--assembly',str(path)],
                                capture_output=True,text=True,timeout=120)
                            (root/(label+'_'+version+'_replay.txt')).write_text(
                                replay.stdout+replay.stderr)
                            print(replay.stdout.strip(),flush=True)
                            if replay.returncode:
                                raise RuntimeError('leaf replay child returned failure')
                    except RuntimeError as error:
                        if replay is not None and replay.returncode:
                            if args.artifacts is None:
                                retained=Path('/tmp/sr-delivery-first-failure.s')
                                shutil.copyfile(path,retained)
                                print('STOP first failing assembly retained at '+str(retained),flush=True)
                            raise RuntimeError('leaf replay failed: '+label+' '+version) from error
                        raise
                timings[label]=bench_pair(args.bench_root,library.source,before,obj,owner,label,root,args.iterations)
        count,flat,compact,lookup=map_measurement(args.baseline_emission/'sr-map.jsonl.gz',args.baseline_library,root,reporter)
    print('map rows=%d flat_bytes=%d compact_bytes=%d saved_percent=%.2f exhaustive_lookup=PASS'%(
        count,flat,compact,100*(1-compact/flat)),flush=True)
    print('lookup flat_ns=%.2f compact_ns=%.2f host_only=1'%(lookup['flat'],lookup['compact']),flush=True)
    report=['# Optimization delivery measurements','',
        'Diagnostic construction and bounded replay only; canonical qualification and phone timing are pending.',
        'Baseline: frozen emission at `'+str(args.baseline_emission)+'`; candidate: current source with the same explicit profile.',
        '', '| Owner | Source PCs | Hot instructions before → after | Cold instructions before → after | Total instructions before → after |',
        '| --- | ---: | ---: | ---: | ---: |']
    for label,old,new in rows:
        report.append('| %s | %d | %d → %d | %d → %d | %d → %d |'%(
            label,new['pcs'],old['hot'],new['hot'],old['cold'],new['cold'],old['total'],new['total']))
    report+=['','Instruction counts exclude embedded data. Hot counts cover all hot mapped fragments, not a dynamically sampled path.',
        'Cold copies remain present. The total also includes prologues, return/trap trailers and descriptors.',
        '', '| Host timing | Before ns/call | After ns/call | Speedup |','| --- | ---: | ---: | ---: |']
    for label,values in timings.items():
        report.append('| %s | %.2f | %.2f | %.3fx |'%(label,values['before'],values['after'],values['before']/values['after']))
    report+=['',f'AArch64 build-container timing, best of five batches of {args.iterations:,} calls; call-loop overhead included.',
        'Both real leaves, in both baseline and candidate versions, passed full core/vector/FPSCR/NZCV/memory replay against ARM32 for 576 cases per version before timing.',
        'These are host microbenchmarks, not POCO timings or whole-game FPS predictions.',
        '',f'The frozen library map has {count:,} expanded ranges: {flat:,} flat bytes → {compact:,} compact bytes '
        f'({100*(1-compact/flat):.2f}% saved), with production owner-boundary checkpoints.',
        'The actual C decoder matched every host byte, including holes and instruction interiors, for every frozen owner and the whole linked library.',
        f'Full-table lookup: flat {lookup["flat"]:.2f} ns; compact {lookup["compact"]:.2f} ns on this build host.',
        'Lookup timing uses identical deterministic random queries into mapped ranges, interiors and range ends; best of five 250,000-query batches.',
        'This isolates encoding size; the changed candidate code requires a fresh linked-map audit after qualification.',
        '', '| Candidate static delivery | Region PCs / source PCs | Standalone FP observer PCs |',
        '| --- | ---: | ---: |',
        *('| %s | %d / %d | %d |'%(label,new['region_pcs'],new['pcs'],new['observer_pcs']) for label,old,new in rows),
        '', 'Region coverage is a construction count, not canonical accepted exact-PC promotion.',
        'Observer counts exclude internal SIMD entry observers and retained cold/special-operation commits.',
        '', 'Command:', '', '```sh', 'PYTHONPATH=src python3 tools/sr_optimization_delivery_report.py \\',
        '  --config '+str(args.config)+' \\', '  --baseline-emission '+str(args.baseline_emission)+' \\',
        '  --baseline-library '+str(args.baseline_library)+' \\',
        '  --report '+str(args.report)
            +(' \\\n  --artifacts '+str(args.artifacts) if args.artifacts else ''),'```','']
    args.report.write_text('\n'.join(report))
    reporter.report(stage='Representative measurements',phase='Complete',progress=100,total=100)


if __name__=='__main__':main()
