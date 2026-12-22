#!/usr/bin/env python3
"""Fresh ARM32/AArch64 structure-transfer diagnostics, including page faults.

This bounded source probe never promotes campaign evidence. Every shape is
declared before execution; both successful transfers and faults compare full
registers, flags, writeback, fault coordinates and changed memory.
"""
from __future__ import annotations

import argparse
import ctypes
import os
from pathlib import Path
import subprocess

from armport.io import write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_instruction_optimizer import optimize_instruction
from armport.sr_function_fault_contract import STORE_ABORT_MEMORY_POLICY
from armport.sr_target_fn import NativeFunctionTargetRunner, SrTargetPcRange, build_native_function_target
from armport.sr_template_core import TemplateContext, TemplateInstance
from armport.sr_templates_fp import emit_fp
from armport.sr_function_abi import (
    SrFunctionPage, SrFunctionIntercept, SR_FUNCTION_INTERCEPT_SENTINEL,
)
from armport.sr_verify_fn import (
    SrFunctionBatch, SrFunctionHttpClient, compare_function_results, encode_function_batch,
)
try:
    from .sr_function_worker_canary import FUNCTION_PAGE, SENTINEL, STACK, HEAP, page
except ImportError:
    from sr_function_worker_canary import FUNCTION_PAGE, SENTINEL, STACK, HEAP, page


def fixtures(*, include_wide=False):
    for load in (False, True):
        for count, first, bits, hint in ((2,16,32,None),(2,1,8,None),(2,30,16,None),(1,1,8,None),
                (3,3,16,None),(4,28,32,None),(2,7,64,None),(4,0,8,None),
                (2,7,64,128),(4,28,32,256)):
            if count > 2 and hint is None and not include_wide:
                continue
            registers = ', '.join(f'd{first+i}' for i in range(count))
            for writeback in (False, True):
                instruction = f'v{"ld" if load else "st"}1.{bits} {{{registers}}}, [r0' + (f':{hint}' if hint else '') + ']' + ('!' if writeback else '')
                # Sub-element, sub-D and whole-D crossings, including every
                # byte remainder for the original two-register fault shape.
                available_values = (range(16) if count==2 else
                                    sorted({0,1,3,7,count*8-1,count*8-4,count*8-8}))
                for available in (4096, count*8, *available_values):
                    for boundary in ('guard', 'read-only', 'writable'):
                        yield instruction, HEAP + 4096 - available, boundary
    for load in (False, True):
        for bits,lane in ((8,3),(16,2),(32,1)):
            instruction=f'v{"ld" if load else "st"}2.{bits} {{d7[{lane}], d8[{lane}]}}, [r0]!'
            for available in (4096, *range(2*(bits//8))):
                for boundary in ('guard', 'read-only', 'writable'):
                    yield instruction,HEAP+4096-available,boundary


def source_code(instruction, address, directory, *, isa='A32'):
    source, obj, binary = (directory/name for name in ('source.s', 'source.o', 'source.bin'))
    if isa not in {'A32','T32'}:
        raise ValueError('unsupported structure-transfer source ISA')
    mode='.arm' if isa=='A32' else '.thumb'
    source.write_text(f'.syntax unified\n{mode}\n.fpu neon\n.text\nmovw r0, #{address & 65535}\n'
                      f'movt r0, #{address >> 16}\n{instruction}\nbx lr\n')
    subprocess.run(['arm-linux-gnueabihf-as', '-o', str(obj), str(source)], check=True, capture_output=True)
    subprocess.run(['arm-linux-gnueabihf-objcopy', '-O', 'binary', '-j', '.text', str(obj), str(binary)],
                   check=True, capture_output=True)
    return binary.read_bytes()


def input_batch(ordinal, code, boundary):
    following = (SrFunctionPage(HEAP+4096, None, size=4096, permissions=0, guard=True)
                 if boundary=='guard' else SrFunctionPage(HEAP+4096, bytes(range(256))*16,
                     permissions=1 if boundary=='read-only' else 3))
    return encode_function_batch(SrFunctionBatch(
        function_id=0x4e0000+ordinal, function_entry=FUNCTION_PAGE,
        function_low=FUNCTION_PAGE, function_high=FUNCTION_PAGE+len(code),
        return_sentinel=SENTINEL, vector_seed=0x4e454f4e+ordinal,
        first_vector_index=0, vector_count=2,
        pages=tuple(sorted((page(SENTINEL), page(FUNCTION_PAGE, code),
            SrFunctionPage(STACK, None, size=4096), SrFunctionPage(HEAP, None, size=4096),
            following),
            key=lambda p:p.guest_address)),
        intercepts=(SrFunctionIntercept(SENTINEL, 1, SR_FUNCTION_INTERCEPT_SENTINEL, SENTINEL),),
        call_returns=(), stack_low=STACK, stack_high=STACK+4096,
        heap_low=HEAP, heap_high=HEAP+4096))


def target_source(body, address):
    return '\n'.join(('.arch armv8-a', '.text', '.global probe', '.global access', '.global access_end',
        'probe:', 'nop', f'movz w0, #{address & 65535}', f'movk w0, #{address >> 16}, lsl #16',
        'access:', *body, 'access_end:', 'ret'))+'\n'


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--limit', type=int)
    parser.add_argument('--only-instruction', action='append',
                        help='predeclare exact fixture instructions for a narrower diagnostic')
    parser.add_argument('--store-abort-canary', action='store_true',
                        help='predeclare whole-register stores across all widths and page boundaries')
    parser.add_argument('--source-only', action='store_true',
                        help='profile independent source fault behavior; never compare or qualify')
    parser.add_argument('--include-unsupported', '--include-wide', dest='include_wide', action='store_true',
                        help='source profiling only: include unhinted wider lists and two-D .64')
    parser.add_argument('--cache', type=Path, default=Path('armport-workspace/cache/sr-function-results'))
    args=parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    reporter=ProgressReporter(script_name='SR NEON memory diagnosis')
    runner=NativeFunctionTargetRunner(build_native_function_target(args.output/'runner.so'))
    client=SrFunctionHttpClient(args.endpoint, os.environ['ARMPORT_TOKEN'], args.cache, cache_read_policy='fresh',
        fault_source_isas={FUNCTION_PAGE+8:'A32'})
    available_canary={4096, 32, 24, 16, 8, 12, 7, 3, 1, 0}
    cases=tuple(case for case in fixtures(include_wide=args.include_wide or args.store_abort_canary)
                if not args.store_abort_canary or (case[0].startswith('vst1.') and
                    case[1] in {HEAP+4096-n for n in available_canary})
                if args.only_instruction is None or case[0] in args.only_instruction)[:args.limit]
    if not cases: parser.error('no fixtures selected')
    passed=0
    unknown_memory_differences=0
    try:
        for ordinal,(instruction,address,boundary) in enumerate(cases):
            reporter.report_work(phase='structure transfers and faults',completed=ordinal,total=len(cases))
            directory=args.output/f'case-{ordinal:04d}'
            directory.mkdir()
            code=source_code(instruction,address,directory)
            if not args.source_only:
                instance=TemplateInstance('A32', code[8:12], None, {'base_mnemonic':instruction.split('.')[0]})
                emitted=emit_fp(instance,TemplateContext.create(ordinal+1,guest_pc=FUNCTION_PAGE+8))
                if emitted.trap_code: raise ValueError('source shape lacks a production template: '+instruction)
            raw=input_batch(ordinal,code,boundary)
            (directory/'input.bin').write_bytes(raw)
            reference,hit,_=client.execute(raw,run_label='neon-memory-diagnostic',force_fresh=True)
            if hit or reference.status or reference.vector_runs!=2:
                write_json(args.output/'summary.json',dict(decision='STOP',scope='diagnostic_only',
                    cases_completed=passed,stage='source',status=reference.status,
                    vectors=reference.vector_runs,cache_hit=hit,exact_pcs_promoted=0))
                raise ValueError(f'fresh source execution incomplete: status={reference.status} vectors={reference.vector_runs}')
            write_json(directory/'source-result.json',dict(instruction=instruction,address=address,boundary=boundary,
                vectors=[dict(outcome=r.final.outcome,fault_address=r.final.fault_guest_address,
                    memory_changes=len(r.final.memory_delta),memory_prefix=list(r.final.memory_delta[:32]))
                    for r in reference.results]))
            if args.source_only:
                passed+=1
                continue
            # Compile once per variant; unique libraries avoid dlopen reusing
            # old instruction bytes from a previously loaded pathname.
            for label,body in (('template',emitted.lines),
                               ('optimized',optimize_instruction(emitted.lines)[0])):
                assembly=directory/(label+'.s'); product=directory/(label+'.so')
                assembly.write_text(target_source(body,address))
                subprocess.run(['gcc','-shared','-fPIC','-nostdlib','-Wl,-Bsymbolic,--build-id=none',
                                str(assembly),'-o',str(product)],check=True,capture_output=True)
                image=ctypes.CDLL(str(product.resolve()))
                symbol=lambda name: int(ctypes.cast(getattr(image,name),ctypes.c_void_p).value)
                actual=runner.execute(raw,function_entry=symbol('probe'),intercepts=(),
                    pc_map=(SrTargetPcRange(symbol('access'),symbol('access_end'),FUNCTION_PAGE+8),))
                raw_details=[d for a,b in zip(reference.results,actual.results) for d in compare_function_results(a,b)]
                details=[d for a,b in zip(reference.results,actual.results) for d in compare_function_results(
                    a,b,batch=raw,source_isas=client.fault_source_isas)]
                unknown_memory_differences += len(raw_details)-len(details)
                ok=actual.status==0 and actual.vector_runs==2 and not details
                write_json(directory/(label+'-result.json'),dict(decision='PASS' if ok else 'STOP',
                    instruction=instruction,address=address,boundary=boundary,source_vectors=reference.vector_runs,
                    abort_memory_contract=STORE_ABORT_MEMORY_POLICY,raw_differences=len(raw_details),
                    target_status=actual.status,target_vectors=actual.vector_runs,
                    differences=[dict(field=d.field,reference=repr(d.reference)[:256],
                                      target=repr(d.target)[:256]) for d in details[:8]]))
                if not ok:
                    write_json(args.output/'summary.json',dict(decision='STOP',scope='diagnostic_only',
                        cases_completed=passed,cases_planned=len(cases),instruction=instruction,address=address,boundary=boundary,
                        variant=label,fields=[d.field for d in details],exact_pcs_promoted=0))
                    print(f'neon-memory=STOP cases={passed}/{len(cases)} variant={label} '
                          f'instruction="{instruction}" address={address:#x} '
                          f'fields={",".join(d.field for d in details)}',flush=True)
                    return 1
            passed+=1
        reporter.report_work(phase='structure transfers and faults',completed=passed,total=len(cases))
        decision='PROFILED_NOT_QUALIFIED' if args.source_only else 'PASS'
        comparisons=0 if args.source_only else passed*4
        write_json(args.output/'summary.json',dict(decision=decision,scope='diagnostic_only',
            cases_completed=passed,source_vectors=passed*2,target_comparisons=comparisons,
            abort_memory_contract=STORE_ABORT_MEMORY_POLICY,
            unknown_memory_differences=unknown_memory_differences,exact_pcs_promoted=0))
        print(f'neon-memory={decision} cases={passed} fresh_vectors={passed*2} comparisons={comparisons} unknown_memory_differences={unknown_memory_differences} promotion=0',flush=True)
        return 0
    finally:
        client.close_idle_connections()


if __name__=='__main__':
    raise SystemExit(main())
