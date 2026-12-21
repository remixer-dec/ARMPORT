#!/usr/bin/env python3
"""Execute original ARM32 mod source with a bounded, deterministic oracle.

This does not replace physical ARM32 qualification or game testing. It compares
actual original ARM32 code with the generated native object under explicit
framework/game/GL doubles, and preserves the distinction in the report.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shlex
import struct
import subprocess
import sys
import tarfile

from elftools.elf.elffile import ELFFile
from armport.machine_paths import mod_cpp_dir, worker_toolchain_bin, worker_variant_dir
from armport.progress_reporting import ProgressReporter
from armport.workflow_progress import WorkflowProgress
from sr_mod_object_build import REPO, remote, put, pull

STAGES = ('Frozen source artifact admission', 'Original ARM32 source compilation',
          'Native ARM64 candidate observations', 'Bounded ARM32 source execution and comparison')
PROFILES = {
    'mods/builtin/gpu_resource_leak_fixes.cpp': dict(
        unit='gpu_resource_leak_fixes', fixture='mod_object_gpu_arm32.cpp', words=16,
        cases=7, hooks=2, adjacent_field_checks=2, regions=((0x10002000,4096),), native_replay=True),
    'mods/builtin/touch_history_fix.cpp': dict(
        unit='touch_history_fix', fixture='mod_object_touch_source.cpp', words=72*8,
        cases=8, hooks=1, adjacent_field_checks=4, regions=((0x10002000,4096),(0x1044f000,8192)), native_replay=False),
    'mods/builtin/touch_active_rect.cpp': dict(
        unit='touch_active_rect',fixture='mod_object_touch_active_source.cpp',words=43*8,
        cases=8,hooks=1,adjacent_field_checks=2,regions=((0x10002000,4096),(0x103e6000,4096)),native_replay=False),
}


def execute(elf_path, disabled, source):
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
    from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_SP, UC_ARM_REG_LR
    machine = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    profile=PROFILES[source]
    with Path(elf_path).open('rb') as stream:
        elf = ELFFile(stream)
        if elf['e_machine'] != 'EM_ARM' or elf['e_type'] != 'ET_EXEC':
            raise ValueError('ORIGINAL_ARM32_EXECUTABLE_REQUIRED')
        mapped = set()
        for segment in elf.iter_segments():
            if segment['p_type'] != 'PT_LOAD': continue
            low = int(segment['p_vaddr']); size = int(segment['p_memsz'])
            for address in range(low & ~4095, (low+size+4095)&~4095, 4096):
                if address not in mapped:
                    machine.mem_map(address,4096); mapped.add(address)
            machine.mem_write(low,segment.data())
        symbols = {s.name: int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
    for address,size in profile['regions']: machine.mem_map(address,size)
    machine.mem_map(0x70000000,65536)
    machine.mem_map(0x7fff0000,4096)
    machine.reg_write(UC_ARM_REG_SP,0x7000fff0)
    machine.reg_write(UC_ARM_REG_LR,0x7fff0000)
    machine.reg_write(UC_ARM_REG_R0,int(disabled))
    from unicorn.arm_const import UC_ARM_REG_C1_C0_2, UC_ARM_REG_FPEXC
    machine.reg_write(UC_ARM_REG_C1_C0_2,machine.reg_read(UC_ARM_REG_C1_C0_2) | (15<<20))
    machine.reg_write(UC_ARM_REG_FPEXC,1<<30)
    machine.emu_start(symbols['run_reference'],0x7fff0000,timeout=5_000_000,count=1_000_000)
    # A timeout/instruction budget is never a completed source result.
    from unicorn.arm_const import UC_ARM_REG_PC
    if machine.reg_read(UC_ARM_REG_PC) != 0x7fff0000:
        raise ValueError('ARM32_SOURCE_EXECUTION_INCOMPLETE')
    if machine.reg_read(UC_ARM_REG_R0):
        raise ValueError('ARM32_SOURCE_FIXTURE_FAILED')
    return struct.unpack('<'+str(profile['words'])+'I',machine.mem_read(symbols['observations'],profile['words']*4))


def run(build, out, native_replay):
    out.mkdir(exist_ok=False)
    workflow = WorkflowProgress(out/'progress-context.json', campaign='M1P / SR-M1 original ARM32 mod source',
        stages=STAGES, reporter=ProgressReporter(script_name='M1P / SR-M1 source oracle'))
    report = dict(decision='STOP', oracle='original ARM32 code with deterministic doubles',
                  physical_arm32='NOT_RUN', device='NOT_RUN', game_verified=False, promotion=0)
    try:
        with workflow.stage(STAGES[0]):
            admitted=json.loads((build/'object-build-report.json').read_text())
            if admitted['decision'] != 'PASS' or admitted['source'] not in PROFILES:
                raise ValueError('SUPPORTED_OBJECT_ADMISSION_REQUIRED')
            profile=PROFILES[admitted['source']]
            artifact=build/admitted['artifact']
            if hashlib.sha256(artifact.read_bytes()).hexdigest() != admitted['artifact_sha256']:
                raise ValueError('ADMITTED_OBJECT_ARTIFACT_CHANGED')
            with tarfile.open(artifact) as archive:
                (out/'object-sources.tar').write_bytes(archive.extractfile('object-sources.tar').read())
                (out/'compatible.o').write_bytes(archive.extractfile('compatible.o').read())
            headers=out/'frozen-headers'; headers.mkdir()
            with tarfile.open(out/'object-sources.tar') as archive:
                for name in ('sr_runtime.h','sr_hook.h'):
                    (headers/name).write_bytes(archive.extractfile(name).read())
            with (out/'object-sources.tar').open('rb') as source:
                remote('cd '+shlex.quote(worker_variant_dir())+' && tar -xf -',stdin=source)
        with workflow.stage(STAGES[1]):
            folder='compat-objects/'+profile['unit']
            fixture=REPO/'native/sr_hook/tests'/profile['fixture']
            (out/'source-fixture.cpp').write_bytes(fixture.read_bytes())
            # This native-only service double travels with the copied fixture;
            # runtime declarations still come from its frozen source artifact.
            (out/'stack_batch_fixture.hpp').write_bytes(
                (fixture.parent/'stack_batch_fixture.hpp').read_bytes())
            put(fixture,folder+'/source-fixture.cpp')
            flags=['-std=c++17','-DANDROID','-I.','-Imods/builtin','-fno-exceptions',
                   '-fno-rtti','-fno-strict-aliasing','-fno-pic','-fno-pie','-fno-stack-protector',
                   '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-marm','-O2']
            command=[worker_toolchain_bin()+'armv7a-linux-androideabi24-clang++',*flags,'-fuse-ld='+worker_toolchain_bin()+'ld.lld','-nostdlib','-static',
                     '-Wl,-Ttext=0x01000000','-Wl,-e,run_reference',
                     admitted['source'],folder+'/source-fixture.cpp','-o',folder+'/source-arm32.elf']
            remote('cd '+shlex.quote(worker_variant_dir())+' && '+shlex.join(command))
            pull(folder+'/source-arm32.elf',out/'source-arm32.elf')
        with workflow.stage(STAGES[2]):
            if profile['native_replay']:
                if native_replay is None: raise ValueError('NATIVE_REPLAY_REQUIRED')
                replay=json.loads((native_replay/'source-control-report.json').read_text())
                if replay['decision'] != 'PASS' or replay.get('disabled_cases') != 1 or replay.get('artifact_sha256') != admitted['artifact_sha256']:
                    raise ValueError('NATIVE_ENABLED_DISABLED_REPLAY_REQUIRED')
                native_observations=[line.partition(':')[2] for line in (native_replay/'candidate-execution.log').read_text().splitlines()
                                     if line.startswith('observations:')]
                if len(native_observations) != 1: raise ValueError('COMPLETE_NATIVE_SOURCE_OBSERVATIONS_REQUIRED')
                expected=tuple(int(v) for v in native_observations[0].split(','))
            else:
                native=out/'native-source-fixture'
                command=['g++','-std=c++17','-O2','-fno-strict-aliasing','-I'+str(headers),str(out/'source-fixture.cpp'),str(out/'compatible.o'), str(mod_cpp_dir()/'modding/callbacks.cpp'),'-o',str(native)]
                result=subprocess.run(command,capture_output=True,text=True,timeout=30)
                (out/'native-link.log').write_text(result.stdout+result.stderr)
                if result.returncode: raise ValueError('NATIVE_SOURCE_FIXTURE_LINK_FAILED '+result.stderr[-600:])
                try:
                    outputs=[]
                    for disabled in (False,True):
                        result=subprocess.run([str(native),*(['disabled'] if disabled else [])],capture_output=True,text=True,timeout=15)
                        if result.returncode: raise ValueError('NATIVE_SOURCE_FIXTURE_EXECUTION_FAILED')
                        outputs.append(tuple(int(v) for v in result.stdout.strip().split(',')))
                    expected=outputs[0]
                    if outputs[1] != (0,)*profile['words']: raise ValueError('DISABLED_NATIVE_HOOK_OBSERVATION_MISMATCH')
                finally: native.unlink(missing_ok=True)
            if len(expected)!=profile['words']: raise ValueError('NATIVE_OBSERVATION_COUNT_MISMATCH')
        with workflow.stage(STAGES[3]):
            observations=[]
            for disabled in (False,True):
                command=[sys.executable,str(Path(__file__).resolve()),'--execute',str(out/'source-arm32.elf'),'--source',admitted['source']]
                if disabled: command+=['--disabled']
                process=subprocess.run(command,capture_output=True,text=True,timeout=15)
                if process.returncode: raise ValueError('ARM32_ORACLE_FAILED '+process.stderr[-1000:])
                values=tuple(int(v) for v in process.stdout.strip().split(','))
                if values != ((0,)*profile['words'] if disabled else expected):
                    mismatch=next((i for i,(a,b) in enumerate(zip(values,expected)) if a!=b),-1)
                    raise ValueError('ARM32_ORACLE_OBSERVATION_MISMATCH word='+str(mismatch))
                observations.append(values)
            (out/'source-observations.json').write_text(json.dumps(dict(enabled=observations[0],disabled=observations[1]),indent=2)+'\n')
            report.update(decision='PASS',source=admitted['source'],artifact_sha256=admitted['artifact_sha256'],
                          hooks=profile['hooks'],cases=profile['cases'],disabled_cases=1,adjacent_field_checks=profile['adjacent_field_checks'])
    except Exception as error:
        report['reason']=str(error)[:1500]
        print('ARM32 mod source gate=STOP '+str(error)[:400],flush=True)
        raise
    finally:
        (out/'source-reference-report.json').write_text(json.dumps(report,indent=2)+'\n')
    print('original ARM32 source=PASS unit=%s cases=%d disabled=1 adjacent-field checks=%d; physical/device=NOT_RUN' %
          (profile['unit'],profile['cases'],profile['adjacent_field_checks']),flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--execute',type=Path)
    parser.add_argument('--native-replay',type=Path)
    parser.add_argument('--disabled',action='store_true')
    parser.add_argument('--source',choices=tuple(PROFILES))
    args=parser.parse_args()
    if args.execute:
        if args.source is None: parser.error('--source required for execution')
        print(','.join(str(v) for v in execute(args.execute,args.disabled,args.source)))
    elif args.build and args.output:
        run(args.build.resolve(),args.output.resolve(),args.native_replay.resolve() if args.native_replay else None)
    else:
        parser.error('--build, --output and --native-replay required')


if __name__ == '__main__':
    try: main()
    except Exception: raise SystemExit(1)
