#!/usr/bin/env python3
"""Compile ARMv7 mod records and the provider for API24/API29.

This is source compilation and an ELF storage audit, not translated-object
admission, an APK build or game execution. Uses the existing remote NDK only.
ARM64 built-ins require the normal sr_mod_cohort_build compatibility pipeline.
"""
import argparse
import io
import json
from pathlib import Path
import shlex
import tarfile

from elftools.elf.elffile import ELFFile

from armport.machine_paths import mod_cpp_dir, mod_sdk_dir, worker_toolchain_bin, worker_variant_dir
from armport.progress_reporting import ProgressReporter
if __package__:
    from .sr_mod_object_build import remote
else:
    from sr_mod_object_build import remote

OWNERS = ('frame_clear_fix', 'fast_loading_shaders', 'flaw_audit_fixes',
          'simulation_diagnostics', 'failed_file_diagnostics', 'flaw_audit_saves',
          'flaw_audit_body_merge', 'language_support_fixes', 'memory_fixes',
          'shadow_depth_texture', 'technique_aliases')


def audit_owners(output, objects, work):
    report = json.loads((objects/'construction-report.json').read_text())
    expected = ['mods/builtin/'+name+'.cpp' for name in OWNERS]
    if report['decision'] != 'PASS' or report['constructed'] != expected:
        raise RuntimeError('COMPLETE_TLS_OWNER_CONSTRUCTION_REQUIRED')
    names = []
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode='w') as staged:
        for source in expected:
            unit = Path(source).stem
            folder = objects/report['artifact_folders'][source]
            with tarfile.open(folder/'object-sources.tar') as frozen:
                if frozen.extractfile(source).read() != (mod_cpp_dir()/source).read_bytes():
                    raise RuntimeError('CURRENT_OWNER_SOURCE_CHANGED '+unit)
                for header in ('modframework/thread_state.h', 'mods/builtin/flaw_audit_saves.h'):
                    if frozen.extractfile(header).read() != (mod_cpp_dir()/header).read_bytes():
                        raise RuntimeError('CURRENT_OWNER_HEADER_CHANGED '+unit)
            name = 'owner-'+unit+'.o'
            staged.add(folder/'compatible.o', arcname=name, recursive=False)
            names.append(name)
    remote('tar -xf - -C '+shlex.quote(work), input=payload.getvalue())
    command = [worker_toolchain_bin()+'ld.lld', '-r', *names, 'aarch64-linux-android24-thread_state.o',
               '-o', 'thread-state-linked.o']
    remote('cd '+shlex.quote(work)+' && '+shlex.join(command))
    linked = remote('cat '+shlex.quote(work+'/thread-state-linked.o')).stdout
    (output/'thread-state-linked.o').write_bytes(linked)
    elf = ELFFile(io.BytesIO(linked))
    symbols = list(elf.get_section_by_name('.symtab').iter_symbols())
    if any(symbol['st_info']['type'] == 'STT_TLS' or '__emutls_' in symbol.name for symbol in symbols):
        raise RuntimeError('LINKED_MOD_RECORD_TLS_STORAGE')
    if any(section['sh_flags'] & 0x400 for section in elf.iter_sections()):
        raise RuntimeError('LINKED_MOD_RECORD_TLS_SECTION')
    getters = [symbol for symbol in symbols if 'get_thread_state' in symbol.name]
    if len(getters) != 1 or getters[0]['st_shndx'] == 'SHN_UNDEF':
        raise RuntimeError('SHARED_RECORD_PROVIDER_LINK_REQUIRED')
    print('thread_record_link=PASS owners=%d provider=1 tls_variables=0 source_snapshots=current' %
          len(expected), flush=True)


def check(output, objects=None):
    output.mkdir(parents=True, exist_ok=False)
    cpp = mod_cpp_dir()
    sources = ['mods/builtin/'+name+'.cpp' for name in OWNERS]+['modframework/thread_state.cpp']
    work = worker_variant_dir()+'/thread-state-check'
    archive = output/'sources.tar'
    with tarfile.open(archive, 'w') as frozen:
        for path in sorted(cpp.rglob('*.h')):
            frozen.add(path, arcname=str(path.relative_to(cpp)), recursive=False)
        for name in sources:
            frozen.add(cpp/name, arcname=name, recursive=False)
        frozen.add(mod_sdk_dir()/'mod_api.h', arcname='modsdk/mod_api.h', recursive=False)
    with tarfile.open(archive, 'a') as frozen:
        data = b'#pragma once\n#include "../modsdk/mod_api.h"\n'
        info = tarfile.TarInfo('modframework/mod_api.h')
        info.size = len(data)
        frozen.addfile(info, io.BytesIO(data))
    q = shlex.quote
    with archive.open('rb') as stream:
        remote('mkdir -p '+q(work)+' && tar -xf - -C '+q(work), stdin=stream)
    reporter = ProgressReporter(script_name='Mod thread record Android compilation')
    builds = 0
    for target, extra in (('armv7a-linux-androideabi24', []),
                          ('aarch64-linux-android24', []),
                          ('aarch64-linux-android29', ['-fno-emulated-tls'])):
        target_sources = sources if target.startswith('armv7a') else ['modframework/thread_state.cpp']
        for name in target_sources:
            label = target+'-'+Path(name).stem
            object_name = label+'.o'
            flags = ['-std=c++17', '-O2', '-fPIC', '-fno-exceptions', '-fno-rtti',
                     '-Wall', '-Wextra', '-Werror', '-I.', '-Imods/builtin', '-DANDROID',
                     '-Ithird_party/bytehook/include', '-Ithird_party/shadowhook/include']
            if target.startswith('aarch64'):
                flags += ['-DMF_TRANSLATED_ARM64=1', '-mno-outline-atomics']
            command = [worker_toolchain_bin()+target+'-clang++', *flags, *extra, '-c', name, '-o', object_name]
            reporter.report(phase=label, items_completed=builds, items_total=len(sources)+2)
            try:
                built = remote('cd '+q(work)+' && '+shlex.join(command))
            except Exception as error:
                (output/(label+'.log')).write_text(str(error)+'\n')
                raise
            (output/(label+'.log')).write_bytes(built.stdout+built.stderr)
            audit = remote('cd '+q(work)+' && '+shlex.join([worker_toolchain_bin()+'llvm-readelf', '-sW', '-SW', object_name])).stdout.decode()
            # TLS symbol type and compiler controls are absent, rather than
            # merely changing from emulated TLS to a native TLS model.
            if '__emutls_' in audit or any(' TLS ' in line for line in audit.splitlines()):
                raise RuntimeError('UNEXPECTED_TLS_STORAGE '+label)
            (output/object_name).write_bytes(remote('cat '+q(work+'/'+object_name)).stdout)
            builds += 1
        print('thread_record_compile=PASS target=%s owners=%d provider=1 tls_variables=0' %
              (target, len(target_sources)-1), flush=True)
    reporter.report(phase='Android compilation and TLS audit passed', items_completed=builds, items_total=builds)
    if objects:
        audit_owners(output, objects, work)
    (output/'result.txt').write_text('thread_record_compile=PASS builds=%d owners=%d device=NOT_RUN\n' %
                                   (builds, len(OWNERS)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--objects', type=Path, help='also audit/link the complete admitted ARM64 owner cohort')
    args = parser.parse_args()
    check(args.output.resolve(), args.objects.resolve() if args.objects else None)
