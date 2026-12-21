#!/usr/bin/env python3
"""Construct the shared launcher memory foundation in the fixed Android builder.

This is a native service admission, not an APK or mod-game readiness gate.
The original linked product's existing artifact boundaries are reused.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import shlex
import tarfile

from elftools.elf.elffile import ELFFile
from armport.machine_paths import mod_cpp_dir, mod_sdk_dir, worker_variant_dir
from armport.sr_hook import build_hook_map
from armport.sr_mod_imports import product_import_calls
from armport.sr_activity_startup import product_activity_startup
if __package__:
    from .sr_mod_memory_verify import remote, REPO, android_compiler
else:
    from sr_mod_memory_verify import remote, REPO, android_compiler

SOURCES = ('sr_hook.c', 'sr_hook.h', 'sr_near_memory.h', 'sr_hook_trampoline.S', 'sr_mod_memory.cpp',
           'sr_mod_memory.h', 'sr_mod_new.cpp', 'sr_mod_library.cpp',
           'sr_mod_library.h', 'sr_mod_compat.cpp', 'sr_mod_compat.h', 'sr_mod_host_api.h',
           'sr_mod_android_bootstrap.cpp', 'sr_mod_launcher.cpp', 'sr_mod_abi.hpp',
           'sr_mod_call.hpp', 'sr_mod_data.hpp', 'sr_mod_handle.hpp', 'sr_mod_handle.cpp',
           'tests/mod_library_admit.cpp')


def freeze_hook_sources(archive):
    """Keep native hook assembly and its runtime headers in one source bundle."""
    for name in SOURCES:
        archive.add(REPO / 'native/sr_hook' / name, arcname=name, recursive=False)
    for name in ('sr_runtime.h', 'sr_fp_status_asm.h'):
        archive.add(REPO / 'native/sr_runtime' / name, arcname=name, recursive=False)
    archive.add(REPO / 'native/sr_marshal/sr_marshal.h', arcname='sr_marshal.h', recursive=False)


def binding_header(plan, hook_map, imports=(), activity_startup=None):
    entries = sorted(hook_map['map'], key=lambda row: row['guest'])
    if (not entries or len(entries) != plan['hook_map_entries'] or
        len({row['guest'] for row in entries}) != len(entries)):
        raise ValueError('PRODUCT_ENTRY_MAP_REQUIRED')
    for row in entries:
        if (row.get('isa') not in ('arm', 'thumb') or row['arm32_offset'] & 1 or
                bool(row['guest'] & 1) != (row['isa'] == 'thumb')):
            raise ValueError('PRODUCT_ENTRY_ISA_TAG_REQUIRED')
    # Thumb's low bit describes the source ISA, not a different image base.
    # Keep tagged entry keys unchanged for lookup and hook admission.
    bases = {(row['guest'] & ~1) - row['arm32_offset'] for row in entries}
    if len(bases) != 1: raise ValueError('UNIQUE_PRODUCT_GUEST_BASE_REQUIRED')
    base = bases.pop()
    regions = plan['guest_image_regions']
    if not regions or any(row['size'] <= 0 or row['offset'] < 0 or
                          base + row['offset'] + row['size'] > 2**32 for row in regions):
        raise ValueError('PRODUCT_REGION_CONTRACT_REQUIRED')
    if any(a['offset'] + a['size'] > b['offset'] for a, b in zip(regions, regions[1:])):
        raise ValueError('PRODUCT_REGIONS_OVERLAP')
    lines = ['#pragma once', '#include "sr_mod_compat.h"', '#include "sr_mod_host_api.h"',
             'static constexpr char sr_product_library[] = "libMBExpMobile.so";',
             'static constexpr uint32_t sr_product_guest_base = ' + hex(base) + ';',
             'static const sr_mod_entry sr_product_entries[] = {']
    lines += ['{' + hex(row['guest']) + ', ' + hex(row['arm64_offset']) + '},' for row in entries]
    lines += ['};', 'static const sr_mod_region sr_product_regions[] = {']
    lines += ['{' + hex(row['offset']) + ', ' + str(row['size']) + ', ' +
              ('true' if row['writable'] else 'false') + '},' for row in regions]
    lines += ['};']
    if imports:
        entry_keys = {entry['guest'] & ~1 for entry in entries}
        if (len({row['source_guest'] for row in imports}) != len(imports) or
                any(row['source_guest'] & 3 or not base <= row['source_guest'] < 2**32 or
                    not 0 < row['target_guest'] < 2**32 or row['target_guest'] & 3 or
                    row['host_offset'] <= 0 or
                    row['source_guest'] in entry_keys
                    for row in imports)):
            raise ValueError('PRODUCT_IMPORT_CALL_MAP_INVALID')
        lines += ['static const sr_mod_import_call sr_product_import_calls[] = {']
        lines += ['{' + hex(row['source_guest']) + ', ' + hex(row['target_guest']) + ', ' +
                  hex(row['host_offset']) + '},' for row in sorted(imports, key=lambda row: row['source_guest'])]
        lines += ['};']
    else:
        lines += ['static const sr_mod_import_call* const sr_product_import_calls = nullptr;']
    lines += ['static constexpr size_t sr_product_import_call_count = ' + str(len(imports)) + ';']
    if activity_startup is None:
        lines += ['static constexpr sr_mod_activity_startup sr_product_activity_startup{};']
    else:
        row = activity_startup
        route = next((entry for entry in entries if entry['guest'] == row['guest']), None)
        fields = [row[name] for name in ('activity_offset', 'ready_offset', 'status_offset')]
        if (route is None or route['isa'] != 'arm' or route['arm64_offset'] != row['host_offset'] or
                len(set(fields)) != 3 or any(value < 0 or value % 4 or value+4 > row['source_object_bytes'] for value in fields)):
            raise ValueError('PRODUCT_ACTIVITY_STARTUP_CONTRACT_INVALID')
        lines += ['static constexpr sr_mod_activity_startup sr_product_activity_startup{' +
                  ', '.join(hex(row[name]) for name in ('guest', 'host_offset', 'activity_offset',
                      'ready_offset', 'status_offset', 'source_object_bytes')) + '};']
    return '\n'.join(lines) + '\n'


def prepare(run, product_proof, baseline, map_path):
    plan = json.loads((product_proof / 'plan.json').read_text())
    hook_map = json.loads(map_path.read_text())
    if json.loads((baseline / 'checkpoint.json').read_text())['status'] != 'COMPLETE':
        raise ValueError('ACCEPTED_PRODUCT_REQUIRED')
    libs = baseline / 'product-android/libraries'
    for row in plan['libraries']:
        path = libs / row['name']
        if path.stat().st_size != row['bytes'] or hashlib.sha256(path.read_bytes()).hexdigest() != row['sha256']:
            raise ValueError('ACCEPTED_PRODUCT_BOUNDARY_MISMATCH ' + row['name'])
    # Older fixed-hook proof plans did not carry data regions. These belong
    # to the accepted source image contract, never to a guessed hook range.
    configuration = json.loads((baseline / 'product-module-config.json').read_text())
    image = json.loads((Path(configuration['prelink_dir']) / 'libMBExpMobile.so.srimg.json').read_text())
    regions = [dict(offset=segment['rva'], size=segment['memsz'], writable=bool(segment['flags'] & 2))
               for segment in image['segments'] if segment['flags'] & 4]
    if ('guest_image_regions' in plan and plan['guest_image_regions'] != regions):
        raise ValueError('PRODUCT_REGION_CONTRACT_MISMATCH')
    if image['rva_low'] != 0 or image['rva_high'] != max(row['offset'] + row['size'] for row in regions):
        raise ValueError('PRODUCT_REGION_EXTENT_MISMATCH')
    if {(row['guest'] & ~1) - row['arm32_offset'] for row in hook_map['map']} != {image['guest_base']}:
        raise ValueError('PRODUCT_REGION_GUEST_BASE_MISMATCH')
    current_map = build_hook_map(baseline / 'emission-v2-5/libMBExpMobile.so', libs / 'libMBExpMobile.so',
                                 build_id=plan['build_id'])
    selected = lambda mapping: [(row['guest'], row['arm32_offset'], row['arm64_offset'], row['isa'])
                               for row in mapping['map']]
    if selected(current_map) != selected(hook_map): raise ValueError('ACCEPTED_PRODUCT_ENTRY_MAP_MISMATCH')
    plan = dict(plan, guest_image_regions=regions)
    imports = product_import_calls(configuration, libs)
    startup = product_activity_startup(Path(configuration['mb_source']),
        Path(configuration['prelink_dir']) / 'libMBExpMobile.so.srimg', hook_map)
    header = binding_header(plan, hook_map, imports, startup)
    (run / 'sr-mod-product-binding.h').write_text(header)
    cpp = mod_cpp_dir()
    with tarfile.open(run / 'launcher-memory-sources.tar', 'x') as frozen:
        freeze_hook_sources(frozen)
        for folder, names in (('modframework', ('runtime.cpp', 'runtime.h', 'elf_loader.cpp', 'elf_loader.h',
                                                'policy.cpp', 'policy.h', 'text_template.cpp', 'text_template.h')),
                              ('modding', ('hooks.cpp', 'hooks.h', 'callbacks.h', 'callbacks.cpp', 'game_threads.h'))):
            for name in names: frozen.add(cpp / folder / name, arcname=folder + '/' + name, recursive=False)
        frozen.add(mod_sdk_dir() / 'mod_api.h', arcname='mod_api_public.h', recursive=False)
        for name, data in (
                ('modframework/mod_api.h', '#pragma once\n#include "../mod_api_public.h"\n'),
                ('sr-mod-product-binding.h', header),
                ('host-exports.map', '{ global: JNI_OnLoad; Java_*; sr_mod_launcher_bind_memory; sr_mod_launcher_bind_game; sr_mod_launcher_bind_handles; sr_mod_launcher_bind_creation; sr_mod_launcher_bind_threads; local: *; };\n'),
                ('bootstrap-exports.map', '{ global: JNI_OnLoad; Java_com_taleworlds_mbwarband_game_NativeCompatibility_*; local: *; };\n')):
            encoded = data.encode(); info = tarfile.TarInfo(name); info.size = len(encoded)
            frozen.addfile(info, io.BytesIO(encoded))
        for name in ('bytehook', 'shadowhook'):
            frozen.add(cpp / 'third_party' / name / 'include' / (name + '.h'), arcname=name + '.h', recursive=False)
    print('launcher_memory_inputs=READY product_entries=%d call_only_imports=%d source_mod_changes=no' %
          (len(hook_map['map']), len(imports)))


def build(run):
    remote_dir, compiler = worker_variant_dir() + '/launcher-memory', android_compiler()
    archive = run / 'launcher-memory-sources.tar'
    report = dict(schema='armport_launcher_memory_build_v1', decision='STOP',
                  source_artifact_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
                  game_verified=False, apk_built=False, promotion=0)
    try:
        with archive.open('rb') as stream:
            remote('mkdir -p ' + shlex.quote(remote_dir) + ' && cd ' + shlex.quote(remote_dir) + ' && tar -xf -', stdin=stream)
        dependencies = worker_variant_dir() + '/libraries'
        flags = ['-std=c++17', '-O2', '-fPIC', '-fno-exceptions', '-fno-rtti', '-mno-outline-atomics',
                 '-fvisibility=hidden', '-Wall', '-Wextra', '-Werror', '-I.', '-fuse-ld=lld', '-static-libstdc++',
                 '-Wl,--no-undefined', '-Wl,--exclude-libs,ALL', '-Wl,--build-id=none', '-Wl,--fatal-warnings']
        commands = [
            [compiler.replace('clang++', 'clang'), '-O2', '-fPIC', '-I.', '-c', 'sr_hook.c', '-o', 'sr_hook.o'],
            [compiler.replace('clang++', 'clang'), '-O2', '-fPIC', '-I.', '-c', 'sr_hook_trampoline.S', '-o', 'sr_hook_trampoline.o'],
            [compiler, *flags, '-shared', '-Wl,--wrap=fclose', '-Wl,--version-script=host-exports.map',
             '-Wl,-z,separate-loadable-segments,-z,max-page-size=65536,-z,common-page-size=65536',
             'sr_mod_launcher.cpp', 'sr_mod_compat.cpp', 'sr_mod_memory.cpp', 'sr_mod_new.cpp', 
             'sr_mod_handle.cpp',
             'modframework/runtime.cpp', 'modframework/elf_loader.cpp', 'modframework/policy.cpp',
             'modframework/text_template.cpp', 'modding/hooks.cpp', 'modding/callbacks.cpp', 'sr_hook.o', 'sr_hook_trampoline.o',
             '-L' + dependencies, '-lbytehook', '-lshadowhook', '-llog', '-lEGL', '-ldl', '-o', 'libmodlauncher.so'],
            [compiler, *flags, '-shared', '-Wl,--version-script=bootstrap-exports.map',
             'sr_mod_android_bootstrap.cpp', 'sr_mod_library.cpp', '-llog', '-ldl', '-o', 'libsrmodloader.so'],
            [compiler, *flags, 'sr_mod_library.cpp', 'tests/mod_library_admit.cpp', '-ldl', '-o', 'native-library-admit'],
        ]
        for command in commands: remote('cd ' + shlex.quote(remote_dir) + ' && ' + shlex.join(command))
        members = ('libmodlauncher.so', 'libsrmodloader.so', 'native-library-admit')
        artifact = remote('cd ' + shlex.quote(remote_dir) + ' && tar -cf - ' + shlex.join(members)).stdout
        if len(artifact) > 8 * 1024 * 1024: raise ValueError('LAUNCHER_FOUNDATION_ARTIFACT_SIZE')
        with tarfile.open(fileobj=io.BytesIO(artifact)) as sealed:
            for name in members[:2]:
                elf = ELFFile(io.BytesIO(sealed.extractfile(name).read()))
                if elf['e_machine'] != 'EM_AARCH64' or elf['e_type'] != 'ET_DYN': raise ValueError('NATIVE_LAUNCHER_ARCHITECTURE')
                symbols = {symbol.name for symbol in elf.get_section_by_name('.dynsym').iter_symbols()
                           if symbol['st_shndx'] != 'SHN_UNDEF'}
                if 'JNI_OnLoad' not in symbols or any(symbol.startswith(('_Zn', '_Zd', '__cxa_', '_Unwind_')) for symbol in symbols):
                    raise ValueError('NATIVE_LAUNCHER_EXPORT_CONTRACT')
                if name == 'libmodlauncher.so' and not {'sr_mod_launcher_bind_memory', 'sr_mod_launcher_bind_game',
                                                       'sr_mod_launcher_bind_handles', 'sr_mod_launcher_bind_creation',
                                                       'sr_mod_launcher_bind_threads'} <= symbols:
                    raise ValueError('NATIVE_LAUNCHER_BINDING_MISSING')
        (run / 'launcher-memory-artifact.tar').write_bytes(artifact)
        report.update(decision='PASS', artifact_sha256=hashlib.sha256(artifact).hexdigest(),
                      artifact_bytes=len(artifact), remote_directory=remote_dir)
        print('native_launcher_foundation=PASS native_libraries=2 apk_built=no game_verified=no')
    finally:
        (run / 'launcher-memory-build-report.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prepare', 'build'))
    parser.add_argument('--run', type=Path, required=True)
    parser.add_argument('--product-proof', type=Path, required=True)
    parser.add_argument('--hook-map', type=Path, required=True)
    parser.add_argument('--baseline', type=Path)
    args = parser.parse_args()
    if args.action == 'prepare' and args.baseline is None:
        parser.error('prepare requires --baseline')
    prepare(args.run, args.product_proof, args.baseline, args.hook_map) if args.action == 'prepare' else build(args.run)
