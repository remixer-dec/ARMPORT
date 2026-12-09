#!/usr/bin/env python3
"""Construct a compatible built-in object using the fixed remote Android NDK.

Original source -> ARM32 compiler contract -> native ARM64 object -> typed
relocation routing + adapter companion -> compatible ARM64 object. All build
files live in the existing worker scratch, never another remote build root.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path

from armport.remote_builder import RemoteBuilder
import re
import shlex
import tarfile

from elftools.elf.elffile import ELFFile
from armport.progress_reporting import ProgressReporter
from armport.workflow_progress import WorkflowProgress
from armport.sr_mod_object import (compiler_roots, source_root, plan_builtin, record_layouts, nodes,
                                   companion_source, object_routes)
from armport.sr_mod_headers import plan_header_slots
from armport.sr_mod_types import compiler_probe, resolve_signatures, signature_requests, bind_native_contract, PROBE
from armport.sr_mod_records import RecordIndex

REPO = Path(__file__).resolve().parents[1]
STARTER = Path('/workspace/android-mod-starter')
REMOTE = '/workspace/armport-android-remote-worker/m1p-variant'
TC = '/workspace/android-ndk-r23/toolchains/llvm/prebuilt/linux-aarch64/bin/'
# Mod code keeps sp on the thread's own stack: locals whose address may escape
# go to the launcher's per-thread unsafe stack in the game window
# (__safestack_pointer_address, native/sr_hook/sr_mod_memory.cpp).
SAFE_STACK_FLAGS = ['-fsanitize=safe-stack', '-mllvm', '-safestack-use-pointer-address']
STAGES = ('Original ARM32 compiler contract', 'Native ARM64 compilation',
          'Typed object relocation transformation', 'Compatible object admission')


class RemoteBuildError(RuntimeError):
    def __init__(self, stderr):
        self.stderr = stderr
        detail = next((line for line in stderr.splitlines() if 'error:' in line), 'see remote compiler log')
        super().__init__('REMOTE_BUILD_FAILED '+detail[:600])


def remote(command, **kwargs):
    result = RemoteBuilder.from_env().execute(command, capture_output=True, **kwargs)
    if result.returncode:
        error = result.stderr.decode(errors='replace') if isinstance(result.stderr, bytes) else result.stderr
        raise RemoteBuildError(error)
    return result


def put(path, relative):
    with path.open('rb') as stream:
        remote('cat > '+shlex.quote(REMOTE+'/'+relative), stdin=stream)


def pull(relative, path):
    path.write_bytes(remote('cat '+shlex.quote(REMOTE+'/'+relative)).stdout)


SOURCE_FLAGS = ['-std=c++17', '-DANDROID', '-DMF_TRANSLATED_ARM64=1', '-I.', '-Imods/builtin', '-fno-exceptions',
                '-fno-rtti', '-fno-strict-aliasing', '-Wall', '-Wextra', '-Werror']


def _unit_warning_flags(source):
    # NDK Clang diagnoses structured-binding copies in an existing header
    # included by engine_recompile. Keep that warning visible without making
    # this non-semantic warning fatal for this unit.
    return (['-Wno-error=range-loop-construct']
            if source == 'mods/builtin/engine_recompile.cpp' else [])


def native_compile_flags(source, native_tls=False):
    """The ARM64 compile flags of a built-in unit; each object's report records
    them, so a flag change rebuilds the units (tools/arm64-full-rebuild.py)."""
    kernel_flags = ['-O3', '-ffp-contract=off'] if source == 'mods/builtin/engine_recompile.cpp' else ['-O2']
    return (SOURCE_FLAGS + _unit_warning_flags(source) + kernel_flags + ['-c', '-fPIC', '-mno-outline-atomics',
            '-fno-unwind-tables', '-fno-asynchronous-unwind-tables'] + SAFE_STACK_FLAGS +
            (['-fno-emulated-tls'] if native_tls else []))


AST_SCOPE = "shared-builtins-v1"


def _frozen_headers(cpp, source):
    """The headers under cpp reachable from source through quoted includes, searched
    next to the including file, then in cpp and cpp/mods/builtin (the starter's
    arm64-full-rebuild.py includes() uses the same rule to detect stale units)."""
    root, seen, pending = cpp.resolve(), set(), [(cpp/source).resolve()]
    while pending:
        path = pending.pop()
        if path in seen or not path.is_file():
            continue
        seen.add(path)
        for name in re.findall(r'^\s*#\s*include\s+"([^"]+)"', path.read_text(errors='replace'), re.M):
            for base in (path.parent, cpp, cpp/'mods/builtin'):
                candidate = Path(os.path.abspath(base/name))
                if candidate.is_file() and root in candidate.parents:
                    pending.append(candidate)
                    break
    return sorted(path for path in seen if path.suffix == '.h')


def build(run, source, *, native_tls=False):
    run.mkdir(exist_ok=False)
    cpp = STARTER/'src/app/src/main/cpp'
    if Path(source).parent != Path('mods/builtin') or not source.endswith('.cpp'):
        raise ValueError('EXISTING_BUILTIN_SOURCE_REQUIRED')
    source_bytes = (cpp/source).read_bytes()
    matches = list(re.finditer(
        rb'namespace\s+builtin::([A-Za-z_][A-Za-z_0-9]*)(?:::[A-Za-z_][A-Za-z_0-9]*)*\s*\{',
        source_bytes))
    # Some translation units declare a weak helper in another built-in
    # namespace before their own namespace. Prefer the unit's matching
    # namespace as the analysis root. Keep shared built-in declarations in
    # the dump so cross-namespace header helpers are still visible.
    unit = Path(source).stem
    match = next((candidate for candidate in matches
                  if candidate[1].decode() == unit), matches[0] if matches else None)
    namespace_parent = 'builtin'
    if not match:
        # Plain native support units can live outside the built-in namespace.
        # Their ordinary source/memory analysis still runs; they may not own
        # a translated boundary or require shared-header expansion.
        match = re.search(rb'namespace\s+([A-Za-z_][A-Za-z_0-9]*)\s*\{', source_bytes)
        namespace_parent = ''
    if not match:
        raise ValueError('SOURCE_NAMESPACE_REQUIRED')
    namespace = match[1].decode()
    ast_filter = namespace_parent+'::' if namespace_parent else namespace
    folder = 'compat-objects/'+unit
    report = dict(schema='armport_native_mod_build_v1', source=source, decision='STOP',
                  ast_scope=AST_SCOPE, original_source_changes=False, game_verified=False, promotion=0,
                  translation_defines={'MF_TRANSLATED_ARM64': 1})
    (run/'declared-source.json').write_text(json.dumps(report, indent=2)+'\n')
    with tarfile.open(run/'object-sources.tar', 'w') as archive:
        for path in _frozen_headers(cpp, source):
            # The remote source tree is flat. Preserve include names and
            # bundle the contents of headers linked into the public SDK.
            archive.add(path.resolve(), arcname=str(path.relative_to(cpp)), recursive=False)
        archive.add(cpp/source, arcname=source, recursive=False)
        archive.add(STARTER/'public/mod_api.h', arcname='modsdk/mod_api.h', recursive=False)
        for name in ('sr_mod_abi.hpp', 'sr_mod_data.hpp', 'sr_mod_object_support.hpp', 'sr_mod_guest_pointer.hpp', 'sr_mod_handle.hpp', 'sr_mod_resource_abi.hpp', 'sr_mod_call.hpp', 'sr_hook.h'):
            archive.add(REPO/'native/sr_hook'/name, arcname=name, recursive=False)
        archive.add(REPO/'native/sr_runtime/sr_runtime.h', arcname='sr_runtime.h', recursive=False)
        archive.add(REPO/'native/sr_marshal/sr_marshal.h', arcname='sr_marshal.h', recursive=False)
    # Forward to this exact frozen SDK, not stale remote headers.
    import io
    with tarfile.open(run/'object-sources.tar', 'a') as archive:
        data = b'#pragma once\n#include "../modsdk/mod_api.h"\n'
        info = tarfile.TarInfo('modframework/mod_api.h'); info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    with (run/'object-sources.tar').open('rb') as stream:
        remote('cd '+shlex.quote(REMOTE)+' && tar -xf - && mkdir -p '+shlex.quote(folder), stdin=stream)
    q = shlex.quote
    flags = SOURCE_FLAGS + _unit_warning_flags(source)
    compile_flags = native_compile_flags(source, native_tls)
    native_target = TC+('aarch64-linux-android29-clang++' if native_tls else 'aarch64-linux-android24-clang++')
    workflow = WorkflowProgress(run/'progress-context.json', campaign='M1P / SR-M1 compatible ARM64 object',
                                stages=STAGES, reporter=ProgressReporter(script_name='M1P / SR-M1 object compatibility'))
    try:
        with workflow.stage(STAGES[0]):
            command = [TC+'armv7a-linux-androideabi24-clang++', *flags, '-fsyntax-only',
                       '-Xclang', '-ast-dump=json', '-Xclang', '-ast-dump-filter', '-Xclang', ast_filter, source]
            output = remote('cd '+q(REMOTE)+' && '+shlex.join(command)).stdout.decode()
            roots = compiler_roots(output)
            root = source_root(roots, source, namespace_parent=namespace_parent, namespace=namespace)
            # Shared-header helpers are analysed at their call sites: expand
            # them in the unit's compilation source until none remain.
            from armport.sr_mod_inline import expand
            for _ in range(4 if namespace_parent else 0):
                expanded, count = expand(roots, root, source, source_bytes, lambda name: (cpp/name).read_bytes())
                if not count:
                    break
                source_bytes = expanded
                (run/'expanded-source.cpp').write_bytes(source_bytes)
                put(run/'expanded-source.cpp', source)
                output = remote('cd '+q(REMOTE)+' && '+shlex.join(command)).stdout.decode()
                roots = compiler_roots(output)
                root = source_root(roots, source, namespace_parent=namespace_parent, namespace=namespace)
            requests = signature_requests(root)
            abi_probe = run/'abi-probe.cpp'
            abi_probe.write_bytes(compiler_probe(source_bytes, root, requests))
            put(abi_probe, folder+'/abi-probe.cpp')
            abi_command = [TC+'armv7a-linux-androideabi24-clang++', *flags, '-fsyntax-only',
                           '-Xclang', '-ast-dump=json', '-Xclang', '-ast-dump-filter',
                           '-Xclang', PROBE, folder+'/abi-probe.cpp']
            abi_output = remote('cd '+q(REMOTE)+' && '+shlex.join(abi_command)).stdout.decode()
            abi_types = resolve_signatures(compiler_roots(abi_output), requests, source_model=True)
            (run/'abi-signatures.json').write_text(json.dumps([
                dict(expression=expression, **abi_types[identifier])
                for identifier, expression in requests], indent=2)+'\n')
            # NDK 14's complete-layout dump crashes on uninstantiated standard
            # library templates. Ask only for actual source records and force
            # their layouts with generated sizeof probes, never std internals.
            records = RecordIndex(root)
            probes = records.probes()
            probe = run/'layout-probe.cpp'
            probe.write_bytes(source_bytes+('\n'+'\n'.join(probes)+'\n').encode())
            put(probe, folder+'/layout-probe.cpp')
            layout_command = [TC+'armv7a-linux-androideabi24-clang++', *flags, '-fsyntax-only',
                              '-Xclang', '-fdump-record-layouts', folder+'/layout-probe.cpp']
            layout_output = remote('cd '+q(REMOTE)+' && ulimit -c 0 && '+shlex.join(layout_command)).stdout.decode()
            plan, transformed = plan_builtin(source_bytes, root, source,
                record_layouts(layout_output, namespace, names=records.layout_names(),
                               namespace_parent=namespace_parent), abi_types)
            plan['native_build'] = dict(api=29 if native_tls else 24,
                                        tls='elf' if native_tls else 'ndk-default')
            if not namespace_parent and (not plan["native_only"] or plan["patch_support"] or
                    any(plan.get(key) for key in ("guest_pointer_fields", "guest_pointer_casts",
                        "guest_pointer_views", "guest_records", "indirect_game_calls", "guest_field_accessors"))):
                raise ValueError("PLAIN_NAMESPACE_NATIVE_HELPER_REQUIRED")
            # Several translation units can implement one mod namespace.
            # Their generated external adapter symbols must stay distinct.
            if unit != namespace:
                plan['object_namespace'] = unit
            # Inspect the same original compiler graph across shared headers.
            # Original files remain frozen; generated views are staged only for
            # ARM64 compilation after all ARM32 contract extraction completes.
            with tarfile.open(run/'object-sources.tar') as archive:
                header_sources = {entry.name: archive.extractfile(entry).read()
                    for entry in archive.getmembers() if entry.isfile() and entry.name.endswith('.h')}
            header_views, header_contracts = plan_header_slots(roots, plan['hooks'], header_sources)
            plan['shared_header_slots'] = header_contracts
            view_archive = run/'header-views.tar'
            with tarfile.open(view_archive, 'w') as archive:
                for filename, data in sorted(header_views.items()):
                    entry = tarfile.TarInfo(filename); entry.size = len(data)
                    archive.addfile(entry, io.BytesIO(data))
            (run/'compiler-contract.json').write_text(json.dumps(plan, indent=2)+'\n')
            # Preserve only the immutable source artifact and selected contract,
            # not a redundant 0.5-MiB verbose compiler AST.
            (run/'compilation-view.cpp').write_bytes(transformed)
            (run/'adapters.cpp').write_text(companion_source(plan))
        with workflow.stage(STAGES[1]):
            with view_archive.open('rb') as stream:
                remote('cd '+q(REMOTE)+' && tar -xf -', stdin=stream)
            put(run/'compilation-view.cpp', folder+'/compilation-view.cpp')
            put(run/'adapters.cpp', folder+'/adapters.cpp')
            for name in ('compilation-view', 'adapters'):
                command = [native_target, *compile_flags,
                           folder+'/'+name+'.cpp', '-o', folder+'/'+name+'.o']
                remote('cd '+q(REMOTE)+' && '+shlex.join(command))
            pull(folder+'/compilation-view.o', run/'native.o')
            # ARM32 mangled names are not native object identities. Obtain the
            # actual ARM64 declarations and independently compare their ABI.
            native_source = folder+'/compilation-view.cpp'
            native_command = [native_target, *flags, '-fsyntax-only',
                              '-Xclang', '-ast-dump=json', '-Xclang', '-ast-dump-filter',
                              '-Xclang', ast_filter, native_source]
            native_roots = compiler_roots(remote('cd '+q(REMOTE)+' && '+shlex.join(native_command)).stdout.decode())
            native_root = source_root(native_roots, native_source, namespace_parent=namespace_parent, namespace=namespace)
            native_requests = signature_requests(native_root)
            native_probe = run/'native-abi-probe.cpp'
            native_probe.write_bytes(compiler_probe(transformed, native_root, native_requests))
            put(native_probe, folder+'/native-abi-probe.cpp')
            native_command[-3:] = ['-Xclang', PROBE, folder+'/native-abi-probe.cpp']
            native_types = resolve_signatures(compiler_roots(remote(
                'cd '+q(REMOTE)+' && '+shlex.join(native_command)).stdout.decode()), native_requests)
            (run/'native-abi-signatures.json').write_text(json.dumps([
                dict(expression=expression, **native_types[identifier])
                for identifier, expression in native_requests], indent=2)+'\n')
            plan = bind_native_contract(plan, native_root, native_types)
            (run/'compiler-contract.json').write_text(json.dumps(plan, indent=2)+'\n')
            # Bind and compile the adapter's actual native C++ prototype. Guest
            # widths never come from sizeof(native_argument) or an ABI cast.
            (run/'adapters.cpp').write_text(companion_source(plan))
            put(run/'adapters.cpp', folder+'/adapters.cpp')
            command = [native_target, *compile_flags,
                       folder+'/adapters.cpp', '-o', folder+'/adapters.o']
            remote('cd '+q(REMOTE)+' && '+shlex.join(command))
        with workflow.stage(STAGES[2]):
            with (run/'native.o').open('rb') as stream:
                elf = ELFFile(stream)
                table = elf.get_section_by_name('.symtab')
                symbols = {symbol.name for symbol in table.iter_symbols() if symbol.name}
            routes = object_routes(plan, symbols)
            # llvm-objcopy applies binding changes to the original symbol name
            # before applying --redefine-sym. Changing the renamed spelling
            # would leave a local definition beside an unresolved global.
            hook_symbols={hook.get('native_symbol', hook['symbol']) for hook in plan['hooks']}
            # Symbol lists can exceed the worker's SSH command-length limit.
            command = [TC+'llvm-objcopy']
            if routes:
                names = run/'redefine-symbols.txt'
                names.write_text(''.join(f'{old} {new}\n' for old, new in routes))
                put(names, folder+'/'+names.name)
                command.append('--redefine-syms='+folder+'/'+names.name)
            globals_to_export = [old for old, _ in routes if old in hook_symbols]
            if globals_to_export:
                names = run/'globalize-symbols.txt'
                names.write_text(''.join(name+'\n' for name in globals_to_export))
                put(names, folder+'/'+names.name)
                command.append('--globalize-symbols='+folder+'/'+names.name)
            command += [folder+'/compilation-view.o', folder+'/routed.o']
            remote('cd '+q(REMOTE)+' && '+shlex.join(command))
            remote('cd '+q(REMOTE)+' && '+shlex.join([TC+'ld.lld', '-r', folder+'/routed.o',
                                                    folder+'/adapters.o', '-o', folder+'/compatible.o']))
            pull(folder+'/compatible.o', run/'compatible.o')
        with workflow.stage(STAGES[3]):
            with (run/'compatible.o').open('rb') as stream:
                elf = ELFFile(stream)
                if elf['e_machine'] != 'EM_AARCH64' or elf['e_type'] != 'ET_REL':
                    raise ValueError('COMPATIBLE_OBJECT_ARCHITECTURE')
                marker = elf.get_section_by_name('.armport.mod.compat')
                if marker is None or b'guest32;native64;typed-core' not in marker.data():
                    raise ValueError('COMPATIBLE_OBJECT_CONTRACT_MISSING')
                table = elf.get_section_by_name('.symtab')
                entries = {symbol.name: symbol for symbol in table.iter_symbols() if symbol.name}
                if native_tls and any(name.startswith(('__emutls_v.', '__emutls_t.')) for name in entries):
                    raise ValueError('NATIVE_TLS_OBJECT_CONTAINS_EMULATED_TLS')
                for _, new in routes:
                    matched=[symbol for symbol in table.iter_symbols() if symbol.name==new]
                    allocator=new in ('sr_mod_malloc','sr_mod_calloc','sr_mod_free','sr_mod_realloc')
                    if len(matched)!=1 or (matched[0]['st_shndx']=='SHN_UNDEF')!=allocator:
                        raise ValueError('COMPATIBLE_ROUTE_UNRESOLVED_OR_AMBIGUOUS')
                if plan['hooks']:
                    raw_method = routes[0][0]
                    if raw_method not in entries or entries[raw_method]['st_shndx'] != 'SHN_UNDEF':
                        raise ValueError('FRAMEWORK_OWNERSHIP_PATH_MISSING')
                if plan['game_calls'] and not any('Runtime' in name and 'resolve_built_in_guest_call_target' in name
                                                  and symbol['st_shndx']=='SHN_UNDEF' for name,symbol in entries.items()):
                    raise ValueError('FRAMEWORK_TYPED_CALL_OWNERSHIP_PATH_MISSING')
            report.update(decision='PASS', native_tls=native_tls, native_api=29 if native_tls else 24,
                          compile_flags=compile_flags,
                          hooks=len(plan['hooks']), pointer_guards=plan['pointer_guards_retargeted'],
                          guest_pointer_views=plan['guest_pointer_views'], indirect_game_calls=len(plan['indirect_game_calls']),
                          guest_field_accessors=plan.get('guest_field_accessors', 0),
                          object_bytes=(run/'compatible.o').stat().st_size, remote_object=REMOTE+'/'+folder+'/compatible.o')
            # One identity protects the admitted immutable artifact boundary,
            # including source, compiler contract and both executable objects.
            artifact = run/'object-artifact.tar'
            with tarfile.open(artifact, 'w') as archive:
                for name in ('object-sources.tar', 'compiler-contract.json', 'native.o',
                             'compatible.o', 'compilation-view.cpp', 'adapters.cpp', 'header-views.tar',
                             'abi-probe.cpp', 'abi-signatures.json', 'native-abi-probe.cpp',
                             'native-abi-signatures.json'):
                    archive.add(run/name, arcname=name, recursive=False)
            report.update(artifact=artifact.name, artifact_sha256=hashlib.sha256(artifact.read_bytes()).hexdigest())
            # Originals and archive remain; native/adapter scratch is rebuildable.
            remote('rm -- '+shlex.join([REMOTE+'/'+folder+'/'+name for name in
                   ('compilation-view.o', 'adapters.o', 'routed.o')]))
    except Exception as error:
        if isinstance(error, RemoteBuildError):
            (run/'remote-compiler-error.log').write_text(error.stderr)
        report['reason'] = str(error)[:1800]
        print('compatible object construction=STOP '+str(error)[:400], flush=True)
        raise
    finally:
        (run/'object-build-report.json').write_text(json.dumps(report, indent=2)+'\n')
    print('compatible ARM64 object=PASS hooks=%d guard_views=%d pointer_views=%d field_accessors=%d virtual_calls=%d bytes=%d; game verification=NOT_RUN' %
          (report['hooks'], report['pointer_guards'], report['guest_pointer_views'], report['guest_field_accessors'], report['indirect_game_calls'], report['object_bytes']), flush=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', type=Path, required=True)
    parser.add_argument('--source', required=True)
    parser.add_argument('--native-tls', action='store_true', help='Android 10+ native ELF TLS variant')
    args = parser.parse_args()
    try:
        build(args.run.resolve(), args.source, native_tls=args.native_tls)
    except Exception:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
