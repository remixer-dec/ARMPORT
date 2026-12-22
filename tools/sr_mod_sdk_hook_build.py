#!/usr/bin/env python3
"""Construct automatic public hook adapters with the fixed Android builder.

The frozen package and public headers are the entire input. No framework
sources or private headers enter compilation. This component artifact proves
typed-hook construction only; it is not a full compatible package or an APK.
"""
import argparse
import hashlib
import io
import json
import posixpath
from pathlib import Path
import shlex
import tarfile

from armport.machine_paths import mod_sdk_dir, worker_toolchain_bin, worker_variant_dir
from armport.workflow_progress import WorkflowProgress
from armport.sr_mod_ast import nodes
from armport.sr_mod_object import compiler_roots
from armport.sr_mod_types import PROBE, resolve_signatures
from armport.sr_mod_sdk_hooks import extract_public_hooks, public_adapter_view
from armport.sr_mod_patch_declarations import extract_patch_buffers
if __package__:
    from .sr_mod_object_build import remote
    from .sr_mod_patch_sources import platform_header
else:
    from sr_mod_object_build import remote
    from sr_mod_patch_sources import platform_header

STAGES = ('Freeze package and public SDK', 'Derive ARM32 public hook contracts',
          'Compile generated ARM64 hook adapters')


def construct(config, output):
    package = Path(config['package_root']).resolve()
    source = config['source']
    source_path = package/source
    if source_path.suffix not in ('.cpp', '.cc', '.cxx'):
        raise ValueError('PUBLIC_HOOK_CPP_SOURCE_REQUIRED')
    inputs = sorted(path for path in package.rglob('*') if path.is_file() and
                    (path == source_path or path.suffix in ('.h', '.hpp', '.hh', '.hxx', '.inc', '.inl')))
    for path in inputs:
        if not path.resolve().is_relative_to(package) or path.relative_to(package).parts[0] == 'modsdk' or path.name == 'mod_api.h':
            raise ValueError('PACKAGE_INPUT_NOT_OWNED_OR_SDK_SHADOWED')
    if source_path not in inputs:
        raise ValueError('PACKAGE_SOURCE_REQUIRED')
    aliases = config.get('sdk_include_aliases', [])
    if len(aliases) != len(set(aliases)):
        raise ValueError('UNIQUE_PUBLIC_SDK_ALIASES_REQUIRED')
    for name in aliases:
        path = Path(name)
        if path.is_absolute() or '..' in path.parts or path.parts[0] == 'modsdk' or (package/path).exists():
            raise ValueError('PUBLIC_SDK_INCLUDE_ALIAS_CONFLICT')
    include_dirs = config.get('include_dirs', ['.'])
    for name in include_dirs:
        path = Path(name)
        if path.is_absolute() or '..' in path.parts or not (package/path).resolve().is_relative_to(package):
            raise ValueError('PACKAGE_INCLUDE_PATH_NOT_OWNED')
    output.mkdir(exist_ok=False)
    workflow = WorkflowProgress(output/'progress-context.json',
        campaign='M1P / SR-M1 automatic public hook production', stages=STAGES)
    report = dict(decision='STOP', component='PUBLIC_TYPED_GAME_HOOKS',
                  full_package_compatible=False, game_verified=False, apk_built=False,
                  original_mod_source_changes=False, public_headers_only=True, promotion=0)
    workdir = worker_variant_dir()+'/public-package-hooks'
    q = shlex.quote
    flags = ['-std=c++17', '-DMF_TRANSLATED_ARM64=1', '-I.', '-Imodsdk', '-I'+str(Path(source).parent), *['-I'+name for name in include_dirs],
             '-fno-exceptions', '-fno-rtti', '-Wall', '-Wextra', '-Werror']
    try:
        with workflow.stage(STAGES[0]):
            with tarfile.open(output/'original-public-hook-inputs.tar', 'x') as archive:
                for path in inputs:
                    archive.add(path, arcname=str(path.relative_to(package)), recursive=False)
                for name in ('mod_api.h', 'mod_compat.hpp'):
                    archive.add(mod_sdk_dir()/name, arcname='modsdk/'+name, recursive=False)
                for name in aliases:
                    data = b'#pragma once\n#include <modsdk/mod_api.h>\n'
                    entry = tarfile.TarInfo(name); entry.size = len(data)
                    archive.addfile(entry, io.BytesIO(data))
            remote('rm -rf '+q(workdir)+' && mkdir -p '+q(workdir))
            with (output/'original-public-hook-inputs.tar').open('rb') as stream:
                remote('cd '+q(workdir)+' && tar -xf -', stdin=stream)
            report['source_artifact_sha256'] = hashlib.sha256((output/'original-public-hook-inputs.tar').read_bytes()).hexdigest()
            with tarfile.open(output/'original-public-hook-inputs.tar') as archive:
                source_bytes = archive.extractfile(source).read()
            frozen = {str(path.relative_to(package)) for path in inputs} | set(aliases) | {'modsdk/mod_api.h', 'modsdk/mod_compat.hpp'}
        with workflow.stage(STAGES[1]):
            command = [worker_toolchain_bin()+'armv7a-linux-androideabi24-clang++', *flags, '-fsyntax-only',
                       '-MD', '-MF', 'original-inputs.d', '-MT', 'public_hook_contract',
                       '-Xclang', '-ast-dump=json', source]
            roots = compiler_roots(remote('cd '+q(workdir)+' && '+shlex.join(command)).stdout.decode())
            dependencies = remote('cd '+q(workdir)+' && cat original-inputs.d').stdout.decode()
            target, separator, body = dependencies.replace('\\\n', ' ').partition(':')
            if not separator or target.strip() != 'public_hook_contract':
                raise ValueError('PUBLIC_HOOK_DEPENDENCY_CONTRACT_REQUIRED')
            dependencies = {posixpath.normpath(name) for name in shlex.split(body)}
            if source not in dependencies or 'modsdk/mod_api.h' not in dependencies:
                raise ValueError('PUBLIC_HOOK_FROZEN_SOURCE_AND_SDK_REQUIRED')
            for name in dependencies:
                if name not in frozen and not platform_header(name):
                    raise ValueError('PUBLIC_HOOK_UNFROZEN_INCLUDE_DENIED')
            if len(roots) != 1 or roots[0].get('kind') != 'TranslationUnitDecl':
                raise ValueError('COMPLETE_PACKAGE_COMPILER_GRAPH_REQUIRED')
            root = roots[0]
            patches = extract_patch_buffers(root)
            if patches:
                (output/'public-patch-contracts.json').write_text(json.dumps(patches, indent=2)+'\n')
                report['constructed_patch_requests'] = len(patches)
                report['patch_qualification'] = 'NOT_RUN'
                if config.get('game_source'):
                    from armport.sr_patch import _Elf
                    from armport.io import sha256_file
                    original_game = Path(config['game_source'])
                    identity = sha256_file(original_game)
                    game = _Elf(original_game, machine='EM_ARM', bits=32)
                    for patch in patches:
                        expected = bytes.fromhex(patch['expected'])
                        if patch['target_library'] != config['game_library'] or game.read(patch['rva'], len(expected)) != expected:
                            raise ValueError('PUBLIC_PATCH_SOURCE_BINDING_DIFFERS')
                    if sha256_file(original_game) != identity:
                        raise ValueError('PUBLIC_PATCH_GAME_SOURCE_CHANGED')
                    report['game_source_sha256'] = identity
                    report['patch_source_binding'] = 'PASS'
            hooks, _ = extract_public_hooks(root)
            if not hooks:
                raise ValueError('PUBLIC_GAME_HOOK_CANARY_REQUIRED')
            requests = [(hook['identifier'], 'decltype(&'+hook['name']+')') for hook in hooks]
            # Freestanding public packages may declare a restricted libc ABI.
            # Do not introduce unrelated platform headers into that source.
            # This component currently declines resource handles; their SDK
            # identity remains mandatory in the general resource producer.
            probe = 'namespace '+PROBE+'_source {\n'+''.join(
                'using type_'+str(index)+' = '+expression+';\n' for index, (_, expression) in enumerate(requests))+'}\n'
            probe_bytes = source_bytes+('\n'+probe).encode()
            remote('cat > '+q(workdir+'/abi-probe.cpp'), input=probe_bytes)
            command[-1] = 'abi-probe.cpp'
            abi_roots = compiler_roots(remote('cd '+q(workdir)+' && '+shlex.join(command)).stdout.decode())
            abi = resolve_signatures(abi_roots, requests, source_model=True, require_sdk_definitions=False)
            view, contracts = public_adapter_view(source_bytes, root, source, abi)
            (output/'compilation-view.cpp').write_bytes(view)
            (output/'public-hook-contracts.json').write_text(json.dumps(contracts, indent=2)+'\n')
            report['constructed_hook_contracts'] = len(contracts)
        with workflow.stage(STAGES[2]):
            remote('cat > '+q(workdir+'/compilation-view.cpp'), input=view)
            command = [worker_toolchain_bin()+'aarch64-linux-android24-clang++', *flags, '-O2', '-fPIC',
                '-mno-outline-atomics', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
                '-c', 'compilation-view.cpp', '-o', 'public-hook-component.arm64.o']
            remote('cd '+q(workdir)+' && '+shlex.join(command))
            artifact = remote('cat '+q(workdir+'/public-hook-component.arm64.o')).stdout
            (output/'public-hook-component.arm64.o').write_bytes(artifact)
            report.update(decision='CONSTRUCTED_TYPED_HOOK_COMPONENT', artifact_bytes=len(artifact))
            print('automatic_public_hooks=CONSTRUCTED hooks=%d public_headers_only=yes game_verified=no full_package_compatible=no' % len(contracts))
    except Exception as error:
        report['reason'] = str(error)[:600]
        if getattr(error, 'stderr', None):
            (output/'compiler-failure.log').write_text(error.stderr)
        raise
    finally:
        (output/'construction-report.json').write_text(json.dumps(report, indent=2)+'\n')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    construct(json.loads(args.config.read_text()), args.output.resolve())
