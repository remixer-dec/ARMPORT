#!/usr/bin/env python3
"""Freeze and extract original ARM32 mod patch buffers in the fixed builder.

With package_root, ordinary public-SDK sources use a staged public header and
their own include directories, without framework sources or a namespace rule.
The existing built-in input artifact contract is preserved.
"""
import argparse
import json
from pathlib import Path
import shlex
import posixpath
import tarfile
import io

from armport.machine_paths import mod_cpp_dir, mod_frontend_dir, mod_sdk_dir, worker_toolchain_bin, worker_variant_dir
from armport.io import sha256_file, stable_digest
from armport.sr_mod_object import compiler_roots, source_root
from armport.sr_mod_patch_declarations import extract_patch_buffers
from armport.sr_patch import _Elf
from armport.workflow_progress import WorkflowProgress
if __package__:
    from .sr_mod_object_build import remote
    from .sr_mod_readiness_inventory import audit_builtin_patch_spans
else:
    from sr_mod_object_build import remote
    from sr_mod_readiness_inventory import audit_builtin_patch_spans


def platform_header(path):
    """Only declared NDK system/resource headers may sit outside the archive."""
    root = Path(worker_toolchain_bin()).parent
    try:
        parts = Path(posixpath.normpath(path)).relative_to(root).parts
    except ValueError:
        return False
    return (len(parts) > 3 and parts[:3] == ('sysroot', 'usr', 'include')) or \
        (len(parts) > 4 and parts[0] in ('lib', 'lib64') and parts[1] == 'clang' and parts[3] == 'include')


def extract(config, output):
    if output.exists(): raise ValueError('NEW_PATCH_SOURCE_NAMESPACE_REQUIRED')
    sources = config['sources']
    if not sources or len(set(sources)) != len(sources): raise ValueError('UNIQUE_PATCH_SOURCE_COHORT_REQUIRED')
    record_arrays = config.get('record_arrays', {})
    if set(record_arrays) - set(sources) or record_arrays and config.get('require_complete_metadata'):
        raise ValueError('RECORD_ARRAY_SCOPE_IS_NOT_COMPLETE_API_EXTRACTION')
    package = config.get('package_root')
    cpp = Path(package).resolve() if package else mod_cpp_dir()
    include_dirs = config.get('include_dirs', ['.']) if package else ['.', 'mods/builtin']
    def owned(name, *, directory=False):
        path = Path(name)
        if path.is_absolute() or '..' in path.parts or not (cpp/path).resolve().is_relative_to(cpp):
            raise ValueError('PACKAGE_INPUT_PATH_NOT_OWNED')
        if directory and not (cpp/path).is_dir(): raise ValueError('PACKAGE_INCLUDE_DIRECTORY_REQUIRED')
        return path
    if package:
        if config.get('require_complete_metadata'): raise ValueError('BUILTIN_METADATA_NOT_PACKAGE_METADATA')
        for name in sources:
            if owned(name).suffix not in ('.c', '.cpp', '.cc', '.cxx') or not (cpp/name).is_file():
                raise ValueError('PACKAGE_SOURCE_REQUIRED')
            if Path(name).parts[0] == 'modsdk': raise ValueError('PUBLIC_SDK_SHADOWING_DENIED')
        for name in include_dirs: owned(name, directory=True)
    headers = sorted(p for p in cpp.rglob('*') if p.is_file() and p.suffix in
                     (('.h', '.hpp', '.hh', '.hxx', '.inc', '.inl') if package else ('.h',)))
    if package:
        for path in headers:
            owned(str(path.relative_to(cpp)))
            if path.name == 'mod_api.h' or path.relative_to(cpp).parts[0] == 'modsdk':
                raise ValueError('PUBLIC_SDK_SHADOWING_DENIED')
    metadata_path = mod_frontend_dir()/'src/app/src/main/kotlin/com/taleworlds/mbwarband/mods/BuiltInMods.kt'
    metadata = metadata_path.read_bytes() if config.get('require_complete_metadata') else None
    source = Path(config['game_source'])
    before = sha256_file(source)
    elf = _Elf(source, machine='EM_ARM', bits=32)
    output.mkdir(parents=True)
    archive_path = output/'original-source-inputs.tar'
    with tarfile.open(archive_path, 'x') as archive:
        for path in headers:
            archive.add(path, arcname=str(path.relative_to(cpp)), recursive=False)
        for name in sources:
            if not package and (Path(name).parent != Path('mods/builtin') or Path(name).suffix != '.cpp'):
                raise ValueError('EXISTING_BUILTIN_SOURCE_REQUIRED')
            archive.add(cpp/name, arcname=name, recursive=False)
        archive.add(mod_sdk_dir()/'mod_api.h', arcname='modsdk/mod_api.h', recursive=False)
        if metadata is not None:
            info = tarfile.TarInfo('launcher/BuiltInMods.kt'); info.size = len(metadata)
            archive.addfile(info, io.BytesIO(metadata))
        if not package:
            data = b'#pragma once\n#include "../modsdk/mod_api.h"\n'
            info = tarfile.TarInfo('modframework/mod_api.h');info.size=len(data)
            archive.addfile(info, io.BytesIO(data))
    report = dict(schema='armport_original_mod_patch_buffers_v1', decision='STOP',
        source_artifact_sha256=sha256_file(archive_path), game_source_sha256=before,
        source_units=len(sources), declarations=[], game_verified=False, promotion=0)
    frozen_inputs = {posixpath.normpath(name) for name in sources} | \
        {str(path.relative_to(cpp)) for path in headers} | {'modsdk/mod_api.h'}
    workflow = WorkflowProgress(output/'progress-context.json',campaign='M1P / SR-M2 compiler-owned patch buffers',
        stages=['Frozen original source and SDK', 'Complete predeclared patch-source extraction'])
    try:
        with workflow.stage(workflow.stages[0]):
            workdir = worker_variant_dir()+'/public-package-patches' if package else worker_variant_dir()
            if package:
                # This fixed, session-owned staging directory must contain only
                # frozen inputs; stale headers cannot affect a new contract.
                remote('rm -rf '+shlex.quote(workdir)+' && mkdir -p '+shlex.quote(workdir))
            with archive_path.open('rb') as stream:
                remote('cd '+shlex.quote(workdir)+' && tar -xf -', stdin=stream)
        with workflow.stage(workflow.stages[1]):
            for name in sources:
                report['current_source'] = name
                language = ['-x', 'c', '-std=c11'] if Path(name).suffix == '.c' else ['-std=c++17', '-fno-exceptions', '-fno-rtti']
                includes = ['-Imodsdk', *['-I'+directory for directory in include_dirs]] if package else ['-I.', '-Imods/builtin']
                command = [worker_toolchain_bin()+'armv7a-linux-androideabi24-clang++', *language, '-DANDROID', *includes,
                    '-fsyntax-only', '-Xclang', '-ast-dump=json']
                if package:
                    command.extend(['-MD', '-MF', 'public-patch-inputs.d', '-MT', 'armport_patch_contract'])
                if not package: command.extend(['-Xclang', '-ast-dump-filter', '-Xclang', 'builtin::'])
                command.append(name)
                text = remote('cd '+shlex.quote(workdir)+' && ulimit -c 0 && '+shlex.join(command)).stdout.decode()
                if package:
                    dependency = remote('cd '+shlex.quote(workdir)+' && cat public-patch-inputs.d').stdout.decode()
                    target, separator, body = dependency.replace('\\\n', '').partition(':')
                    if not separator or target.strip() != 'armport_patch_contract':
                        raise ValueError('PUBLIC_PACKAGE_DEPENDENCY_CONTRACT_REQUIRED')
                    inputs = {posixpath.normpath(path) for path in shlex.split(body)}
                    if 'modsdk/mod_api.h' not in inputs:
                        raise ValueError('PUBLIC_PACKAGE_SDK_HEADER_REQUIRED')
                    if not inputs or any(path not in frozen_inputs and not platform_header(path) for path in inputs):
                        raise ValueError('PUBLIC_PACKAGE_UNFROZEN_INCLUDE_DENIED')
                roots = compiler_roots(text)
                if package:
                    if len(roots) != 1 or roots[0].get('kind') != 'TranslationUnitDecl':
                        raise ValueError('COMPLETE_PACKAGE_COMPILER_GRAPH_REQUIRED')
                    root = roots[0]
                else:
                    root = source_root(roots, name)
                if name in record_arrays:
                    from sr_mod_patch_record_sources import extract_record_buffers
                    patches = extract_record_buffers(root, record_arrays[name])
                    report.setdefault('record_array_sources', []).append(name)
                else:
                    patches = extract_patch_buffers(root)
                for patch in patches:
                    if package and patch.get('target_library') != config.get('game_library'):
                        raise ValueError('PATCH_TARGET_LIBRARY_NOT_BOUND '+name)
                    expected = bytes.fromhex(patch['expected'])
                    if elf.read(patch['rva'],len(expected)) != expected:
                        raise ValueError('PATCH_SOURCE_PREIMAGE_DIFFERS '+name)
                    report['declarations'].append(dict(source=name, **patch))
                print('patch_source=PASS source=%s declarations=%d callback_words=%d' %
                    (Path(name).stem,len(patches),sum(sum(isinstance(byte,dict) for byte in p['replacement'])//4 for p in patches)),flush=True)
            if before != sha256_file(source): raise ValueError('PATCH_SOURCE_CHANGED')
            addresses = [(row.get('target_library', ''), row['rva']) for row in report['declarations']]
            if len(addresses) != len(set(addresses)): raise ValueError('DUPLICATE_SOURCE_PATCH_OWNER')
            if metadata is not None:
                report['launcher_metadata'] = audit_builtin_patch_spans(metadata.decode(), report['declarations'])
                if metadata_path.read_bytes() != metadata: raise ValueError('PATCH_METADATA_CHANGED')
            report['decision'] = 'EXTRACTED_AWAITING_QUALIFICATION'
            report.pop('current_source', None)
    except Exception as error:
        report['reason'] = str(error)[:600] or type(error).__name__
        raise
    finally:
        report['artifact_identity'] = stable_digest(report)
        (output/'patch-buffers.json').write_text(json.dumps(report,indent=2)+'\n')
    return report


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config',type=Path);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    result=extract(json.loads(args.config.read_text()),args.output.resolve())
    print('source_patches=%d status=%s promotion=0' % (len(result['declarations']),result['decision']))
