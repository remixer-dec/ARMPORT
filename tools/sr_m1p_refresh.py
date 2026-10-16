#!/usr/bin/env python3
"""Refresh translated ARM64 native inputs from a complete admitted source cohort.

Uses the existing fixed worker scratch and input directory. Never links stale
fallback objects or installs an APK. Packaging uses remote-build.sh --arm64.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import shlex
import tarfile
import time

from armport.sr_launcher_integration import audit_launcher_libraries, rebind_import_header, verified_dispatch
from armport.sr_native_product import native_source_inventory
from armport.workflow_progress import WorkflowProgress

from sr_mod_object_build import REPO, STARTER, REMOTE, TC, remote, RemoteBuildError
from sr_product_pair_audit import translated_text

WORK = REMOTE+'/launcher-revive'
INPUTS = '/workspace/android-mod-starter-inputs'


def declare_plan(path):
    """Freeze the current native build list before attempting construction."""
    excluded = {
        'mods/builtin/renderdoc_capture.cpp': 'ARMv7 capture layer only',
    }
    build = (STARTER/'build-native.sh').read_text()
    sources = re.findall(r'\$CPP/(mods/builtin/[A-Za-z_0-9]+\.cpp)', build)
    if len(sources) != len(set(sources)):
        raise ValueError('UNIQUE_BUILD_SOURCE_LIST_REQUIRED')
    sources = [source for source in sources if source not in excluded]
    # Keep the formerly stale objects as the first construction canaries.
    first = ['mods/builtin/frame_clear_fix.cpp', 'mods/builtin/memory_fixes.cpp']
    sources = [source for source in first if source in sources]+[source for source in sources if source not in first]
    registry = (STARTER/'src/app/src/main/cpp/mods/game_mods.cpp').read_text()
    owners = re.findall(r'builtin::([A-Za-z_0-9]+)::register_with_framework\(\)', registry)
    required = [owner for owner in owners if 'mods/builtin/'+owner+'.cpp' not in excluded]
    if not sources or not required or len(required) != len(set(required)) or any(
            'mods/builtin/'+owner+'.cpp' not in sources for owner in required):
        raise ValueError('COMPLETE_REGISTRY_SOURCE_COHORT_REQUIRED')
    plan = dict(builtin_sources=sources,
        registrations=[dict(source=source, status='REQUIRED') for source in sources],
        required_mods=len(required), static_exclusions=excluded, game_execution='NOT_RUN')
    with path.open('x') as output:
        output.write(json.dumps(plan, indent=2)+'\n')
    print('predeclared_sources=%d built_ins=%d exclusions=%d' % (len(sources),len(required),len(excluded)))


def native(run, objects, runtime_kit=None):
    runtime_kit = runtime_kit or WORK+'/launcher-provider-kit'
    declaration = json.loads(remote('cat '+shlex.quote(runtime_kit+'/launcher-integration.json')).stdout)
    if declaration.get('runtime_owner') != 'libmodlauncher.so':
        raise ValueError('LAUNCHER_RUNTIME_OWNER_REQUIRED')
    if declaration.get('caller_scoped_imports') != 'native-got-v1':
        raise ValueError('LAUNCHER_CALLER_IMPORT_REFRESH_REQUIRED')
    snapshot=remote('cd '+shlex.quote(runtime_kit)+' && tar -cf - runtime include build-android.sh').stdout
    with tarfile.open(fileobj=io.BytesIO(snapshot)) as frozen:
        inventory=native_source_inventory(REPO)
        inventory['build-android.sh']=REPO/'native/sr_module/build-android.sh'
        for name, source in inventory.items():
            if frozen.extractfile(name).read() != source.read_bytes():
                raise ValueError('LAUNCHER_RUNTIME_SOURCE_STALE '+name)
    # Freeze the exact current binding inputs alongside the admitted cohort.
    binding_inputs={name:remote('cat '+shlex.quote(WORK+'/'+name)).stdout
                    for name in ('sr-mod-product-binding.h','sr_mod_code_map.S','sr-product-code-map.bin')}
    thunk_plan=json.loads(remote('cat '+shlex.quote(runtime_kit+'/thunk-plan.json')).stdout)
    baseline = run/'baseline-translated-libraries'
    baseline.mkdir(exist_ok=True)
    names = declaration['translated_libraries']
    payload = remote('cd '+shlex.quote(INPUTS+'/jniLibs')+' && tar -cf - '+shlex.join(names)).stdout
    with tarfile.open(fileobj=io.BytesIO(payload)) as archive:
        for name in names:
            path = baseline/name
            data = archive.extractfile(name).read()
            if path.exists() and path.read_bytes() != data:
                raise ValueError('PUBLISHED_TRANSLATED_BASELINE_CHANGED '+name)
            path.write_bytes(data)
    report = json.loads((objects/'construction-report.json').read_text())
    plan = json.loads((objects/'plan.json').read_text())
    sources = plan['builtin_sources']
    if report['decision'] != 'PASS' or report['constructed'] != sources:
        raise ValueError('COMPLETE_CURRENT_SOURCE_COHORT_REQUIRED')
    cpp = STARTER/'src/app/src/main/cpp'
    excluded = {Path(s).stem for s in plan['static_exclusions']}
    registry = (cpp/'mods/game_mods.cpp').read_text()
    for unit in excluded:
        registry = re.sub(r'^.*#include "builtin/'+re.escape(unit)+r'\.h"\n', '', registry, flags=re.M)
        registry = re.sub(r'^.*builtin::'+re.escape(unit)+r'::register_with_framework\(\) &&\n', '', registry, flags=re.M)
    ids = []
    folders = report.get('artifact_folders', {})
    archive = run/'native-refresh-inputs.tar'
    attempt = 1
    while archive.exists():
        archive = run/('native-refresh-inputs.retry%d.tar' % attempt)
        attempt += 1
    with tarfile.open(archive, 'x') as tar:
        for name,data in binding_inputs.items():
            item=tarfile.TarInfo(name);item.size=len(data);tar.addfile(item,io.BytesIO(data))
        for source in sources:
            unit = Path(source).stem
            folder = objects/folders.get(source, unit)
            admitted = json.loads((folder/'object-build-report.json').read_text())
            artifact = folder/admitted['artifact']
            if admitted['decision'] != 'PASS' or hashlib.sha256(artifact.read_bytes()).hexdigest() != admitted['artifact_sha256']:
                raise ValueError('ADMITTED_OBJECT_CHANGED '+unit)
            with tarfile.open(artifact) as frozen:
                if frozen.extractfile('compatible.o').read() != (folder/'compatible.o').read_bytes():
                    raise ValueError('ADMITTED_OBJECT_BYTES_CHANGED '+unit)
                with tarfile.open(fileobj=io.BytesIO(frozen.extractfile('object-sources.tar').read())) as original:
                    if original.extractfile(source).read() != (cpp/source).read_bytes():
                        raise ValueError('CURRENT_SOURCE_CHANGED '+unit)
            text = (cpp/source).read_text()
            declarations = dict(re.findall(r'constexpr\s+char\s+(\w+)\[\]\s*=\s*"([^"]+)"', text))
            ids.extend(declarations[name] for name in re.findall(r'register_built_in\s*\(\s*\{\s*(\w+)',text))
            tar.add(folder/'compatible.o', arcname='cohort-current/'+unit+'.o', recursive=False)
        for path in sorted(cpp.rglob('*.h')):
            tar.add(path, arcname=str(path.relative_to(cpp)), recursive=False)
        for sub in ('modframework', 'modding', 'textures'):
            for path in sorted((cpp/sub).glob('*.cpp')):
                tar.add(path, arcname=str(path.relative_to(cpp)), recursive=False)
        tar.add(cpp/'native_mods.cpp',arcname='native_mods.cpp',recursive=False)
        tar.add(STARTER/'public/mod_api.h',arcname='modsdk/mod_api.h',recursive=False)
        for path in sorted((REPO/'native/sr_hook').iterdir()):
            if path.is_file() and path.suffix in ('.h','.hpp','.cpp','.c','.S','.ld'):
                tar.add(path,arcname=path.name,recursive=False)
        for name in ('sr_runtime','sr_marshal'):
            tar.add(REPO/'native'/name/(name+'.h'),arcname=name+'.h',recursive=False)
        # ABI-neutral texture producer, compiled for the current target.
        retexcon = (cpp/'third_party/retexcon').resolve()
        for sub in ('include','src'):
            for path in sorted((retexcon/sub).rglob('*')):
                if path.is_file() and path.suffix in ('.h','.hpp','.cpp','.inl'):
                    tar.add(path,arcname='third_party/retexcon/'+str(path.relative_to(retexcon)),recursive=False)
        for name, data in (
            ('mods/cohort_registry.cpp',registry.encode()),
            ('modframework/mod_api.h',b'#pragma once\n#include "../modsdk/mod_api.h"\n'),
            ('host-exports.map',b'SR_PRODUCT_1 { global: JNI_OnLoad; Java_*; sr_rt_*; sr_mod_launcher_bind_memory; sr_mod_launcher_bind_game; sr_mod_launcher_bind_handles; sr_mod_launcher_bind_creation; sr_mod_launcher_bind_threads; local: *; };\n')):
            item=tarfile.TarInfo(name);item.size=len(data);tar.addfile(item,io.BytesIO(data))
    if len(ids) != len(set(ids)) or len(ids) != plan['required_mods']:
        raise ValueError('REGISTERED_DESCRIPTOR_COHORT_MISMATCH')
    q=shlex.quote
    with archive.open('rb') as stream:
        remote('cd '+q(WORK)+' && tar -xf -',stdin=stream)
    def execute(arguments, label):
        try:
            workflow=WorkflowProgress(run/'native-progress.json',campaign='SR launcher integration',stages=(label,))
            with workflow.stage(label):
                result=remote('cd '+q(WORK)+' && '+shlex.join(arguments))
        except RemoteBuildError as error:
            (run/(label+'.attempt%d.log' % attempt)).write_text(error.stderr)
            raise
        (run/(label+'.attempt%d.log' % attempt)).write_bytes(result.stdout+result.stderr)
    target=TC+'aarch64-linux-android24-clang++'
    runtime_output=WORK+'/launcher-runtime-'+str(time.time_ns())
    execute(['env','SR_RUNTIME_ONLY=1','bash',runtime_kit+'/build-android.sh',runtime_kit,
             '/workspace/android-ndk-r23',runtime_output],'runtime-build')
    remote('cp '+q(runtime_kit+'/sr-runtime-provider.h')+' '+q(WORK+'/sr-runtime-provider.h'))
    textures=['textures/mbtextures.cpp','textures/texture_cache_jni.cpp']
    textures += ['third_party/retexcon/src/'+name+'.cpp' for name in ('dds','png','etc','astc','astc_native','pipeline','cpu','cpu_neon')]
    execute([target,'-std=c++20','-O3','-shared','-fPIC','-fuse-ld=lld','-static-libstdc++',
        '-fvisibility=hidden','-ffunction-sections','-fdata-sections','-DANDROID','-DRETEXCON_BUILD_NEON=1',
        '-I.','-Ithird_party/retexcon/include','-Ithird_party/retexcon/src',*textures,'-pthread','-lz','-llog',
        '-Wl,--gc-sections','-Wl,--no-undefined','-Wl,--exclude-libs,ALL','-Wl,-soname,libmbtextures.so',
        '-o','libmbtextures-refresh.so'],'texture-build')
    for name in ('sr_hook.c','sr_hook_trampoline.S','sr_mod_code_map.S','sr_mod_window.S'):
        execute([TC+'aarch64-linux-android24-clang','-c','-O2','-fPIC','-I.',name,'-o',Path(name).stem+'.o'],Path(name).stem+'-build')
    flags=['-std=c++17','-O2','-fPIC','-fno-strict-aliasing','-fno-exceptions','-fno-rtti','-mno-outline-atomics',
        '-DSR_MOD_EMBEDDED_RUNTIME',
        '-fvisibility=hidden','-I.','-Ithird_party/bytehook/include','-Ithird_party/shadowhook/include',
        '-fuse-ld=lld','-static-libstdc++','-shared','-Wl,--no-undefined','-Wl,--exclude-libs,ALL',
        '-Wl,-z,separate-loadable-segments,-z,max-page-size=65536,-z,common-page-size=65536']
    host=['sr_mod_launcher.cpp','sr_mod_compat.cpp','sr_mod_game_call.cpp','sr_mod_patch.cpp','sr_mod_memory.cpp','sr_mod_new.cpp',
        'sr_mod_native_stack.S','sr_mod_handle.cpp','native_mods.cpp','mods/cohort_registry.cpp',
        'sr_hook.o','sr_hook_trampoline.o','sr_mod_code_map.o','sr_mod_window.o','sr_mod_android_bootstrap.cpp']
    host += ['modframework/'+n+'.cpp' for n in ('runtime','elf_loader','policy','text_template','jni_bridge','device_services')]
    host += ['modding/hooks.cpp','modding/callbacks.cpp']
    host += ['cohort-current/'+Path(s).stem+'.o' for s in sources]
    host_command=[target,*flags,'-Wl,--wrap=fclose','-Wl,--version-script=host-exports.map',
        '-Wl,-soname,libmodlauncher.so','-Wl,-T,sr_mod_window.ld',*host,
        runtime_output+'/sr_runtime.o','-L.','-l:libmbtextures-refresh.so',
        '-L'+REMOTE+'/libraries','-lbytehook','-lshadowhook','-llog','-lEGL','-lGLESv3','-landroid','-lz','-ldl',
        '-o','libmodlauncher-refresh.so']
    execute(host_command,'host-build')
    remote('cp '+q(WORK+'/libmodlauncher-refresh.so')+' '+q(runtime_output+'/libmodlauncher.so'))
    product_output=WORK+'/launcher-product-'+str(time.time_ns())
    execute(['env','SR_NATIVE_PROVIDER='+WORK+'/libmodlauncher-refresh.so','bash',runtime_kit+'/build-android.sh',
        runtime_kit,'/workspace/android-ndk-r23',product_output],'product-build')
    exports=remote(shlex.join([TC+'llvm-nm','-D',WORK+'/libmodlauncher-refresh.so'])).stdout.decode()
    for name in ('memory','game','handles','creation','threads'):
        if not re.search(r'\bT sr_mod_launcher_bind_'+name+r'(?:@@?\S+)?$',exports,re.M):
            raise ValueError('REQUIRED_BINDING_EXPORT_MISSING '+name)
    # Audit the complete dependency graph before publishing any new inputs.
    library_names=[row['name'] for row in declaration['libraries']]
    payload=remote('cd '+q(product_output+'/libraries')+' && tar -cf - '+shlex.join(library_names)).stdout
    evidence=run/('launcher-libraries.attempt%d' % attempt)
    evidence.mkdir()
    with tarfile.open(fileobj=io.BytesIO(payload)) as archive:
        for name in library_names:
            (evidence/name).write_bytes(archive.extractfile(name).read())
    audit=audit_launcher_libraries(evidence,declaration)
    from armport.sr_marshal import audit_special_import_slots
    marshal_plan=json.loads(remote('cat '+q(runtime_kit+'/marshal-plan.json')).stdout)
    caller_audit=audit_special_import_slots(marshal_plan,evidence)
    (run/'caller-import-audit.txt').write_text('caller_imports=PASS importers=%d special_import_slots=%d\n' %
        (caller_audit['importers'],caller_audit['special_import_slots']))
    for row in declaration['libraries']:
        if row['name'] not in names: continue
        before, before_owners=translated_text(baseline/row['name'],row['tag'])
        after, after_owners=translated_text(evidence/row['name'],row['tag'])
        if before != after or before_owners != after_owners:
            raise ValueError('LINKED_TRANSLATED_TEXT_CHANGED '+row['name'])
        # Bound mod entry/instruction maps use image-relative addresses.
        from elftools.elf.elffile import ELFFile
        def entries(path):
            with path.open('rb') as stream:
                elf=ELFFile(stream)
                return {s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols()
                        if s.name.startswith('sr_f_') and s['st_shndx'] != 'SHN_UNDEF'}
        if row['name'] == 'libMBExpMobile.so' and entries(baseline/row['name']) != entries(evidence/row['name']):
            raise ValueError('GAME_BINDING_OFFSETS_CHANGED')
    game='libMBExpMobile.so'
    header, rebound=rebind_import_header(binding_inputs['sr-mod-product-binding.h'].decode(),
        verified_dispatch(baseline/game,thunk_plan,game),verified_dispatch(evidence/game,thunk_plan,game))
    (run/('sr-mod-product-binding.attempt%d.h' % attempt)).write_text(header)
    if rebound:
        (run/('initial-host.attempt%d.so' % attempt)).write_bytes((evidence/'libmodlauncher.so').read_bytes())
        remote('cat > '+q(WORK+'/sr-mod-product-binding.h'),input=header.encode())
        execute(host_command,'bound-host-build')
        remote('cp '+q(WORK+'/libmodlauncher-refresh.so')+' '+q(product_output+'/libraries/libmodlauncher.so'))
        (evidence/'libmodlauncher.so').write_bytes(remote('cat '+q(WORK+'/libmodlauncher-refresh.so')).stdout)
        audit=audit_launcher_libraries(evidence,declaration)
    (run/'launcher-audit.txt').write_text('linkage=%s libraries=%d runtime_owners=%d services=%d separate_sr_dependencies=0\n' %
        (audit['decision'],audit['libraries'],audit['runtime_owners'],audit['runtime_services']))
    # Publish only once the whole native input set has linked and audited.
    commands=['set -e','cd '+q(WORK)]
    for name in ('mbtextures',):
        commands.append('cp '+q('lib'+name+'-refresh.so')+' '+q(INPUTS+'/jniLibs/lib'+name+'.so'))
    for name in library_names:
        commands.append('cp '+q(product_output+'/libraries/'+name)+' '+q(INPUTS+'/jniLibs/'+name))
    # Retain the previous standalone loader outside the APK input set.
    commands.append('if [ -f '+q(INPUTS+'/jniLibs/libsrmodloader.so')+' ]; then mv '+
        q(INPUTS+'/jniLibs/libsrmodloader.so')+' '+q(WORK+'/libsrmodloader-retired-'+str(time.time_ns())+'.so')+'; fi')
    remote('\n'.join(commands))
    remote('cat > '+q(INPUTS+'/built-ins.txt'),input=(','.join(ids)+'\n').encode())
    remote('cat > '+q(INPUTS+'/launcher-runtime.txt'),input=b'libmodlauncher.so\n')
    (run/'built-ins.txt').write_text(','.join(ids)+'\n')
    (run/'native-result.txt').write_text('native=PASS sources=%d descriptors=%d stale_fallbacks=0 game_verified=NOT_RUN\n' % (len(sources),len(ids)))
    print((run/'native-result.txt').read_text().strip())


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--declare-plan',type=Path,help='freeze the current source cohort; no compilation')
    parser.add_argument('--run',type=Path)
    parser.add_argument('--objects',type=Path)
    parser.add_argument('--runtime-kit',help='configured remote launcher runtime kit; defaults to stable worker input')
    args=parser.parse_args()
    if args.declare_plan:
        if args.run or args.objects:
            parser.error('--declare-plan cannot be combined with --run/--objects')
        declare_plan(args.declare_plan)
    elif args.run and args.objects:
        native(args.run.resolve(),args.objects.resolve(),args.runtime_kit)
    else:
        parser.error('supply --declare-plan or both --run and --objects')

if __name__=='__main__':main()
