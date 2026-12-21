#!/usr/bin/env python3
"""Refresh translated ARM64 native inputs from a complete admitted source cohort.

Uses the existing fixed worker scratch and input directory. Never links stale
fallback objects or installs an APK. Packaging uses remote-build.sh --arm64.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import shlex
import tarfile
import time

from armport.machine_paths import mod_cpp_dir, mod_frontend_dir, mod_sdk_dir, worker_mod_inputs_dir, worker_ndk_root, worker_toolchain_bin, worker_variant_dir
from armport.sr_launcher_integration import audit_launcher_libraries, rebind_import_header, verified_dispatch
from armport.sr_native_product import native_source_inventory
from armport.workflow_progress import WorkflowProgress

if __package__:
    from .sr_feature_variants import FEATURES as FEATURE_VARIANTS, TABLE as FEATURE_TABLE, build as build_feature_variants
    from .sr_mod_patch_binding_audit import audit_product_isolated as audit_patch_binding
    from .sr_direct_audit import audit as audit_direct
    from .sr_mod_object_build import REPO, SAFE_STACK_FLAGS, remote, RemoteBuildError
    from .sr_product_pair_audit import translated_text
else:
    from sr_feature_variants import FEATURES as FEATURE_VARIANTS, TABLE as FEATURE_TABLE, build as build_feature_variants
    from sr_mod_patch_binding_audit import audit_product_isolated as audit_patch_binding
    from sr_direct_audit import audit as audit_direct
    from sr_mod_object_build import REPO, SAFE_STACK_FLAGS, remote, RemoteBuildError
    from sr_product_pair_audit import translated_text


def _work():
    return worker_variant_dir()+'/launcher-revive'



# Same normalization as android-mod-starter/tools/arm64-full-rebuild.py code(): a comment edit
# never rebuilds an object there, so it must not invalidate the admitted object here.
_TOKENS = re.compile(rb'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|//[^\n]*|/\*.*?\*/|\s+', re.S)


def _code(data):
    stripped = _TOKENS.sub(lambda m: m.group() if m.group()[:1] in (b'"', b"'") else b' ', data)
    return re.sub(rb' +', b' ', stripped).strip()

def audit_load_alignment(data, name):
    """Check every load before publishing, including auxiliary TLS libraries."""
    from elftools.elf.elffile import ELFFile
    elf = ELFFile(io.BytesIO(data))
    loads = [p for p in elf.iter_segments() if p['p_type'] == 'PT_LOAD']
    if (elf['e_machine'] != 'EM_AARCH64' or elf['e_type'] != 'ET_DYN' or not loads
            or any(p['p_align'] < 16384 or p['p_align'] & (p['p_align']-1)
                   or p['p_vaddr'] % p['p_align'] != p['p_offset'] % p['p_align']
                   for p in loads)):
        raise ValueError('NATIVE_LOAD_ALIGNMENT_REQUIRED '+name)


# Direct hook units (modframework/direct_hook.h) are compiled as written, to the
# recompiled calling contract, and their sr_direct_text code is audited at link.
DIRECT_MARKER = '#include "modframework/direct_hook.h"'
DIRECT_FLAGS = ['-std=c++17','-O2','-fPIC','-fno-strict-aliasing','-fno-exceptions','-fno-rtti',
    '-mno-outline-atomics','-fvisibility=hidden','-DANDROID','-mgeneral-regs-only','-ffixed-x10','-ffixed-x15',
    '-I.','-Imods/builtin']

# Leaf hook units (modframework/leaf_hook.h) are ordinary native code that never
# runs game code; they are compiled as written and must not reference runtime,
# guest-call or game-call services.
LEAF_MARKER = '#include "modframework/leaf_hook.h"'
LEAF_FLAGS = ['-std=c++17','-fPIC','-fno-strict-aliasing','-fno-exceptions','-fno-rtti',
    '-mno-outline-atomics','-fvisibility=hidden','-DANDROID','-I.','-Imods/builtin']


def leaf_kernel_flags(source):
    # The same per-source override as the ARMv7 build and sr_mod_object_build.
    return ['-O3','-ffp-contract=off'] if Path(source).stem.startswith('engine_recompile') else ['-O2']


def audit_leaf(undefined):
    return [name for name in undefined if name.startswith(('sr_','mf_game','_Z6sr_','_ZN6sr_mod'))]


def registered_descriptor_ids(text, source):
    """Read inline specs and unambiguously initialized named specs.

    This is a deliberately bounded source inventory, not a C++ evaluator.
    Named specs may set other fields before registration, but their identity
    must remain the constexpr string supplied in their aggregate initializer.
    Unknown arguments, aliasing and identity writes require explicit support.
    """
    token_pattern = re.compile(
        r'//[^\n]*|/\*[\s\S]*?\*/|'
        r'R"(?P<delimiter>[^ ()\\\t\r\n]{0,16})\([\s\S]*?\)(?P=delimiter)"|'
        r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|'
        r'[A-Za-z_]\w*|::|[^\s]')
    tokens = [m.group() for m in token_pattern.finditer(text)
              if not m.group().startswith(('//', '/*'))]
    positions = {}
    for i, token in enumerate(tokens):
        positions.setdefault(token, []).append(i)

    def reject(reason):
        raise ValueError('REGISTERED_DESCRIPTOR_ID_REQUIRED '+source+' '+reason)

    identities = {}
    for i in positions.get('constexpr', []):
        if tokens[i+1:i+2] == ['char'] and tokens[i+3:i+6] == ['[', ']', '=']:
            name = tokens[i+2]
            value = tokens[i+6:i+8]
            if len(value) == 2 and value[1] == ';' and value[0].startswith('"'):
                if name in identities:
                    reject('ambiguous-identity '+name)
                try:
                    identities[name] = json.loads(value[0])
                except ValueError:
                    reject('unsupported-string '+name)

    ids = []
    for i in positions.get('register_built_in', []):
        if tokens[i+1:i+2] != ['(']:
            reject('unsupported-call')
        if tokens[i+2:i+3] == ['{']:
            identity = tokens[i+3]
            if tokens[i+4:i+5] != [',']:
                reject('unsupported-inline-spec')
        else:
            argument = tokens[i+2]
            if tokens[i+3:i+4] != [')']:
                reject('unsupported-named-spec')
            initializers = []
            for declaration in positions.get('BuiltInModSpec', []):
                if tokens[declaration+1:declaration+2] != [argument]:
                    continue
                begin = declaration+2
                if tokens[begin:begin+1] == ['=']:
                    begin += 1
                if tokens[begin:begin+1] == ['{'] and tokens[begin+2:begin+3] == [',']:
                    initializers.append((declaration+1, tokens[begin+1]))
            if len(initializers) != 1 or initializers[0][0] >= i:
                reject('ambiguous-initializer '+argument)
            declaration, identity = initializers[0]
            for use in positions[argument]:
                if use in (declaration, i+2):
                    continue
                # Any other use could replace the spec or expose an alias.
                # Simple assignments to its nonidentity fields are safe.
                if not (declaration < use < i and tokens[use+1:use+2] == ['.']
                        and tokens[use+2] in ('version', 'prepare', 'on_game_libraries_loaded',
                                             'api_start', 'after_packages')
                        and tokens[use+3:use+4] == ['=']):
                    reject('unsupported-spec-use '+argument)
        if identity not in identities:
            reject('unresolved-identity '+identity)
        ids.append(identities[identity])
    return ids


def registered_descriptor_cohort(cpp, plan):
    ids = [identity for kind in ('builtin_sources', 'direct_sources', 'leaf_sources')
           for source in plan.get(kind, [])
           for identity in registered_descriptor_ids((cpp/source).read_text(), source)]
    if len(ids) != len(set(ids)) or len(ids) != plan['required_mods']:
        raise ValueError('REGISTERED_DESCRIPTOR_COHORT_MISMATCH expected=%d found=%d unique=%d' %
                         (plan['required_mods'], len(ids), len(set(ids))))
    return ids


def builtin_exports():
    """Symbols built-in mods export to packaged mods (BuiltInMods.kt `exports`).
    resolve_mod_symbol finds them with dlsym in libmodlauncher.so, so the
    launcher's version script must keep each one global."""
    text = (mod_frontend_dir()/'src/app/src/main/kotlin/com/taleworlds/mbwarband/mods/BuiltInMods.kt').read_text()
    names = [name for group in re.findall(r'\bexports\s*=\s*listOf\(([^)]*)\)', text)
             for name in re.findall(r'"([A-Za-z_][A-Za-z_0-9]*)"', group)]
    if not names or len(names) != len(set(names)):
        raise ValueError('BUILTIN_EXPORTS_UNREADABLE')
    return sorted(names)


def declare_plan(path):
    """Freeze the current native build list before attempting construction."""
    excluded = {
        'mods/builtin/renderdoc_capture.cpp': 'ARMv7 capture layer only',
    }
    build = (mod_frontend_dir()/'build-native.sh').read_text()
    sources = re.findall(r'\$CPP/(mods/builtin/[A-Za-z_0-9]+\.cpp)', build)
    if len(sources) != len(set(sources)):
        raise ValueError('UNIQUE_BUILD_SOURCE_LIST_REQUIRED')
    sources = [source for source in sources if source not in excluded]
    # Keep the formerly stale objects as the first construction canaries.
    first = ['mods/builtin/frame_clear_fix.cpp', 'mods/builtin/memory_fixes.cpp']
    sources = [source for source in first if source in sources]+[source for source in sources if source not in first]
    cpp = mod_cpp_dir()
    direct = [source for source in sources if DIRECT_MARKER in (cpp/source).read_text()]
    leaf = [source for source in sources if LEAF_MARKER in (cpp/source).read_text()]
    sources = [source for source in sources if source not in direct and source not in leaf]
    registry = (cpp/'mods/game_mods.cpp').read_text()
    owners = re.findall(r'builtin::([A-Za-z_0-9]+)::register_with_framework\(\)', registry)
    required = [owner for owner in owners if 'mods/builtin/'+owner+'.cpp' not in excluded]
    if not sources or not required or len(required) != len(set(required)) or any(
            'mods/builtin/'+owner+'.cpp' not in sources+direct+leaf for owner in required):
        raise ValueError('COMPLETE_REGISTRY_SOURCE_COHORT_REQUIRED')
    plan = dict(builtin_sources=sources, direct_sources=direct, leaf_sources=leaf,
        registrations=[dict(source=source, status='REQUIRED') for source in sources],
        required_mods=len(required), static_exclusions=excluded, game_execution='NOT_RUN')
    with path.open('x') as output:
        output.write(json.dumps(plan, indent=2)+'\n')
    print('predeclared_sources=%d direct=%d leaf=%d built_ins=%d exclusions=%d' %
          (len(sources),len(direct),len(leaf),len(required),len(excluded)))


def native(run, objects, runtime_kit=None, translation_release=None, *, native_tls=False):
    workflow = WorkflowProgress(run/'native-refresh-progress.json',
        campaign='SR native refresh', stages=('build, audit and publish current native inputs',),
        aggregate_progress=True)
    with workflow.stage(workflow.stages[0]):
        return _native_with_recovery(run, objects, runtime_kit, translation_release, native_tls=native_tls)


def _native_with_recovery(run, objects, runtime_kit=None, translation_release=None, *, native_tls=False):
    # A rejected release must not leave candidate maps or a partially copied
    # native set for a later ordinary refresh. Retain both sides for recovery.
    names=('sr-mod-product-binding.h','sr_mod_code_map.S','sr-product-code-map.bin')
    previous={name:remote('cat '+shlex.quote(_work()+'/'+name)).stdout for name in names}
    published=remote('cd '+shlex.quote(worker_mod_inputs_dir())+' && tar -cf - jniLibs built-ins.txt launcher-runtime.txt').stdout
    (run/('native-inputs-before-'+str(time.time_ns())+'.tar')).write_bytes(published)
    try:
        return _native(run, objects, runtime_kit, translation_release, native_tls=native_tls)
    except BaseException:
        # Overlay extraction alone leaves newly published libraries behind.
        # Retain the rejected set and restore the exact original directory.
        rejected = _work()+'/rejected-native-inputs-'+str(time.time_ns())
        remote('set -e\nmkdir '+shlex.quote(rejected)+' && cd '+shlex.quote(worker_mod_inputs_dir())
               +' && if [ -e jniLibs ]; then mv jniLibs '+shlex.quote(rejected+'/jniLibs')
               +'; fi\ntar -xf - -C '+shlex.quote(worker_mod_inputs_dir()), input=published)
        for name,data in previous.items():
            remote('cat > '+shlex.quote(_work()+'/'+name),input=data)
        raise


def _native(run, objects, runtime_kit=None, translation_release=None, *, native_tls=False):
    runtime_kit = runtime_kit or _work()+'/launcher-provider-kit'
    declaration = json.loads(remote('cat '+shlex.quote(runtime_kit+'/launcher-integration.json')).stdout)
    if declaration.get('runtime_owner') != 'libmodlauncher.so':
        raise ValueError('LAUNCHER_RUNTIME_OWNER_REQUIRED')
    if declaration.get('caller_scoped_imports') != 'native-got-v1':
        raise ValueError('LAUNCHER_CALLER_IMPORT_REFRESH_REQUIRED')
    snapshot=remote('cd '+shlex.quote(runtime_kit)+
        ' && if test -d frontend; then tar -cf - runtime include build-android.sh frontend; '
        'else tar -cf - runtime include build-android.sh; fi').stdout
    with tarfile.open(fileobj=io.BytesIO(snapshot)) as frozen:
        inventory=native_source_inventory(REPO)
        inventory['build-android.sh']=REPO/'native/sr_module/build-android.sh'
        for name, source in inventory.items():
            if frozen.extractfile(name).read() != source.read_bytes():
                raise ValueError('LAUNCHER_RUNTIME_SOURCE_STALE '+name)
    release = release_files = None
    if translation_release is not None:
        from sr_translation_release import load_release
        release, release_files = load_release(translation_release)
        # Compare every staged kit file with the identity-validated local kit.
        # A matching manifest alone cannot establish the worker's input bytes.
        kit = Path(release['launcher_kit'])
        payload = remote('cd '+shlex.quote(runtime_kit)+' && tar -cf - .').stdout
        with tarfile.open(fileobj=io.BytesIO(payload)) as frozen:
            members = [m for m in frozen.getmembers() if m.isfile()]
            actual = {m.name.removeprefix('./') for m in members}
            expected = {str(p.relative_to(kit)) for p in kit.rglob('*') if p.is_file()}
            if (any(not (m.isfile() or m.isdir()) for m in frozen.getmembers()) or
                    len(members) != len(actual) or actual != expected or
                    any(frozen.extractfile(m).read() != (kit/m.name.removeprefix('./')).read_bytes()
                        for m in members)):
                raise ValueError('QUALIFIED_TRANSLATION_WORKER_KIT_DIFFERS')
        if set(release['translated_libraries']) != set(declaration['translated_libraries']):
            raise ValueError('QUALIFIED_TRANSLATION_LIBRARY_SET_DIFFERS')
    # Optional feature-variant sublib (docs/SR_EXTERNAL_IDEAS_PLAN_20261211.md
    # §4): "none" (or unset) leaves it unbuilt and removes a published copy.
    # Its table is generated from the release's emissions, so a release is
    # required.
    feature_variants = os.environ.get('ARMPORT_FEATURE_VARIANTS', 'none')
    feature_variants = '' if feature_variants == 'none' else feature_variants
    if feature_variants not in ('', *FEATURE_VARIANTS):
        raise ValueError('FEATURE_VARIANTS_UNKNOWN '+feature_variants)
    if feature_variants and release is None:
        raise ValueError('FEATURE_VARIANTS_REQUIRE_TRANSLATION_RELEASE')
    # Freeze exact binding inputs alongside the admitted cohort. A translation
    # release supplies fresh maps; ordinary runtime refreshes use current maps.
    binding_names=('sr-mod-product-binding.h','sr_mod_code_map.S','sr-product-code-map.bin')
    binding_inputs=({name:release_files[name] for name in binding_names} if release else
                    {name:remote('cat '+shlex.quote(_work()+'/'+name)).stdout for name in binding_names})
    thunk_plan=json.loads(remote('cat '+shlex.quote(runtime_kit+'/thunk-plan.json')).stdout)
    baseline = run/'baseline-translated-libraries'
    baseline.mkdir(exist_ok=True)
    names = declaration['translated_libraries']
    if release:
        baseline_bytes={name:release_files['libraries/'+name] for name in names}
    else:
        payload = remote('cd '+shlex.quote(worker_mod_inputs_dir()+'/jniLibs')+' && tar -cf - '+shlex.join(names)).stdout
        with tarfile.open(fileobj=io.BytesIO(payload)) as archive:
            baseline_bytes={name:archive.extractfile(name).read() for name in names}
    for name,data in baseline_bytes.items():
        path = baseline/name
        if path.exists() and path.read_bytes() != data:
            raise ValueError('PUBLISHED_TRANSLATED_BASELINE_CHANGED '+name)
        path.write_bytes(data)
    if release:
        (run/'translation-release.json').write_text(translation_release.read_text())
    report = json.loads((objects/'construction-report.json').read_text())
    plan = json.loads((objects/'plan.json').read_text())
    sources = plan['builtin_sources']
    if report['decision'] != 'PASS' or report['constructed'] != sources:
        raise ValueError('COMPLETE_CURRENT_SOURCE_COHORT_REQUIRED')
    if report.get('native_tls', False) != native_tls:
        raise ValueError('COHORT_TLS_MODE_DIFFERS')
    cpp = mod_cpp_dir()
    excluded = {Path(s).stem for s in plan['static_exclusions']}
    registry = (cpp/'mods/game_mods.cpp').read_text()
    for unit in excluded:
        registry = re.sub(r'^.*#include "builtin/'+re.escape(unit)+r'\.h"\n', '', registry, flags=re.M)
        registry = re.sub(r'^.*builtin::'+re.escape(unit)+r'::register_with_framework\(\) &&\n', '', registry, flags=re.M)
    ids = registered_descriptor_cohort(cpp, plan)
    folders = report.get('artifact_folders', {})
    build_recipe = None
    tls_layout = None
    if native_tls:
        # Keep the replay-qualified kit immutable. This separately retained
        # recipe changes only the native support compiler/API and TLS lowering;
        # translated objects are linked unchanged and audited below.
        recipe = (REPO/'native/sr_module/build-android.sh').read_text()
        compiler = 'clang=$toolchain/aarch64-linux-android24-clang\n'
        options = 'library_flags=$flags\n'
        if recipe.count(compiler) != 1 or recipe.count(options) != 1:
            raise ValueError('NATIVE_TLS_BUILD_RECIPE_SHAPE_CHANGED')
        recipe = recipe.replace(compiler, 'clang=$toolchain/aarch64-linux-android29-clang\n')
        recipe = recipe.replace(options, 'flags="$flags -fno-emulated-tls"\n'+options)
        recipe = recipe.replace('aarch64-linux-android24', 'aarch64-linux-android29')
        build_recipe = run/'build-native-tls.sh'
        build_recipe.write_text(recipe)
        layout = (REPO/'native/sr_hook/sr_mod_window.ld').read_text()
        insertion = '} INSERT BEFORE .data.rel.ro;'
        if layout.count(insertion) != 1:
            raise ValueError('NATIVE_TLS_WINDOW_LAYOUT_SHAPE_CHANGED')
        # TLS templates must follow the RX padding and precede RELRO data.
        # Place initialized and zero-initialized TLS together even when one
        # family is absent; preserve their distinct ELF section types.
        layout = layout.replace(insertion,
            '  .tdata : { *(.tdata .tdata.* .gnu.linkonce.td.*) }\n'
            '  .tbss : { *(.tbss .tbss.* .gnu.linkonce.tb.*) *(.tcommon) }\n'+insertion)
        tls_layout = run/'sr_mod_window_tls.ld'
        tls_layout.write_text(layout)
    archive = run/'native-refresh-inputs.tar'
    attempt = 1
    while archive.exists():
        archive = run/('native-refresh-inputs.retry%d.tar' % attempt)
        attempt += 1
    with tarfile.open(archive, 'x') as tar:
        if build_recipe:
            tar.add(build_recipe, arcname='build-native-tls.sh', recursive=False)
            tar.add(tls_layout, arcname='sr_mod_window_tls.ld', recursive=False)
        for name,data in binding_inputs.items():
            item=tarfile.TarInfo(name);item.size=len(data);tar.addfile(item,io.BytesIO(data))
        for source in sources:
            unit = Path(source).stem
            folder = objects/folders.get(source, unit)
            admitted = json.loads((folder/'object-build-report.json').read_text())
            artifact = folder/admitted['artifact']
            if admitted['decision'] != 'PASS' or hashlib.sha256(artifact.read_bytes()).hexdigest() != admitted['artifact_sha256']:
                raise ValueError('ADMITTED_OBJECT_CHANGED '+unit)
            if admitted.get('native_tls', False) != native_tls:
                raise ValueError('ADMITTED_OBJECT_TLS_MODE_CHANGED '+unit)
            with tarfile.open(artifact) as frozen:
                contract = json.load(frozen.extractfile('compiler-contract.json')).get('native_build', {})
                if (contract.get('tls', 'ndk-default') == 'elf') != native_tls:
                    raise ValueError('FROZEN_OBJECT_TLS_CONTRACT_DIFFERS '+unit)
                if frozen.extractfile('compatible.o').read() != (folder/'compatible.o').read_bytes():
                    raise ValueError('ADMITTED_OBJECT_BYTES_CHANGED '+unit)
                with tarfile.open(fileobj=io.BytesIO(frozen.extractfile('object-sources.tar').read())) as original:
                    if _code(original.extractfile(source).read()) != _code((cpp/source).read_bytes()):
                        raise ValueError('CURRENT_SOURCE_CHANGED '+unit)
            tar.add(folder/'compatible.o', arcname='cohort-current/'+unit+'.o', recursive=False)
        direct_sources = plan.get('direct_sources', [])
        for source in direct_sources:
            text = (cpp/source).read_text()
            if DIRECT_MARKER not in text:
                raise ValueError('DIRECT_SOURCE_MARKER_MISSING '+source)
            tar.add(cpp/source, arcname=source, recursive=False)
        leaf_sources = plan.get('leaf_sources', [])
        for source in leaf_sources:
            text = (cpp/source).read_text()
            if LEAF_MARKER not in text:
                raise ValueError('LEAF_SOURCE_MARKER_MISSING '+source)
            tar.add(cpp/source, arcname=source, recursive=False)
        for path in sorted(cpp.rglob('*.h')):
            tar.add(path.resolve(), arcname=str(path.relative_to(cpp)), recursive=False)
        # The session subtree: headers are already covered above, the translation
        # units and the vendor/generated sources are not.
        for path in sorted((cpp/'session').rglob('*')):
            if path.is_file() and path.suffix in ('.h','.hpp','.cpp','.c','.S'):
                tar.add(path, arcname=str(path.relative_to(cpp)), recursive=False)
        for sub in ('modframework', 'modding', 'textures', 'audio'):
            for path in sorted((cpp/sub).glob('*.cpp')):
                tar.add(path, arcname=str(path.relative_to(cpp)), recursive=False)
        # Alternative Audio: audio/miniaudio_impl.cpp includes the stb_vorbis implementation.
        tar.add(cpp/'third_party/stb_vorbis/stb_vorbis.c', arcname='third_party/stb_vorbis/stb_vorbis.c', recursive=False)
        tar.add(cpp/'textures/texture_native.exports', arcname='textures/texture_native.exports', recursive=False)
        tar.add(cpp/'native_mods.cpp',arcname='native_mods.cpp',recursive=False)
        tar.add(mod_sdk_dir()/'mod_api.h',arcname='modsdk/mod_api.h',recursive=False)
        for path in sorted((REPO/'native/sr_hook').iterdir()):
            if path.is_file() and path.suffix in ('.h','.hpp','.cpp','.c','.S','.ld'):
                tar.add(path,arcname=path.name,recursive=False)
        for name in ('sr_runtime','sr_marshal'):
            tar.add(REPO/'native'/name/(name+'.h'),arcname=name+'.h',recursive=False)
        # The launcher's window view reads the embedded runtime's state layout.
        tar.add(REPO/'native/sr_runtime/sr_runtime_internal.h',arcname='sr_runtime_internal.h',recursive=False)
        tar.add(REPO/'native/sr_runtime/sr_fp_status.h',arcname='sr_fp_status.h',recursive=False)
        tar.add(REPO/'native/sr_runtime/sr_fp_status_asm.h',arcname='sr_fp_status_asm.h',recursive=False)
        tar.add(REPO/'native/sr_runtime/sr_pc_map.h',arcname='sr_pc_map.h',recursive=False)
        tar.add(REPO/'native/sr_runtime/sr_vfp_layout.h',arcname='sr_vfp_layout.h',recursive=False)
        # Native TLS helper for Android 10+, built for API 29 (sr_tls29.h).
        for name in ('sr_tls29.c','build-android.sh'):
            tar.add(REPO/'native/sr_tls'/name,arcname='sr_tls/'+name,recursive=False)
        tar.add(REPO/'native/sr_runtime/sr_tls29.h',arcname='sr_runtime/sr_tls29.h',recursive=False)
        tar.add(REPO/'native/sr_flagm/build-android.sh',arcname='sr_flagm/build-android.sh',recursive=False)
        tar.add(REPO/'native/sr_runtime/sr_variants.h',arcname='sr_runtime/sr_variants.h',recursive=False)
        # ABI-neutral texture producer, compiled for the current target.
        retexcon = (cpp/'third_party/retexcon').resolve()
        for sub in ('include','src'):
            for path in sorted((retexcon/sub).rglob('*')):
                if path.is_file() and path.suffix in ('.h','.hpp','.cpp','.inl'):
                    tar.add(path,arcname='third_party/retexcon/'+str(path.relative_to(retexcon)),recursive=False)
        for name, data in (
            ('mods/cohort_registry.cpp',registry.encode()),
            ('modframework/mod_api.h',b'#pragma once\n#include "../modsdk/mod_api.h"\n'),
            ('host-exports.map',('SR_PRODUCT_1 { global: JNI_OnLoad; Java_*; sr_rt_*; sr_mod_launcher_bind_memory; sr_mod_launcher_bind_game; sr_mod_launcher_bind_handles; sr_mod_launcher_bind_creation; sr_mod_launcher_bind_threads; '+''.join(name+'; ' for name in builtin_exports())+'local: *; };\n').encode())):
            item=tarfile.TarInfo(name);item.size=len(data);tar.addfile(item,io.BytesIO(data))
    q=shlex.quote
    with archive.open('rb') as stream:
        remote('cd '+q(_work())+' && tar -xf -',stdin=stream)
    labels = ['runtime-build']
    if native_tls:
        labels += ['cxa_exception_storage-native-tls-build', 'cxa_thread_atexit-native-tls-build',
                   'native-tls-abi-archive']
    labels += ['texture-build', 'threadbooster-build']
    if feature_variants:
        labels.append('flagbooster-build')
    labels += [Path(name).stem+'-build' for name in
               ('sr_hook.c','sr_hook_trampoline.S','sr_mod_code_map.S','sr_mod_window.S','sr_mod_window_view.c')]
    labels += [Path(source).stem+'-direct-build' for source in direct_sources]
    labels += [Path(source).stem+'-leaf-build' for source in leaf_sources]
    labels += ['host-build', 'product-build', 'audit-and-publish']
    workflow = WorkflowProgress(run/'native-progress.json', campaign='SR launcher integration',
                                stages=labels, aggregate_progress=True)
    def execute(arguments, label):
        try:
            if label == 'bound-host-build':
                # This conditional link belongs to the already active audit
                # interval; it must not create another zero-to-100 workflow.
                workflow.reporter.report(phase='import rebinding: '+label, progress=50)
                result=remote('cd '+q(_work())+' && '+shlex.join(arguments))
            else:
                with workflow.stage(label):
                    result=remote('cd '+q(_work())+' && '+shlex.join(arguments))
        except RemoteBuildError as error:
            (run/(label+'.attempt%d.log' % attempt)).write_text(error.stderr)
            raise
        (run/(label+'.attempt%d.log' % attempt)).write_bytes(result.stdout+result.stderr)
    target=worker_toolchain_bin()+('aarch64-linux-android29-clang++' if native_tls else 'aarch64-linux-android24-clang++')
    tls_flags=['-fno-emulated-tls'] if native_tls else []
    recipe_path=_work()+'/build-native-tls.sh' if native_tls else runtime_kit+'/build-android.sh'
    runtime_output=_work()+'/launcher-runtime-'+str(time.time_ns())
    # SR_DISPATCH_PROFILE=1 makes a diagnostic dispatch-counters build; the
    # APK audit rejects it (sr_rt_dispatch_profile_dump is exported).
    profile_env=['SR_DISPATCH_PROFILE=1'] if os.environ.get('SR_DISPATCH_PROFILE')=='1' else []
    execute(['env',*profile_env,'SR_RUNTIME_ONLY=1','bash',recipe_path,runtime_kit,
             worker_ndk_root(),runtime_output],'runtime-build')
    remote('cp '+q(runtime_kit+'/sr-runtime-provider.h')+' '+q(_work()+'/sr-runtime-provider.h'))
    tls_abi=[]
    if native_tls:
        # The NDK's static libc++abi archive was built with emulated TLS.
        # Recompile its two TLS owners from this same NDK, without modifying
        # their implementation or replacing the exception/destructor ABI.
        abi_root=worker_ndk_root()+'/sources/cxx-stl/llvm-libc++abi'
        abi_objects=[]
        for name in ('cxa_exception_storage', 'cxa_thread_atexit'):
            source=abi_root+'/src/'+name+'.cpp'
            (run/(name+'.cpp')).write_bytes(remote('cat '+q(source)).stdout)
            output='native-tls-'+name+'.o'
            execute([target,*tls_flags,'-std=c++14','-O2','-fPIC','-fvisibility=hidden',
                '-DHAS_THREAD_LOCAL','-DHAVE___CXA_THREAD_ATEXIT_IMPL',
                '-D_LIBCXXABI_BUILDING_LIBRARY','-I'+abi_root+'/include',
                '-c',source,'-o',output],name+'-native-tls-build')
            abi_objects.append(output)
        execute([worker_toolchain_bin()+'llvm-ar','rcsD','native-tls-abi.a',*abi_objects],'native-tls-abi-archive')
        tls_abi=['-Wl,--whole-archive,native-tls-abi.a,--no-whole-archive']
    textures=['textures/mbtextures.cpp','textures/texture_cache_jni.cpp',
              'textures/texture_native_alloc.cpp','textures/texture_native_store.cpp']
    textures += ['third_party/retexcon/src/'+name+'.cpp' for name in ('dds','png','etc','astc','astc_native','pipeline','cpu','cpu_neon')]
    execute([target,*tls_flags,'-std=c++20','-O3','-shared','-fPIC','-fuse-ld=lld','-static-libstdc++',
        '-fvisibility=hidden','-ffunction-sections','-fdata-sections','-DANDROID','-DRETEXCON_BUILD_NEON=1',
        '-DMBT_NATIVE_MEMORY=1',
        '-I.','-Ithird_party/retexcon/include','-Ithird_party/retexcon/src',*textures,*tls_abi,'-pthread','-lz','-llog',
        '-Wl,-z,max-page-size=16384',
        '-Wl,--gc-sections','-Wl,--no-undefined','-Wl,--exclude-libs,ALL',
        '-Wl,--version-script=textures/texture_native.exports','-Wl,-Bsymbolic-functions',
        '-Wl,-soname,libmbtextures.so',
        '-o','libmbtextures-refresh.so'],'texture-build')
    execute(['sh','sr_tls/build-android.sh',worker_ndk_root(),'threadbooster-refresh'],'threadbooster-build')
    if feature_variants:
        # The release's linked libraries carry the translated text the final
        # link reproduces (LINKED_TRANSLATED_TEXT_CHANGED below); the runtime
        # re-checks every expected word before applying.
        emissions = {row['name']: Path(row['emit']) for row in release['qualification_libraries']}
        variants = run/('feature-variants.attempt%d' % attempt)
        build_feature_variants([(name, baseline/name, emissions[name]) for name in names],
                               feature_variants, variants)
        remote('cat > '+q(_work()+'/flagbooster-table.c'),input=(variants/FEATURE_TABLE).read_bytes())
        execute(['sh','sr_flagm/build-android.sh',worker_ndk_root(),'flagbooster-refresh',
                 'flagbooster-table.c'],'flagbooster-build')
    for name in ('sr_hook.c','sr_hook_trampoline.S','sr_mod_code_map.S','sr_mod_window.S','sr_mod_window_view.c'):
        execute([worker_toolchain_bin()+'aarch64-linux-android24-clang','-c','-O2','-fPIC','-I.',name,'-o',Path(name).stem+'.o'],Path(name).stem+'-build')
    direct_objects=[]
    remote('mkdir -p '+q(_work()+'/direct'))
    for source in direct_sources:
        unit=Path(source).stem
        output='direct/'+unit+'.o'
        execute([target,*tls_flags,*DIRECT_FLAGS,'-c',source,'-o',output],unit+'-direct-build')
        listing=remote(shlex.join([worker_toolchain_bin()+'llvm-objdump','-dr','--no-show-raw-insn','-j','sr_direct_text',
                                   _work()+'/'+output])).stdout.decode()
        (run/(unit+'-direct.attempt%d.txt' % attempt)).write_text(listing)
        violations=audit_direct(listing)
        if violations:
            raise ValueError('DIRECT_HOOK_CONTRACT '+unit+': '+'; '.join(violations[:5]))
        direct_objects.append(output)
    for source in leaf_sources:
        unit=Path(source).stem
        output='direct/'+unit+'.o'
        execute([target,*tls_flags,*LEAF_FLAGS,*leaf_kernel_flags(source),'-c',source,'-o',output],unit+'-leaf-build')
        undefined=remote(shlex.join([worker_toolchain_bin()+'llvm-nm','-u','--format=just-symbols',_work()+'/'+output])).stdout.decode().split()
        (run/(unit+'-leaf.attempt%d.txt' % attempt)).write_text('\n'.join(undefined)+'\n')
        violations=audit_leaf(undefined)
        if violations:
            raise ValueError('LEAF_HOOK_CONTRACT '+unit+': '+'; '.join(violations[:5]))
        direct_objects.append(output)
    flags=['-std=c++17','-O2','-fPIC','-fno-strict-aliasing','-fno-exceptions','-fno-rtti','-mno-outline-atomics',
        '-DSR_MOD_EMBEDDED_RUNTIME',*SAFE_STACK_FLAGS,
        '-fvisibility=hidden','-I.','-Isession','-Isession/generated','-Isession/vendor',
        '-Ithird_party/bytehook/include','-Ithird_party/shadowhook/include',
        '-fuse-ld=lld','-static-libstdc++','-shared','-Wl,--no-undefined','-Wl,--exclude-libs,ALL',
        '-Wl,-z,separate-loadable-segments,-z,max-page-size=65536,-z,common-page-size=65536']
    host=['sr_mod_launcher.cpp','sr_mod_compat.cpp','sr_mod_game_call.cpp','sr_mod_patch.cpp','sr_mod_memory.cpp','sr_mod_new.cpp',
        'sr_mod_handle.cpp','sr_mod_texture.cpp','native_mods.cpp','mods/cohort_registry.cpp',
        'sr_hook.o','sr_hook_trampoline.o','sr_mod_code_map.o','sr_mod_window.o','sr_mod_window_view.o',
        'sr_mod_android_bootstrap.cpp']
    host += ['modframework/'+n+'.cpp' for n in ('runtime','elf_loader','game_folder','policy','text_template','thread_state','jni_bridge','device_services')]
    host += ['modding/hooks.cpp','modding/callbacks.cpp']
    host += ['audio/sound_engine.cpp','audio/miniaudio_impl.cpp']
    # The session's own translation units, staged by packaging at
    # cpp/session/{,generated,vendor}. Absent means this target's sources carry
    # no session and the link is exactly what it was before.
    session_sources = ([str(p.relative_to(cpp)) for p in sorted((cpp/'session').rglob('*.cpp'))]
                       if (cpp/'session').is_dir() else [])
    host += session_sources
    host += ['cohort-current/'+Path(s).stem+'.o' for s in sources]
    host += direct_objects
    host_command=[target,*tls_flags,*flags,'-Wl,--wrap=fclose','-Wl,--version-script=host-exports.map',
        '-Wl,-soname,libmodlauncher.so',
        '-Wl,-T,'+('sr_mod_window_tls.ld' if native_tls else 'sr_mod_window.ld'),*host,*tls_abi,
        runtime_output+'/sr_runtime.o','-L.','-l:libmbtextures-refresh.so',
        '-L'+worker_variant_dir()+'/libraries','-lbytehook','-lshadowhook','-llog','-lEGL','-lGLESv3','-landroid','-lz','-ldl',
        '-o','libmodlauncher-refresh.so']
    execute(host_command,'host-build')
    remote('cp '+q(_work()+'/libmodlauncher-refresh.so')+' '+q(runtime_output+'/libmodlauncher.so'))
    product_output=_work()+'/launcher-product-'+str(time.time_ns())
    execute(['env',*profile_env,'SR_NATIVE_PROVIDER='+_work()+'/libmodlauncher-refresh.so','bash',recipe_path,
        runtime_kit,worker_ndk_root(),product_output],'product-build')
    with workflow.stage('audit-and-publish'):
        exports=remote(shlex.join([worker_toolchain_bin()+'llvm-nm','-D',_work()+'/libmodlauncher-refresh.so'])).stdout.decode()
        for name in ('memory','game','handles','creation','threads'):
            if not re.search(r'\bT sr_mod_launcher_bind_'+name+r'(?:@@?\S+)?$',exports,re.M):
                raise ValueError('REQUIRED_BINDING_EXPORT_MISSING '+name)
        for name in builtin_exports():
            if not re.search(r'\b[TDRB] '+re.escape(name)+r'(?:@@?\S+)?$',exports,re.M):
                raise ValueError('BUILTIN_MOD_EXPORT_MISSING '+name)
        # Audit the complete dependency graph before publishing any new inputs.
        library_names=[row['name'] for row in declaration['libraries']]
        payload=remote('cd '+q(product_output+'/libraries')+' && tar -cf - '+shlex.join(library_names)).stdout
        evidence=run/('launcher-libraries.attempt%d' % attempt)
        evidence.mkdir()
        with tarfile.open(fileobj=io.BytesIO(payload)) as archive:
            for name in library_names:
                (evidence/name).write_bytes(archive.extractfile(name).read())
                audit_load_alignment((evidence/name).read_bytes(), name)
        support = run/('support-libraries.attempt%d' % attempt)
        support.mkdir()
        support_libraries = [('libmbtextures.so', _work()+'/libmbtextures-refresh.so'),
                             ('libthreadbooster.so', _work()+'/threadbooster-refresh/libthreadbooster.so')]
        if feature_variants:
            support_libraries.append(('libflagbooster.so', _work()+'/flagbooster-refresh/libflagbooster.so'))
        for name, source in support_libraries:
            data = remote('cat '+q(source)).stdout
            (support/name).write_bytes(data)
            audit_load_alignment(data, name)
            if name == 'libmbtextures.so':
                texture_audit = runpy.run_path(str(mod_frontend_dir()/'tools/texture-native-memory/audit.py'))
                retained = texture_audit['audit'](data)
                (run/'texture-owner-audit.txt').write_text(
                    'native_texture_owner=PASS retained_local_operator_forms=%d\n' % retained)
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
            remote('cat > '+q(_work()+'/sr-mod-product-binding.h'),input=header.encode())
            execute(host_command,'bound-host-build')
            remote('cp '+q(_work()+'/libmodlauncher-refresh.so')+' '+q(product_output+'/libraries/libmodlauncher.so'))
            (evidence/'libmodlauncher.so').write_bytes(remote('cat '+q(_work()+'/libmodlauncher-refresh.so')).stdout)
            audit=audit_launcher_libraries(evidence,declaration)
        (run/'launcher-audit.txt').write_text('linkage=%s libraries=%d runtime_owners=%d services=%d separate_sr_dependencies=0\n' %
            (audit['decision'],audit['libraries'],audit['runtime_owners'],audit['runtime_services']))
        if native_tls:
            from elftools.elf.elffile import ELFFile
            remaining = []
            for path in sorted(evidence.glob('*.so')):
                with path.open('rb') as stream:
                    table = ELFFile(stream).get_section_by_name('.symtab')
                    if table is None:
                        raise ValueError('NATIVE_TLS_SYMBOL_AUDIT_REQUIRED '+path.name)
                    count = sum(symbol.name.startswith(('__emutls_v.', '__emutls_t.'))
                                for symbol in table.iter_symbols())
                    if count:
                        remaining.append((path.name, count))
            (run/'native-tls-audit.txt').write_text('native_tls=%s emulated_tls_variables=%d libraries=%d\n' %
                ('STOP' if remaining else 'PASS', sum(n for _, n in remaining), len(list(evidence.glob('*.so')))))
            if remaining:
                raise ValueError('EMULATED_TLS_VARIABLES_REMAIN '+','.join('%s:%d' % row for row in remaining))
        # A valid compact PC map does not imply a valid mod instruction map.
        # Exercise the actual binder and patch transaction planner against the
        # final linked bytes before this native set can become APK inputs.
        audit_patch_binding(evidence/'libMBExpMobile.so', evidence/'libmodlauncher.so',
            run/('sr-mod-product-binding.attempt%d.h' % attempt), mod_cpp_dir(),
            run/('mod-patch-binding.attempt%d.json' % attempt))
        # Publish only once the whole native input set has linked and audited.
        commands=['set -e','cd '+q(_work())]
        for name in ('mbtextures',):
            commands.append('cp '+q('lib'+name+'-refresh.so')+' '+q(worker_mod_inputs_dir()+'/jniLibs/lib'+name+'.so'))
        commands.append('cp threadbooster-refresh/libthreadbooster.so '+q(worker_mod_inputs_dir()+'/jniLibs/libthreadbooster.so'))
        commands.append('cp flagbooster-refresh/libflagbooster.so '+q(worker_mod_inputs_dir()+'/jniLibs/libflagbooster.so')
                        if feature_variants else 'rm -f -- '+q(worker_mod_inputs_dir()+'/jniLibs/libflagbooster.so'))
        for name in library_names:
            commands.append('cp '+q(product_output+'/libraries/'+name)+' '+q(worker_mod_inputs_dir()+'/jniLibs/'+name))
        # Retain the previous standalone loader outside the APK input set.
        commands.append('if [ -f '+q(worker_mod_inputs_dir()+'/jniLibs/libsrmodloader.so')+' ]; then mv '+
            q(worker_mod_inputs_dir()+'/jniLibs/libsrmodloader.so')+' '+q(_work()+'/libsrmodloader-retired-'+str(time.time_ns())+'.so')+'; fi')
        remote('\n'.join(commands))
        remote('cat > '+q(worker_mod_inputs_dir()+'/built-ins.txt'),input=(','.join(ids)+'\n').encode())
        remote('cat > '+q(worker_mod_inputs_dir()+'/launcher-runtime.txt'),input=b'libmodlauncher.so\n')
        (run/'built-ins.txt').write_text(','.join(ids)+'\n')
        (run/'native-result.txt').write_text('native=PASS sources=%d descriptors=%d stale_fallbacks=0 game_verified=NOT_RUN\n' % (len(sources),len(ids)))
        print((run/'native-result.txt').read_text().strip())
        # The libraries are published and kept in the run; drop this refresh's
        # remote build outputs. Never fail here: an error would roll back the publish.
        for path in (runtime_output, product_output):
            if re.fullmatch(re.escape(_work())+r'/launcher-(?:runtime|product)-[0-9]+', path):
                remote('rm -rf -- '+q(path)+' || true')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--declare-plan',type=Path,help='freeze the current source cohort; no compilation')
    parser.add_argument('--run',type=Path)
    parser.add_argument('--objects',type=Path)
    parser.add_argument('--runtime-kit',help='configured remote launcher runtime kit; defaults to stable worker input')
    parser.add_argument('--translation-release',type=Path,
                        help='explicit replay-qualified new translation and regenerated mod bindings')
    parser.add_argument('--native-tls', action='store_true', help='Android 10+ native ELF TLS variant')
    args=parser.parse_args()
    if args.declare_plan:
        if args.run or args.objects or args.translation_release:
            parser.error('--declare-plan cannot be combined with --run/--objects')
        declare_plan(args.declare_plan)
    elif args.run and args.objects:
        native(args.run.resolve(),args.objects.resolve(),args.runtime_kit,
               args.translation_release.resolve() if args.translation_release else None, native_tls=args.native_tls)
    else:
        parser.error('supply --declare-plan or both --run and --objects')

if __name__=='__main__':main()
