#!/usr/bin/env python3
"""Build a separate M1P APK remotely with the existing ModFramework."""
import argparse
import hashlib
import json
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from armport.io import env_setting
from armport.machine_paths import worker_apk_dir, worker_sdk_root, worker_toolchain_bin, worker_variant_dir
from armport.remote_builder import RemoteBuilder

from elftools.elf.elffile import ELFFile

from armport.progress_reporting import ProgressReporter
from sr_dex_class_audit import defined_classes

REPO = Path(__file__).resolve().parents[1]


def prepare(run, baseline, framework, binaries):
    inputs = run / 'variant-input'
    inputs.mkdir(exist_ok=False)
    plan = json.loads((run / 'plan.json').read_text())
    rows = json.loads((run / 'hook-map.json').read_text())['map']
    header = ['#include "sr_mod_compat.h"', 'static const sr_mod_entry m1p_map[] = {']
    header += ['{0x%x, 0x%x},' % (r['guest'], r['arm64_offset']) for r in sorted(rows, key=lambda r: r['guest'])]
    header += ['};']
    regions=plan['guest_image_regions']
    header += ['static const sr_mod_region m1p_regions[] = {']
    header += ['{0x%x, 0x%x, %s},' % (r['offset'],r['size'],'true' if r['writable'] else 'false') for r in regions]
    header += ['};']
    header += ['#define M1P_%s_OFFSET 0x%x' % (k.upper(), v) for k, v in plan['runtime_offsets'].items()]
    header += ['#define M1P_%s_RVA 0x%x' % (r['behavior'].upper(), r['arm32_offset']) for r in plan['targets']]
    got = []
    with (baseline / 'product-android/libraries/libMBExpMobile.so').open('rb') as stream:
        elf = ELFFile(stream)
        for section in elf.iter_sections():
            if section['sh_type'] not in ('SHT_RELA', 'SHT_REL'): continue
            symbols = elf.get_section(section['sh_link'])
            for relocation in section.iter_relocations():
                if symbols.get_symbol(relocation['r_info_sym']).name == 'eglSwapBuffers':
                    got.append(int(relocation['r_offset']))
    if not got or len(set(got)) != len(got): raise ValueError('M1P_EXACT_IMPORT_SLOTS_REQUIRED')
    header += ['#define M1P_GOT_COUNT %du' % len(got),
               'static const uintptr_t m1p_got[] = {' + ','.join(hex(v) for v in got) + '};']
    (inputs / 'm1p-plan.h').write_text('\n'.join(header) + '\n')
    for name in ['sr_hook.c', 'sr_hook.h', 'sr_near_memory.h', 'sr_hook_trampoline.S', 'sr_mod_compat.cpp', 'sr_mod_compat.h',
                 'sr_mod_memory.h','sr_mod_memory.cpp']:
        shutil.copyfile(REPO / 'native/sr_hook' / name, inputs / name)
    shutil.copyfile(REPO / 'native/sr_runtime/sr_runtime.h', inputs / 'sr_runtime.h')
    shutil.copyfile(REPO / 'native/sr_hle/sr_hle.h', inputs / 'sr_hle.h')
    shutil.copyfile(REPO / 'native/sr_marshal/sr_marshal.h', inputs / 'sr_marshal.h')
    shutil.copyfile(REPO / 'native/sr_hook/tests/m1p_framework_android.cpp', inputs / 'm1p.cpp')
    shutil.copyfile(REPO / 'tools/sr_dex_class_audit.py', inputs / 'sr_dex_class_audit.py')
    cpp = framework / 'src/app/src/main/cpp'
    for folder, names in [('modframework', ['runtime.cpp','runtime.h','elf_loader.cpp','elf_loader.h',
                                          'policy.cpp','policy.h','text_template.cpp','text_template.h']),
                          ('modding', ['hooks.cpp','hooks.h','callbacks.h','callbacks.cpp'])]:
        (inputs / folder).mkdir()
        for name in names: shutil.copyfile(cpp / folder / name, inputs / folder / name)
    # Same public ABI header, through a staging-local forwarding include.
    shutil.copyfile(framework / 'public/mod_api.h', inputs / 'mod_api_public.h')
    (inputs / 'modframework/mod_api.h').write_text('#pragma once\n#include "../mod_api_public.h"\n')
    for library, relative in [('shadowhook','shadowhook'), ('bytehook','bytehook')]:
        shutil.copyfile(cpp / 'third_party' / relative / 'include' / (library + '.h'), inputs / (library + '.h'))
        # JNI registers the official Java API; native DSOs alone are insufficient.
        shutil.copyfile(framework / 'src/app/libs' / (library + '.jar'), inputs / (library + '.jar'))
    (inputs / 'libraries').mkdir()
    for row in plan['native_dependencies']:
        source = binaries / row['name']
        if hashlib.sha256(source.read_bytes()).hexdigest() != row['sha256']:
            raise ValueError('M1P_DEPENDENCY_CHANGED')
        shutil.copyfile(source, inputs / 'libraries' / source.name)
    java = (REPO / 'native/sr_export/android-plain/MBNativeActivity.java').read_text()
    java = java.replace('package com.taleworlds.mbwarband;', 'package com.taleworlds.mbwarband.m1p;', 1)
    java = java.replace('System.loadLibrary("MBExpMobile");',
                        '''int shadow = com.bytedance.shadowhook.ShadowHook.init(
            new com.bytedance.shadowhook.ShadowHook.ConfigBuilder()
                .setMode(com.bytedance.shadowhook.ShadowHook.Mode.UNIQUE)
                .setDebuggable(false).build());
        int bytehook = com.bytedance.android.bytehook.ByteHook.init(
            new com.bytedance.android.bytehook.ByteHook.ConfigBuilder()
                .setMode(com.bytedance.android.bytehook.ByteHook.Mode.MANUAL)
                .setDebug(false)
                .setShadowhookMode(com.bytedance.shadowhook.ShadowHook.Mode.UNIQUE).build());
        if (shadow != 0 || bytehook != 0) {
            throw new UnsatisfiedLinkError("M1P hook initialization: shadow=" + shadow + " byte=" + bytehook);
        }
        Log.i("SR-M1P", "gate=jni ByteDance=initialized ShadowHook=UNIQUE ByteHook=MANUAL");
        System.loadLibrary("MBExpMobile");
        System.loadLibrary("sr_m1p");''', 1)
    java = java.replace('@Override public void onCreate(Bundle savedState) {',
                        'private static native void prepare(String directory);\n\n    @Override public void onCreate(Bundle savedState) {\n        prepare(getFilesDir().getAbsolutePath());', 1)
    (inputs / 'MBNativeActivity.java').write_text(java)
    xml = (REPO / 'native/sr_export/android-plain/AndroidManifest.xml').read_text()
    xml = xml.replace('package="com.taleworlds.mbwarband"', 'package="com.taleworlds.mbwarband.m1p"', 1)
    xml = xml.replace('android:label="M&amp;B: Warband"', 'android:label="M&amp;B: Warband — M1P hooks"')
    (inputs / 'AndroidManifest.xml').write_text(xml)
    (inputs / 'exports.map').write_text('{ global: JNI_OnLoad; Java_com_taleworlds_mbwarband_m1p_MBNativeActivity_prepare; local: *; };\n')
    print('M1P inputs=READY framework=existing variant=separate hook_map_entries=%d got_slots=%d' % (len(rows),len(got)))


def build(run, baseline):
    if shutil.disk_usage(run).free < 2 * 1024**3: raise ValueError('M1P_WORKSPACE_RESERVE_REQUIRED')
    builder = RemoteBuilder.from_env()
    q = shlex.quote
    remote_dir, apk_dir = worker_variant_dir(), worker_apk_dir()
    keystore = env_setting('ARMPORT_WORKER_KEYSTORE')
    toolchain = (f'tc={q(worker_toolchain_bin().rstrip("/"))}\nsdk={q(worker_sdk_root())}\n'
                 f'keystore={q(keystore) if keystore else "$HOME/.android/debug.keystore"}\n')
    reporter = ProgressReporter(script_name='M1P / SR-M1')
    def remote(command):
        return builder.run(command).decode()
    remote('mkdir -p '+q(remote_dir))
    with tempfile.TemporaryFile() as archive:
        subprocess.run(['tar', '-C', str(run/'variant-input'), '-cf', '-', '.'],
                       stdout=archive, check=True)
        archive.seek(0)
        builder.run('cd '+q(remote_dir)+' && tar -xf -', stdin=archive)
    source_apk = apk_dir + '/mbwarband-x18-o2-product.apk'
    output_apk = apk_dir + '/mbwarband-x18-o2-m1p-hooks-' + run.name + '.apk'
    script = f'''set -eu
{toolchain}cd {q(remote_dir)}
mkdir objects classes dex apkstage
unzip -p {q(source_apk)} lib/arm64-v8a/libMBExpMobile.so > libraries/libMBExpMobile.so
unzip -p {q(source_apk)} lib/arm64-v8a/libfmodex.so > libraries/libfmodex.so
cc=$tc/aarch64-linux-android24-clang
cxx=$tc/aarch64-linux-android24-clang++
"$cc" -O2 -fPIC -fvisibility=hidden -Wall -Wextra -Werror -I. -c sr_hook.c -o objects/sr_hook.o
"$cc" -O2 -fPIC -I. -c sr_hook_trampoline.S -o objects/sr_hook_trampoline.o
"$cxx" -std=c++17 -O2 -fPIC -fvisibility=hidden -fno-exceptions -Wall -Wextra -Werror -I. \
 -shared -fuse-ld=lld -static-libstdc++ -Wl,--no-undefined -Wl,-z,relro,-z,now \
 -Wl,--version-script=exports.map -Wl,--exclude-libs,ALL \
 m1p.cpp sr_mod_compat.cpp sr_mod_memory.cpp modframework/runtime.cpp modframework/elf_loader.cpp \
 modframework/policy.cpp modframework/text_template.cpp modding/hooks.cpp modding/callbacks.cpp \
 objects/sr_hook.o objects/sr_hook_trampoline.o -Llibraries -lshadowhook -lbytehook \
 -llog -landroid -ldl -lEGL -o libraries/libsr_m1p.so
# Require a defined entry point in the helper itself, not its dependencies.
"$tc/llvm-readelf" --dyn-symbols --wide libraries/libsr_m1p.so | \\
 awk '$8 == "JNI_OnLoad" && $7 != "UND" {{ n++ }} END {{ exit n == 1 ? 0 : 1 }}'
android=$sdk/platforms/android-35/android.jar
javac -source 8 -target 8 -Xlint:-options -bootclasspath "$android" -cp shadowhook.jar:bytehook.jar -d classes MBNativeActivity.java
java -cp $sdk/build-tools/35.0.0/lib/d8.jar com.android.tools.r8.D8 --lib "$android" --min-api 24 \
 --output dex classes/com/taleworlds/mbwarband/m1p/MBNativeActivity.class shadowhook.jar bytehook.jar
# M1P_LOCAL_DEX_AUDIT_BOUNDARY
$sdk/build-tools/35.0.2/aapt2 link --manifest AndroidManifest.xml -I "$android" -o manifest.apk
mkdir -p apkstage/lib/arm64-v8a
cp libraries/*.so apkstage/lib/arm64-v8a/
cp dex/classes.dex apkstage/
cp manifest.apk unsigned.apk
jar uf unsigned.apk -C apkstage .
$sdk/build-tools/35.0.2/zipalign -f -P 16 4 unsigned.apk aligned.apk
test ! -e {q(output_apk)}
$sdk/build-tools/35.0.0/apksigner sign --ks "$keystore" --ks-key-alias androiddebugkey \
 --ks-pass pass:android --key-pass pass:android --v4-signing-enabled false --out {q(output_apk)} aligned.apk
$sdk/build-tools/35.0.0/apksigner verify {q(output_apk)}
$sdk/build-tools/35.0.2/zipalign -c -P 16 4 {q(output_apk)}
echo M1P_REMOTE_BUILD_PASS
'''
    (run / 'remote-build.sh').write_text(script)
    reporter.report(phase='compile existing framework and ABI adapter',progress=0)
    with (run/'remote-build.log').open('w') as log:
        compile_script, package_script = script.split('# M1P_LOCAL_DEX_AUDIT_BOUNDARY\n')
        builder.execute(compile_script,stdout=log,stderr=subprocess.STDOUT,check=True)
        # Read only the bounded DEX output here; the remote build image has no
        # Python, and its native SDK dexdump cannot run in this AArch64 container.
        dex = builder.run('cat '+q(remote_dir+'/dex/classes.dex'))
        required = {'com/taleworlds/mbwarband/m1p/MBNativeActivity',
                    'com/bytedance/shadowhook/ShadowHook',
                    'com/bytedance/android/bytehook/ByteHook'}
        if not required.issubset(defined_classes(dex)):
            raise ValueError('M1P_OFFICIAL_JAVA_APIS_MISSING')
        log.write('JNI DEX audit=PASS required_classes=3\n'); log.flush()
        package_script = 'set -eu\n'+toolchain+'cd '+q(remote_dir)+'\nandroid=$sdk/platforms/android-35/android.jar\n'+package_script
        builder.execute(package_script,stdout=log,stderr=subprocess.STDOUT,check=True)
    plan = json.loads((run/'plan.json').read_text())
    boundaries = {}
    for name in ['libMBExpMobile.so','libfmodex.so','libshadowhook.so','libshadowhook_nothing.so','libbytehook.so','libsr_m1p.so']:
        text = remote('sha256sum '+q(remote_dir+'/libraries/'+name)).split()[0]
        boundaries[name] = text
    for row in plan['libraries'] + plan['native_dependencies']:
        if boundaries[row['name']] != row['sha256']: raise ValueError('M1P_LINKED_INPUT_CHANGED')
    apk = remote('stat -c %s '+q(output_apk)+'; sha256sum '+q(output_apk)).splitlines()
    boundary = dict(decision='REMOTE_BYTES_RECORDED', package=plan['variant_package'],
                    build_id='X18-O2-M1P', apk_path=output_apk, apk_bytes=int(apk[0]),
                    apk_sha256=apk[1].split()[0], library_sha256=boundaries, product_replacement=False)
    boundary['jni_packaging_audit'] = dict(helper_owned_onload=True, official_java_apis=2,
                                         shadowhook_mode='UNIQUE', bytehook_mode='MANUAL')
    (run/'variant-candidate-boundary.json').write_text(json.dumps(boundary,indent=2)+'\n')
    reporter.report(phase='separate variant built',progress=100)
    print('M1P variant_build=PASS bytes=%d libraries=%d installation=NOT_RUN product_replacement=no' % (int(apk[0]),len(boundaries)))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['prepare','build'])
    parser.add_argument('--run',type=Path,required=True)
    parser.add_argument('--baseline',type=Path,required=True)
    parser.add_argument('--framework',type=Path,default=env_setting('ARMPORT_MOD_FRONTEND_DIR'),
                        help='mod frontend project (default: ARMPORT_MOD_FRONTEND_DIR)')
    parser.add_argument('--binaries',type=Path,default=REPO/'armport-workspace/tmp/live-m1p')
    args=parser.parse_args()
    if args.action=='prepare':
        if args.framework is None: parser.error('set ARMPORT_MOD_FRONTEND_DIR or pass --framework')
        subprocess.run([sys.executable,'-m','unittest','tests.test_sr_hook'],check=True)
        prepare(args.run,args.baseline,args.framework,args.binaries)
    else: build(args.run,args.baseline)


if __name__=='__main__': main()
