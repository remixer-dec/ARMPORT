#!/usr/bin/env python3
"""Build the current frontend remotely and bind its sources to the emitted APK.

This never rewrites APK entries. Retain failed receipts and use a new output
directory for a retry. Only whole source/archive and APK boundary identities
are recorded; file comparisons use bytes and complete inventories.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import tarfile
import zipfile
from contextlib import contextmanager

from armport.io import write_json
from armport.machine_paths import mod_frontend_dir, worker_apk_dir, worker_frontend_dir
from armport.progress_reporting import ProgressReporter
from armport.workflow_progress import WorkflowProgress
from sr_mod_object_build import remote

OPENXR_LOADER = 'src/app/src/main/cpp/third_party/openxr/lib/arm64-v8a/libopenxr_loader.so'
# Complete frontend roots, including absent roots: a removed source directory
# must not silently survive in the persistent builder checkout.
ROOTS = (
    'src/app/src/main/kotlin', 'src/app/src/main/java', 'src/app/src/main/res',
    'src/app/src/main/AndroidManifest.xml', 'src/app/src/debug', 'src/app/src/release',
    'src/app/libs', 'src/gradle', 'src/gradlew', 'src/settings.gradle.kts',
    'src/gradle.properties', 'src/build.gradle.kts', 'src/app/build.gradle.kts',
    'src/app/proguard-rules.pro', 'build.sh', 'remote-build.sh', 'build-mods.sh',
    'webview/build-single.sh', 'webview/vue-project',
    'tools/check-arm64-runtime.sh',
    'src/app/src/main/assets/module-edits',
    'src/app/src/main/assets/ai', OPENXR_LOADER,
)
# Vite rebuilds these outputs from the declared Vue/TypeScript inputs. The
# generated packaged page is checked separately against the APK's exact bytes.
EXCLUDED = {'node_modules', 'dist', 'dist-single', 'dist-single-modern',
            '.vite', '.git', '.DS_Store'}


def frontend_apk():
    """The builder's published debug APK of the current frontend."""
    return worker_apk_dir() + '/mbwarband-arm64-debug.apk'


def local_sources():
    files = {}
    for name in ROOTS:
        path = mod_frontend_dir() / name
        if path.is_file():
            files[name] = path.read_bytes()
        elif path.is_dir():
            for parent, directories, names in os.walk(path):
                directories[:] = sorted(d for d in directories if d not in EXCLUDED)
                for leaf in sorted(names):
                    item = Path(parent) / leaf
                    if leaf not in EXCLUDED:
                        if leaf == '.env' or leaf.startswith('.env.'):
                            raise ValueError('SECRET_FILE_IN_FRONTEND_COHORT')
                        files[str(item.relative_to(mod_frontend_dir()))] = item.read_bytes()
    return files


def remote_sources():
    roots = shlex.join(ROOTS)
    exclusions = ' '.join('--exclude=' + shlex.quote(n) for n in sorted(EXCLUDED))
    command = ('cd ' + shlex.quote(worker_frontend_dir()) + ' && for p in ' + roots +
               '; do if test -e "$p"; then printf \'%s\\0\' "$p"; fi; done | '
               'tar ' + exclusions + ' --null -T - -cf -')
    files = {}
    with tarfile.open(fileobj=io.BytesIO(remote(command).stdout)) as archive:
        for member in archive:
            if member.isfile():
                if member.name in files:
                    raise ValueError('DUPLICATE_REMOTE_SOURCE')
                files[member.name] = archive.extractfile(member).read()
            elif not member.isdir():
                raise ValueError('UNSUPPORTED_REMOTE_SOURCE_TYPE')
    return files


def require_equal(expected, actual, label):
    missing = len(expected.keys() - actual.keys())
    extra = len(actual.keys() - expected.keys())
    changed = sum(expected[n] != actual[n] for n in expected.keys() & actual.keys())
    if missing or extra or changed:
        raise ValueError('%s missing=%d extra=%d changed=%d' % (label, missing, extra, changed))


def apk_identity():
    return remote(shlex.join(['sha256sum', frontend_apk()])).stdout.decode().split()[0]


def build(output, *, thread_booster=False, native_tls=False, full_apk=False):
    output.mkdir(exist_ok=False)
    names = ('Declare current sources', 'Fresh remote APK build', 'Bind sources and APK')
    # The release parent owns the tracker item and its heartbeat. Children
    # report a fraction of that task instead of replacing its stage graph.
    workflow = None if os.environ.get('ARMPORT_PROGRESS_CONTEXT') else WorkflowProgress(
        output/'progress.json', campaign='Current-source frontend release', stages=names)
    reporter = ProgressReporter()

    @contextmanager
    def stage(name):
        if workflow is not None:
            with workflow.stage(name):
                yield
        else:
            reporter.report(phase=name, progress=(0, 10, 90)[names.index(name)])
            yield
    state = dict(decision='RUNNING', contract='current-source-frontend-v1',
                 canonical_remote_apk=frontend_apk(), source_roots=list(ROOTS), dex_transplanted=False,
                 installation='NOT_RUN', thread_booster=thread_booster, native_tls=native_tls,
                 min_sdk=29 if native_tls else 24, small_apk=not full_apk)
    write_json(output/'build-receipt.json', state)
    try:
        with stage('Declare current sources'):
            sources = local_sources()
            if not sources:
                raise ValueError('FRONTEND_SOURCES_REQUIRED')
            snapshot = output/'current-frontend-sources.zip'
            with zipfile.ZipFile(snapshot, 'x', zipfile.ZIP_DEFLATED) as archive:
                for name in sorted(sources):
                    archive.writestr(name, sources[name])
            state.update(source_archive_sha256=hashlib.sha256(snapshot.read_bytes()).hexdigest(),
                         source_files=len(sources))
            write_json(output/'build-receipt.json', state)
        with stage('Fresh remote APK build'):
            # Clear only generated app outputs. Shared dependency/result caches,
            # source snapshots and rejected release artifacts remain intact.
            result = remote('cd '+shlex.quote(worker_frontend_dir()+'/src')+' && ./gradlew :app:clean --no-daemon')
            (output/'clean.log').write_bytes(result.stdout+result.stderr)
            environment = dict(os.environ, SMALL_APK='0' if full_apk else '1', FETCH_APK='0')
            with (output/'remote-build.log').open('xb') as log:
                command = ['bash', str(mod_frontend_dir()/'remote-build.sh'), '--arm64', '--debug']
                if thread_booster:
                    command.append('--thread-booster')
                if native_tls:
                    command.append('--native-tls')
                subprocess.run(command,
                    env=environment, stdout=log, stderr=subprocess.STDOUT, check=True)
        with stage('Bind sources and APK'):
            require_equal(sources, local_sources(), 'FRONTEND_CHANGED_DURING_BUILD')
            require_equal(sources, remote_sources(), 'REMOTE_FRONTEND_SOURCE_MISMATCH')
            emitted = worker_frontend_dir()+'/src/app/build/outputs/apk/debug/app-debug.apk'
            remote(shlex.join(['cmp', '-s', emitted, frontend_apk()]))
            page = (mod_frontend_dir()/'src/app/src/main/assets/webview/index.html').read_bytes()
            if remote(shlex.join(['unzip', '-p', frontend_apk(), 'assets/webview/index.html'])).stdout != page:
                raise ValueError('CURRENT_WEBVIEW_APK_BYTES_DIFFER')
            asset_roots = ('src/app/src/main/assets/module-edits/', 'src/app/src/main/assets/ai/')
            declared_assets = {name: data for name, data in sources.items() if name.startswith(asset_roots)}
            for name, data in declared_assets.items():
                entry = name.removeprefix('src/app/src/main/')
                if remote(shlex.join(['unzip', '-p', frontend_apk(), entry])).stdout != data:
                    raise ValueError('CURRENT_ASSET_APK_BYTES_DIFFER '+entry)
            state.update(decision='PASS', apk_sha256=apk_identity(),
                         local_source_bytes_equal=True, remote_source_bytes_equal=True,
                         generated_webview_bytes_equal=True, app_outputs_cleaned=True,
                         module_edit_assets=sum(name.startswith(asset_roots[0]) for name in declared_assets),
                         module_edit_bytes_equal=True,
                         ai_assets=sum(name.startswith(asset_roots[1]) for name in declared_assets),
                         ai_asset_bytes_equal=True)
            write_json(output/'build-receipt.json', state)
    except BaseException as error:
        state.update(decision='STOP', failure=str(error)[:700])
        write_json(output/'build-receipt.json', state)
        raise
    print('frontend_build=PASS source_files=%d current_source_bytes=EQUAL '
          'app_outputs=FRESH dex_transplanted=NO installation=NOT_RUN' % len(sources), flush=True)


def verify(output):
    state = json.loads((output/'build-receipt.json').read_text())
    if state['decision'] != 'PASS' or state['contract'] != 'current-source-frontend-v1':
        raise ValueError('CURRENT_SOURCE_FRONTEND_BUILD_PASS_REQUIRED')
    snapshot = output/'current-frontend-sources.zip'
    if hashlib.sha256(snapshot.read_bytes()).hexdigest() != state['source_archive_sha256']:
        raise ValueError('FRONTEND_SOURCE_ARCHIVE_IDENTITY_MISMATCH')
    with zipfile.ZipFile(snapshot) as archive:
        sources = {n: archive.read(n) for n in archive.namelist()}
    require_equal(sources, local_sources(), 'FRONTEND_CHANGED_AFTER_BUILD')
    if apk_identity() != state['apk_sha256']:
        raise ValueError('FRONTEND_BUILD_APK_IDENTITY_MISMATCH')
    return state


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--thread-booster', action='store_true',
                        help='package the freshly built Android 10+ native TLS helper')
    parser.add_argument('--native-tls', action='store_true', help='Android 10+ native ELF TLS variant')
    parser.add_argument('--full-apk', action='store_true',
                        help='include bundled localization and resource textures')
    args = parser.parse_args()
    build(args.output, thread_booster=args.thread_booster, native_tls=args.native_tls,
          full_apk=args.full_apk)
