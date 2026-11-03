#!/usr/bin/env python3
"""Link the translated libraries against the staged launcher provider kit.

The kit must already be staged at the stable worker path by
``sr_launcher_integrate.py --stage-worker``; it is linked on the remote NDK
builder against the published ``libmodlauncher.so``. Only the linked libraries
are fetched back, then audited for runtime ownership and translated-text bounds.
The remote output directory is fresh per run and never reused.
"""
import argparse
import io
import json
from pathlib import Path
import shlex
import tarfile

from elftools.elf.elffile import ELFFile

from armport.progress_reporting import ProgressReporter
from armport.sr_launcher_integration import audit_launcher_libraries
from armport.sr_module import _audit_translated_text_bounds
from armport.sr_product import safe_library_name
from sr_mod_object_build import REMOTE, RemoteBuildError, remote

REMOTE_KIT = REMOTE + '/launcher-revive/launcher-provider-kit'
PROVIDER = '/workspace/android-mod-starter-inputs/jniLibs/libmodlauncher.so'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kit', type=Path, required=True, help='local configured launcher kit')
    parser.add_argument('--output', type=Path, required=True, help='fresh local linked-library directory')
    parser.add_argument('--remote-output',
                        help='fresh remote link directory name under launcher-revive/ '
                             '(default: candidate-<run directory name>)')
    parser.add_argument('--provider', default=PROVIDER, help='published runtime provider on the builder')
    args = parser.parse_args()
    args.remote_output = args.remote_output or 'candidate-' + args.output.resolve().parent.name
    if Path(args.remote_output).name != args.remote_output:
        parser.error('--remote-output must be one directory name')
    if args.output.exists():
        parser.error('--output must name a fresh directory')
    declaration = json.loads((args.kit/'launcher-integration.json').read_text())
    reporter = ProgressReporter(script_name='SR launcher candidate link')
    reporter.report(stage='candidate native link', phase='remote NDK link', progress=0)
    target = REMOTE + '/launcher-revive/' + args.remote_output
    q = shlex.quote
    try:
        # The staged kit is this run's kit: compare its declaration first.
        staged = remote('cat ' + q(REMOTE_KIT + '/launcher-integration.json')).stdout
        if json.loads(staged) != declaration:
            raise SystemExit('staged launcher kit is not this run\'s kit; rerun sr_launcher_integrate.py --stage-worker')
        remote('test ! -e ' + q(target))
        result = remote(shlex.join(['env', 'SR_NATIVE_PROVIDER=' + args.provider, 'bash',
                                    REMOTE_KIT + '/build-android.sh', REMOTE_KIT,
                                    '/workspace/android-ndk-r23', target]))
    except RemoteBuildError as error:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        (args.output.parent/'candidate-link-failure.log').write_text(error.stderr)
        reporter.report(stage='candidate native link', phase='STOP', progress=0)
        raise
    (args.output.parent/'candidate-link.log').write_bytes(result.stdout + result.stderr)
    reporter.report(stage='candidate native link', phase='fetch and audit libraries', progress=80)
    args.output.mkdir(parents=True)
    archive = remote('tar -C ' + q(target + '/libraries') + ' -cf - .').stdout
    with tarfile.open(fileobj=io.BytesIO(archive)) as stream:
        stream.extractall(args.output, filter='data')
    audit_launcher_libraries(args.output, declaration)
    for name in declaration['translated_libraries']:
        with (args.output/name).open('rb') as stream:
            _audit_translated_text_bounds(
                ELFFile(stream), args.kit/'libraries'/safe_library_name(name)/'translated.o',
                next(row['tag'] for row in declaration['libraries'] if row['name'] == name))
    reporter.report(stage='candidate native link', phase='complete', progress=100)
    print('candidate_native_link=PASS libraries=%d remote=%s' % (
        len(list(args.output.glob('*.so'))), target), flush=True)


if __name__ == '__main__':
    main()
