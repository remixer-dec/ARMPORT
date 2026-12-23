#!/usr/bin/env python3
"""Prepare launcher-owned native layers from a bound translated product kit."""
import argparse
from pathlib import Path
import shlex
import tarfile
import time

from armport.machine_paths import worker_variant_dir
from armport.progress_reporting import ProgressReporter
from armport.sr_launcher_integration import configure_launcher_integration
from armport.sr_product import LEGACY_PROFILE, load_product_profile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kit', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--provider', default='libmodlauncher.so')
    parser.add_argument('--product-profile', type=Path, default=LEGACY_PROFILE,
                        help='current product profile, for its device settings (default: %(default)s)')
    parser.add_argument('--stage-worker', action='store_true', help='stage the configured kit in the existing worker scratch')
    args = parser.parse_args()
    reporter = ProgressReporter(script_name='SR launcher integration')
    reporter.report(stage='native ownership', phase='prepare', progress=0)
    try:
        result = configure_launcher_integration(args.kit, args.output, args.provider,
                                                settings=load_product_profile(args.product_profile))
        if args.stage_worker:
            from sr_mod_object_build import remote
            target=worker_variant_dir()+'/launcher-revive/launcher-provider-kit'
            pending=target+'.next'
            archive=args.output.with_suffix('.tar')
            with tarfile.open(archive,'x') as stream:stream.add(args.output,arcname='.')
            q=shlex.quote
            with archive.open('rb') as stream:
                remote('test ! -e '+q(pending)+' && mkdir '+q(pending)+' && cd '+q(pending)+' && tar -xf -',stdin=stream)
            remote('set -e\nif [ -e '+q(target)+' ]; then mv '+q(target)+' '+q(target+'.previous-'+str(time.time_ns()))+
                   '; fi\nmv '+q(pending)+' '+q(target))
    except BaseException:
        reporter.report(stage='native ownership', phase='STOP', progress=0)
        raise
    reporter.report(stage='native ownership', phase='prepared', progress=100)
    print('integration=PREPARED provider=%s translated_libraries=%d execution=NOT_RUN' %
          (result['runtime_owner'], len(result['translated_libraries'])))


if __name__ == '__main__':
    main()
