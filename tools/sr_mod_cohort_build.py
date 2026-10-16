#!/usr/bin/env python3
"""Construct a predeclared native-mod source cohort; stop at its first failure.

Object construction is not game readiness. Dependency and patch exclusions
belong to the frozen plan, and never come from successful construction results.
"""
import argparse
import contextlib
import json
import hashlib
import tarfile
from pathlib import Path

from armport.progress_reporting import ProgressReporter
if __package__:
    from .sr_mod_object_build import build
else:
    from sr_mod_object_build import build


def construct(plan_path, output, *, resume=False):
    plan = json.loads(plan_path.read_text())
    sources = plan['builtin_sources']
    if not sources or len(set(sources)) != len(sources):
        raise ValueError('UNIQUE_PREDECLARED_SOURCE_COHORT_REQUIRED')
    required = {row['source'] for row in plan['registrations'] if row['status'] == 'REQUIRED'}
    if set(sources) != required:
        raise ValueError('COMPLETE_PREDECLARED_SOURCE_COHORT_REQUIRED')
    output.mkdir(exist_ok=resume)
    if resume:
        if json.loads((output/'plan.json').read_text()) != plan:
            raise ValueError('PREDECLARED_COHORT_CHANGED')
    else:
        (output/'plan.json').write_text(json.dumps(plan, indent=2)+'\n')
    prior_folders = (json.loads((output/'construction-report.json').read_text()).get('artifact_folders', {})
                     if resume else {})
    report = dict(decision='STOP', constructed=[], total_sources=len(sources),
                  required_mods=plan['required_mods'], game_verified=0,
                  exact_pc_promotion=0, game_execution='NOT_RUN', artifact_folders={})
    reporter = ProgressReporter(script_name='M1P / SR-M1 existing mod construction')
    try:
        for source in sources:
            unit = Path(source).stem
            folder = output/prior_folders.get(source, unit)
            if resume and source not in prior_folders:
                # Older reports did not record repaired attempt directories.
                # Recover a complete admitted artifact, never partial output.
                candidates = [folder, *sorted(output.glob(unit+'.retry*'))]
                for candidate in candidates:
                    record = candidate/'object-build-report.json'
                    if record.is_file() and json.loads(record.read_text())['decision'] == 'PASS':
                        folder = candidate
            if resume and folder.exists():
                record = folder/'object-build-report.json'
                previous = json.loads(record.read_text()) if record.is_file() else {'decision': 'STOP'}
                if previous['decision'] == 'PASS':
                    artifact = folder/previous['artifact']
                    if hashlib.sha256(artifact.read_bytes()).hexdigest() != previous['artifact_sha256']:
                        raise ValueError('ADMITTED_OBJECT_ARTIFACT_CHANGED '+unit)
                    with tarfile.open(artifact) as archive:
                        if archive.extractfile('compatible.o').read() != (folder/'compatible.o').read_bytes():
                            raise ValueError('ADMITTED_OBJECT_BYTES_CHANGED '+unit)
                    report['constructed'].append(source)
                    report['artifact_folders'][source] = folder.name
                    continue
                attempt = 1
                while (output/(unit+'.retry'+str(attempt))).exists():
                    attempt += 1
                folder = output/(unit+'.retry'+str(attempt))
            reporter.report(phase=unit+' construction; game readiness 0/'+str(plan['required_mods']),
                            done=len(report['constructed']), total=len(sources),
                            progress=100*len(report['constructed'])/len(sources))
            with (output/(folder.name+'.log')).open('x') as log:
                with contextlib.redirect_stdout(log):
                    build(folder, source)
            report['constructed'].append(source)
            report['artifact_folders'][source] = folder.name
            print('compatible source %d/%d PASS %s; game verified 0/%d' %
                  (len(report['constructed']), len(sources), unit, plan['required_mods']), flush=True)
        report['decision'] = 'PASS'
    except Exception as error:
        report.update(failed_source=source, reason=str(error)[:1200])
        reporter.report(phase='STOP '+unit+' construction', progress=0)
        print('mod construction STOP '+unit+' '+str(error)[:250], flush=True)
        raise
    finally:
        (output/'construction-report.json').write_text(json.dumps(report, indent=2)+'\n')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--resume', action='store_true', help='validate and reuse admitted artifacts; preserve rejected attempts')
    args = parser.parse_args()
    construct(args.plan.resolve(), args.output.resolve(), resume=args.resume)
