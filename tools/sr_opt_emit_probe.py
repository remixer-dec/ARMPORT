#!/usr/bin/env python3
"""Emit one library from a construction config for static optimization census.

The output is a measurement artifact only: it skips the A9 F-tier binding
and the determinism gate, and it is never qualification or release input.
Use `tools/sr_opt_census.py OUTPUT/LIBRARY` on the result.
"""
import argparse
import sys
from pathlib import Path

from armport.errors import InputError
from armport.io import read_json, write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_emission_options import EmissionOptions
from armport.sr_function import emit_library
from armport.sr_program import EmitLibrary

_PATH_KEYS = {'source', 'packets', 'census', 'executable_ownership'}


def _library(row):
    return EmitLibrary(**{key: Path(value) if key in _PATH_KEYS else value
                          for key, value in row.items()})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--library', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--workers', type=int)
    args = parser.parse_args()
    config = read_json(args.config)
    if (args.output / args.library).exists():
        raise InputError('SR_OPT_PROBE: fresh output required')
    rows = {row['name']: row for row in config['libraries']}
    library = _library(rows[args.library])
    lowering = config.get('engine_lowering')
    options = EmissionOptions.for_qualification(config, library.name, engine_lowering=lowering,
                                                new_emission=True)
    contracts = None
    if config.get('engine_intrinsics'):
        from armport.sr_engine_intrinsics import load_intrinsic_contracts
        contracts = load_intrinsic_contracts(
            Path(config['engine_intrinsics']),
            {name: _library(row) for name, row in rows.items()}).get(library.name)
    baseline = config.get('runtime_baseline_emission') or config.get('baseline_emission')
    reporter = ProgressReporter(script_name='sr-opt-emit-probe')
    workers = args.workers or config.get('emission_workers', 4)
    summary = emit_library(
        library, args.output, workers=args.workers or config['workers'], options=options,
        emission_workers=workers, engine_intrinsic_contracts=contracts,
        runtime_baseline_dir=Path(baseline) / library.name if baseline else None,
        progress_callback=lambda payload: reporter.report(
            {**payload, 'phase': 'probe ' + library.name + ': ' + str(payload.get('phase', ''))}))
    write_json(args.output / library.name / 'probe-binding.json',
               dict(purpose='static-census-only', qualification='NOT_ADMISSIBLE'))
    print('opt_probe=%s library=%s functions=%d' % (summary['decision'], library.name,
                                                    summary['functions']), flush=True)
    return 0 if summary['decision'] == 'PASS' else 1


if __name__ == '__main__':
    sys.exit(main())
