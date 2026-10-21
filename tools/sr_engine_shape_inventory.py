#!/usr/bin/env python3
"""Inventory frozen source shapes without translating or executing a library.

Representative owners are bounded construction inputs, never execution canary
declarations. Counts are distinct source PCs within each library; shared owners
cannot inflate them. Unknown or absent census cases remain explicit.
"""
import argparse
from collections import Counter, defaultdict
from pathlib import Path
import threading

from armport.errors import InputError
from armport.io import read_json, write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_function import EmitLibrary, load_census_instances, load_library_functions


def source_shapes(record):
    form = record['form_key']
    name = form.get('base_mnemonic', '')
    if not name.startswith('v'):
        return ()
    types = form.get('fp_datatype', [])
    registers = form.get('operand_kind_signature', [])
    classes = {operand.get('class') for operand in registers if operand.get('kind') == 'register'}
    shapes = []
    arithmetic = {'vabs', 'vneg', 'vsqrt', 'vadd', 'vsub', 'vmul', 'vnmul', 'vdiv',
                  'vmla', 'vmls', 'vnmla', 'vnmls', 'vfma', 'vfms'}
    if name in arithmetic and types in (['f32'], ['f64']) and classes <= {'s', 'd'}:
        kind = ('nonfused' if name in {'vmla', 'vmls', 'vnmla', 'vnmls'} else
                'fused' if name in {'vfma', 'vfms'} else
                'unary' if name in {'vabs', 'vneg', 'vsqrt'} else 'binary')
        shapes.append('scalar-'+types[0]+'-'+kind)
    if name in {'vcmp', 'vcmpe'}:
        shapes.append('compare-'+str(types[0] if types else 'unknown'))
    if name in {'vcvt', 'vcvtr'}:
        # fp_datatype deliberately omits integer operands. Retain conversion
        # direction, width and signedness from the complete frozen form.
        kinds = {'float': 'f', 'signed': 's', 'unsigned': 'u'}
        datatypes = form.get('width_signedness', {}).get('datatype_shape', [])
        complete = [kinds.get(item.get('kind'), 'unknown')+str(item.get('bits', ''))
                    for item in datatypes]
        shapes.append('conversion-'+'-'.join(complete or types))
    if name in {'vmrs', 'vmsr'}:
        shapes.append('environment-'+name)
    if name in {'vldr', 'vstr', 'vpush', 'vpop', 'vldmia', 'vldmdb', 'vstmia', 'vstmdb',
                'vld1', 'vst1', 'vld2', 'vst2'}:
        shapes.append('memory-'+name)
    if name not in arithmetic and not shapes:
        shapes.append('other-vector-'+name)
    return tuple(shapes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise InputError('SR_ENGINE_INVENTORY: fresh output required')
    args.output.mkdir(parents=True)
    reporter = ProgressReporter(script_name='Engine source shape inventory')
    snapshot = dict(stage='Source shape inventory', phase='Reading source shapes', progress=0)
    reporter.report(snapshot)
    stopped = threading.Event()
    def heartbeat():
        while not stopped.wait(10):
            reporter.report(dict(snapshot))
    thread = threading.Thread(target=heartbeat, daemon=True)
    thread.start()
    report = dict(decision='INVENTORY_IN_PROGRESS', qualification='NOT_RUN',
                  execution_canary=False, libraries=[])
    try:
        libraries = read_json(args.config)['libraries']
        for number, raw in enumerate(libraries):
            snapshot.update(phase='Reading source shapes', progress=100*number/len(libraries))
            reporter.report(snapshot)
            library = EmitLibrary(**{key: Path(value) if key in {
                'source', 'packets', 'census', 'executable_ownership'} else value
                for key, value in raw.items()})
            functions, _plt, _shared = load_library_functions(library)
            census = load_census_instances(library.census)
            by_key = {key: source_shapes(row) for key, row in census.items()}
            exact, owners, all_pcs = defaultdict(set), defaultdict(list), set()
            missing = set()
            for function in functions:
                seen = Counter()
                for pc in function.pcs:
                    all_pcs.add(pc.rva)
                    key = pc.isa, pc.encoding.hex(), pc.it_cond
                    if key not in by_key:
                        missing.add(pc.rva)
                    for shape in by_key.get(key, ()):
                        exact[shape].add(pc.rva)
                        seen[shape] += 1
                # Small named owners are suggestions for bounded compilation,
                # not a successful-execution filter or promotion denominator.
                if function.symbol and len(function.pcs) <= 8192:
                    for shape, count in seen.items():
                        owners[shape].append(dict(symbol=function.symbol,
                            source_pcs=len(function.pcs), shape_pcs=count))
            rows = [dict(shape=shape, exact_source_pcs=len(pcs),
                representatives=sorted(owners[shape], key=lambda row: (
                    row['source_pcs'], row['symbol']))[:3])
                for shape, pcs in sorted(exact.items())]
            report['libraries'].append(dict(library=library.name,
                exact_source_pcs=len(all_pcs), missing_census_pcs=len(missing), shapes=rows))
            print('library=%s source_pcs=%d shapes=%d missing_census=%d' % (
                library.name, len(all_pcs), len(rows), len(missing)), flush=True)
        report['decision'] = 'SOURCE_INVENTORIED_NOT_QUALIFIED'
    except Exception as error:
        report.update(decision='STOP', failure=str(error))
        raise
    finally:
        write_json(args.output/'source-shapes.json', report)
        snapshot.update(phase=report['decision'], progress=100 if report['decision'] != 'STOP' else snapshot['progress'])
        reporter.report(snapshot)
        stopped.set()
        thread.join()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
