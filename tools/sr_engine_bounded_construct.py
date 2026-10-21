#!/usr/bin/env python3
"""Construct at most sixteen named owners; never emit a complete library.

This is an applicability/cost diagnostic, not a semantic qualification gate.
The source owner names select audit inputs, never translation rules.
"""
import argparse
from collections import Counter
from pathlib import Path
import hashlib
import subprocess
import threading
from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.io import read_json, write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_contract import get_sr_contract
from armport.sr_function import (EmitLibrary, _FunctionEmitter, _Resolver,
    load_census_instances, load_library_functions, product_registry)
from armport.sr_range_optimizer import count_instructions
from armport.sr_engine_ir import common_path_savings


def implementation_identity():
    """One identity for the construction's tooling boundary, not per-step hashes."""
    root = Path(__file__).resolve().parents[1]
    paths = sorted((root/'src/armport').glob('*.py'))+[Path(__file__).resolve()]
    identity = hashlib.sha256()
    for path in paths:
        name, data = str(path.relative_to(root)).encode(), path.read_bytes()
        identity.update(len(name).to_bytes(8, 'little'))
        identity.update(name)
        identity.update(len(data).to_bytes(8, 'little'))
        identity.update(data)
    return identity.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--library', required=True)
    parser.add_argument('--symbol', action='append', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--assembler', default='aarch64-linux-gnu-as')
    parser.add_argument('--engine-lowering', choices=('instruction-v1', 'instruction-v2', 'region-v2', 'v1'), default='v1')
    parser.add_argument('--fp-status-liveness', choices=('eager', 'auto'), default='eager')
    parser.add_argument('--vfp-alignment', choices=('strict', 'host'), default='strict')
    args = parser.parse_args()
    if not 1 <= len(set(args.symbol)) <= 16 or len(set(args.symbol)) != len(args.symbol):
        raise InputError('SR_ENGINE_BOUNDED: require 1..16 distinct explicit symbols')
    if args.output.exists():
        raise InputError('SR_ENGINE_BOUNDED: fresh output namespace required')
    args.output.mkdir(parents=True)
    reporter = ProgressReporter(script_name='Engine bounded construction')
    snapshot = dict(stage='Bounded source construction', phase='Loading source indexes', progress=0)
    reporter.report(snapshot)
    stopped = threading.Event()
    def heartbeat():
        while not stopped.wait(10):
            reporter.report(dict(snapshot))
    thread = threading.Thread(target=heartbeat, daemon=True)
    thread.start()
    source_identity = implementation_identity()
    report = dict(decision='CONSTRUCTING', semantic_qualification='NOT_RUN', owners=[],
                  implementation_sha256=source_identity, engine_lowering=args.engine_lowering)
    try:
        config = read_json(args.config)
        raw = next(row for row in config['libraries'] if row['name'] == args.library)
        library = EmitLibrary(**{key: Path(value) if key in {
            'source', 'packets', 'census', 'executable_ownership'} else value for key, value in raw.items()})
        functions, plt, shared = load_library_functions(library)
        selected = [function for function in functions if function.symbol in args.symbol]
        if ({function.symbol for function in selected} != set(args.symbol)
                or len(selected) != len(args.symbol)
                or sum(len(function.pcs) for function in selected) > 8192):
            raise InputError('SR_ENGINE_BOUNDED: owner set differs or exceeds 8192 source PCs')
        census = load_census_instances(library.census)
        resolver = _Resolver(library, functions, plt, shared)
        resolver.build()
        from armport.sr_fp_liveness import library_status_proof
        proof = library_status_proof(functions, library.source, library.image_base) if args.fp_status_liveness == 'auto' else None
        report['fp_status_liveness'] = proof
        registry, contract = product_registry(), get_sr_contract()
        for function in selected:
            _FunctionEmitter(resolver, function, census, registry, contract).discover()
        for index, function in enumerate(selected):
            snapshot.update(phase='Constructing '+function.symbol, progress=100*index/len(selected))
            original = _FunctionEmitter(resolver, function, census, registry, contract,
                range_optimizer_version='v2').emit()
            legacy = _FunctionEmitter(resolver, function, census, registry, contract,
                range_optimizer_version='v2', fp_status_batching=True).emit()
            candidate = _FunctionEmitter(resolver, function, census, registry, contract,
                range_optimizer_version='v2', engine_lowering_version=args.engine_lowering,
                fp_status_liveness=proof is not None and proof['decision'] == 'PROVED',
                vfp_alignment=args.vfp_alignment).emit()
            original_assembly = args.output/(candidate.symbol+'.original.s')
            original_assembly.write_text(original.text)
            assembly = args.output/(candidate.symbol+'.s')
            assembly.write_text(candidate.text)
            text_bytes = []
            for source in (original_assembly, assembly):
                with source.with_suffix('.log').open('w') as log:
                    result = subprocess.run([args.assembler, '-o', str(source.with_suffix('.o')), str(source)],
                        stdout=log, stderr=subprocess.STDOUT, check=False)
                if result.returncode:
                    raise InputError('SR_ENGINE_BOUNDED: assembly failed; original log preserved')
                with source.with_suffix('.o').open('rb') as handle:
                    text_bytes.append(ELFFile(handle).get_section_by_name('.text')['sh_size'])
            counts = candidate.engine_counts
            legacy_deferred = [row['fp_status_batch'] for row in legacy.records if 'fp_status_batch' in row]
            legacy_saved = 7*len(legacy_deferred)-3*sum(row['first'] for row in legacy_deferred)
            saved = common_path_savings(counts)
            row = dict(symbol=function.symbol, source_pcs=len(function.pcs),
                original_text_bytes=text_bytes[0], candidate_text_bytes=text_bytes[1],
                original_static_instructions=count_instructions(tuple(original.text.splitlines())),
                legacy_common_path_saved=legacy_saved, candidate_common_path_saved=saved,
                additional_saved_vs_legacy=saved-legacy_saved,
                rules=dict(Counter(rule for pc in candidate.records
                                   for rule in pc.get('engine_lowering', {}).get('rules', []))), counts=counts)
            report['owners'].append(row)
            strategy = 'source-ordered' if counts.get('promoted_regions') else 'legacy' if counts.get('legacy_status_guarded_runs') else 'dag'
            print('owner=%s source_pcs=%d candidate_saved=%d text_bytes=%d->%d mode=%s' % (
                function.symbol, len(function.pcs), saved, *text_bytes, args.engine_lowering), flush=True)
        if implementation_identity() != source_identity:
            raise InputError('SR_ENGINE_BOUNDED: tooling changed during construction; preserve and rerun')
        report['decision'] = 'CONSTRUCTED_NOT_QUALIFIED'
    except Exception as error:
        report.update(decision='STOP', failure=str(error))
        raise
    finally:
        write_json(args.output/'bounded-construction.json', report)
        snapshot.update(phase=report['decision'], progress=100 if report['decision'] != 'STOP' else snapshot['progress'])
        reporter.report(snapshot)
        stopped.set()
        thread.join()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
