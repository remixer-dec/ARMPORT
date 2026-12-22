#!/usr/bin/env python3
"""Bounded real-owner construction measurements, never qualification evidence.

Retain assemblies and objects so successive implementation families can be
compared against both the qualified emission and an earlier diagnostic run.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from elftools.elf.elffile import ELFFile

from armport.io import read_json
from armport.progress_reporting import ProgressReporter
from armport.workflow_progress import WorkflowProgress
from armport.sr_contract import get_sr_contract
from armport.sr_fp_liveness import library_status_proof
from armport.sr_verify_region_cfg import regional_branch_bindings
from armport.sr_verify_struct import _expected_product_control_lines
from armport.sr_assembly import _attach_host_ranges
from armport.sr_emitter import FunctionEmitter
from armport.sr_function import product_registry
from armport.sr_program import (
    EmitLibrary,
    _Resolver,
    attach_landing_pads,
    load_census_instances,
    load_library_functions,
)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.sr_optimization_delivery_report import OWNERS, object_counts

ROOT = Path(__file__).resolve().parents[1]


def breakdown(path, records=None):
    """Count only ELF instruction intervals, excluding literal data and cold code."""
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        code = elf.get_section_by_name('.text').data()
        symbols = list(elf.get_section_by_name('.symtab').iter_symbols())
        mappings = sorted((s['st_value'], s.name.startswith('$x')) for s in symbols
            if s['st_shndx'] == elf.get_section_index('.text') and s.name.startswith(('$x', '$d')))
        labels = {s.name: int(s['st_value']) for s in symbols}
        table = elf.get_section_by_name('.sr_map').data()
    import struct
    spans = []
    for offset in range(0, len(table), 20):
        guest, _, _, _, low, high = struct.unpack_from('<IBBHII', table, offset)
        cold = labels.get(f'sr_region_cold_{guest-0x10000000:08x}')
        if cold is not None and low <= cold < high:
            high = cold
        spans.append((low, high))
    spans.sort()
    counts, at, active, owner = Counter(), 0, False, 0
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    for offset in range(0, len(code), 4):
        while at < len(mappings) and mappings[at][0] <= offset:
            active = mappings[at][1]
            at += 1
        while owner < len(spans) and offset >= spans[owner][1]:
            owner += 1
        if not active or owner == len(spans) or offset < spans[owner][0]:
            continue
        insns = list(decoder.disasm(code[offset:offset+4], offset))
        if len(insns) != 1:
            raise ValueError('undecoded host instruction')
        insn = insns[0]
        op, operands = insn.mnemonic, insn.op_str
        counts['instructions'] += 1
        if op in {'mrs', 'msr'}:
            for register in ('fpsr', 'fpcr', 'nzcv'):
                if register in operands:
                    counts[op+'_'+register] += 1
        if op in {'mov', 'ins', 'umov', 'dup'} and ('.s[' in operands or '.d[' in operands):
            counts['lane_moves'] += 1
        if op in {'movz', 'movn', 'movk'} or (op == 'mov' and '#' in operands):
            counts['constants'] += 1
        if op in {'ldr', 'str', 'ldur', 'stur', 'ldp', 'stp', 'ld1', 'st1', 'ld1r'}:
            counts['memory'] += 1
        if op in {'add', 'sub'} and 'x28' in operands:
            counts['window_addresses'] += 1
    return dict(sorted(counts.items()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True, type=Path)
    parser.add_argument('--baseline-emission', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    config = read_json(args.config)
    if (config.get('engine_lowering') != 'region-v2'
            or config.get('fp_status_liveness') != 'auto' or config.get('vfp_alignment') != 'host'):
        raise ValueError('explicit performance profile required')
    args.output.mkdir(parents=True, exist_ok=False)
    snapshot = args.output/'source'
    snapshot.mkdir()
    for path in sorted((ROOT/'src/armport').glob('sr_*.py')):
        shutil.copyfile(path, snapshot/path.name)
    # Lazy imports during construction must use the same captured sources even
    # when the next implementation family is edited while this run is active.
    import armport
    armport.__path__.insert(0, str(snapshot.resolve()))
    raw = next(r for r in config['libraries'] if r['name'] == 'libMBExpMobile.so')
    library = EmitLibrary(**{k: Path(v) if k in {'source', 'packets', 'census', 'executable_ownership'}
                             else v for k, v in raw.items()})
    reporter = ProgressReporter(script_name='SR optimization implementation')
    stages = ('Source inventory', 'FP reader proof', 'Emitter indexes',
              *(f'Measure {label}' for label, _ in OWNERS), 'Write report')
    weights = (2, 2, 3, *([10] * len(OWNERS)), 1)
    workflow = WorkflowProgress(args.output/'progress-context.json',
        campaign='SR optimization implementation', stages=stages,
        weights=weights, aggregate_progress=True, reporter=reporter)

    def report(phase, progress, *, completed=None, total=None):
        values = dict(stage='Real-function measurements', phase=phase,
                      progress=max(0.0, min(100.0, float(progress))))
        if completed is not None:
            values.update(items_completed=completed, items_total=total)
        reporter.report(values)

    started = time.monotonic()
    with workflow.stage(stages[0]):
        report('Loading ARM32 function inventory', 0, completed=0, total=1)
        functions, plt, shared = load_library_functions(library)
        selected = {f.symbol: f for f in functions if f.symbol in {s for _, s in OWNERS}}
        if len(selected) != len(OWNERS) or sum(len(f.pcs) for f in selected.values()) > 8192:
            raise ValueError('predeclared source-owner bound differs')
        report('ARM32 function inventory ready', 100, completed=1, total=1)

    with workflow.stage(stages[1]):
        report('Proving FP reader boundaries', 0)
        proof = library_status_proof(functions, library.source, library.image_base,
            progress_callback=lambda done, total: report(
                'Proving FP reader boundaries', 100.0 * done / max(1, total),
                completed=done, total=total))
        if proof['decision'] != 'PROVED':
            raise ValueError('source-reader proof failed')
        report('FP reader boundaries proved', 100)

    with workflow.stage(stages[2]):
        report('Attach source landing pads', 0)
        attach_landing_pads(library, functions)
        report('Attach source landing pads', 25)
        resolver = _Resolver(library, functions, plt, shared)
        report('Build source and PLT indexes', 25)
        resolver.build()
        report('Load instruction census', 45)
        census = load_census_instances(library.census)
        registry, contract = product_registry(), get_sr_contract()
        total_discovery_pcs = sum(len(owner.pcs) for owner in selected.values())
        discovered = 0
        report('Discover owner control transfers', 45)
        for owner_index, owner in enumerate(selected.values()):
            emitter = FunctionEmitter(resolver, owner, census, registry, contract)
            owner_pcs = len(owner.pcs)
            emitter.discover(progress_callback=lambda done, total, offset=discovered:
                report('Discover owner control transfers',
                    45 + 55 * (offset + done) / max(1, total_discovery_pcs),
                    completed=offset + done, total=total_discovery_pcs))
            discovered += owner_pcs
            report('Discover owner control transfers',
                45 + 55 * discovered / max(1, total_discovery_pcs),
                completed=discovered, total=total_discovery_pcs)
    rows = []
    for index, (label, symbol) in enumerate(OWNERS):
        with workflow.stage(stages[index + 3]):
            emitter = FunctionEmitter(resolver, selected[symbol], census, registry, contract,
                range_optimizer_version='v2', engine_lowering_version='region-v2',
                fp_status_liveness=True, vfp_alignment='host')
            report(f'{label}: translate instruction bodies', 0, completed=0,
                   total=len(selected[symbol].pcs))
            emitted = emitter.emit(progress_callback=lambda done, total, name=label:
                report(f'{name}: translate instruction bodies',
                    5 + 60 * done / max(1, total), completed=done, total=total))
            report(f'{label}: lowering and assembly text ready', 68,
                   completed=len(emitted.records), total=len(selected[symbol].pcs))
            assembly = args.output/(emitted.symbol+'.s')
            assembly.write_text(emitted.text)
            obj = assembly.with_suffix('.o')
            report(f'{label}: assemble measured owner', 70)
            subprocess.run(['aarch64-linux-gnu-as', '-o', str(obj), str(assembly)],
                           check=True, capture_output=True)
            report(f'{label}: compare retained baseline', 82)
            for record in emitted.records:
                record['symbol'] = emitted.symbol
            _attach_host_ranges(args.output, emitted.records)
            # Instruction counts are meaningful only for completely bound
            # control-flow layouts. This is a construction check, not replay
            # evidence or an exact-PC promotion decision.
            product_entries = {f'sr_f_{resolver.guest(rva):08x}' for rva in resolver.entries}
            product_entries.update(f'sr_f_{resolver.guest(rva):08x}'
                for rvas in resolver.extra_entries.values() for rva in rvas)
            product_entries.update(f'sr_fc_{resolver.guest(rva):08x}'
                for rvas in resolver.continuations.values() for rva in rvas)
            expected = {record['rva']:_expected_product_control_lines(
                selected[symbol],record,product_entries) for record in emitted.records
                if record.get('transfer') == 'local'
                and record.get('engine_region',{}).get('control_flow') is True}
            bound = regional_branch_bindings(selected[symbol],emitted.records,
                                             emitted.text,expected,product_entries)
            if bound != expected.keys():
                raise ValueError(f'{label}: regional control binding failed '
                                 f'({len(bound)}/{len(expected)} PCs)')
            baseline = args.baseline_emission/'functions'
            if not baseline.is_dir():
                baseline = args.baseline_emission  # A retained bounded-family run.
            frozen = baseline/obj.name
            before = args.output/('before_'+obj.name)
            subprocess.run(['aarch64-linux-gnu-as', '-o', str(before), str(frozen.with_suffix('.s'))],
                           check=True, capture_output=True)
            with before.open('rb') as a, frozen.open('rb') as b:
                if ELFFile(a).get_section_by_name('.text').data() != ELFFile(b).get_section_by_name('.text').data():
                    raise ValueError('baseline assembly differs from its frozen object')
            report(f'{label}: count instructions and effects', 88)
            old, new = object_counts(before), object_counts(obj)
            old['breakdown'], new['breakdown'] = breakdown(before), breakdown(obj)
            new['region_pcs'] = sum('engine_region' in r for r in emitted.records)
            new['observer_pcs'] = sum(r.get('fp_status_liveness') == 'fp-status-observation' for r in emitted.records)
            reasons = Counter()
            for record in emitted.records:
                if 'engine_region' not in record:
                    instruction = emitter.engine_decoded.get(record['rva'])
                    reasons[(instruction.mnemonic if instruction else record.get('transfer', 'unknown'))] += 1
            row = dict(label=label, symbol=symbol, before=old, after=new,
                counts=emitted.engine_counts, records=emitted.records,
                cfg_branch_bindings=len(bound),
                unregionalized=dict(reasons.most_common(16)))
            rows.append(row)
            print('owner=%s pcs=%d regional=%d hot=%d->%d cold=%d->%d fpsr=%d->%d nzcv=%d->%d lanes=%d->%d' % (
                label, new['pcs'], new['region_pcs'], old['hot'], new['hot'], old['cold'], new['cold'],
                old['breakdown'].get('mrs_fpsr', 0), new['breakdown'].get('mrs_fpsr', 0),
                old['breakdown'].get('mrs_nzcv', 0), new['breakdown'].get('mrs_nzcv', 0),
                old['breakdown'].get('lane_moves', 0), new['breakdown'].get('lane_moves', 0)), flush=True)
            report(f'{label}: measurement complete', 100,
                   completed=len(emitted.records), total=len(selected[symbol].pcs))
    with workflow.stage(stages[-1]):
        report('Write diagnostic measurements', 0)
        (args.output/'report.json').write_text(json.dumps(dict(schema='sr_optimization_diagnostic_v1',
            qualification=False, elapsed_seconds=time.monotonic()-started, owners=rows), indent=2)+'\n')
        report('Diagnostic measurements written', 100)


if __name__ == '__main__':
    main()
