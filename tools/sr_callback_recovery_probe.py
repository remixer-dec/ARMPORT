#!/usr/bin/env python3
"""Retain the first callback recovery rejection from frozen incomplete packets.

This read-only diagnostic publishes no packets, ownership, census or promotion.
"""
import argparse
from pathlib import Path
import time

from armport.errors import InputError
from armport.extract_elf import _load_dependencies
from armport.io import read_json, read_jsonl, sha256_file, write_json
from armport.sr_callback_recovery import CallbackRecoveryIndex
from armport.workflow_progress import WorkflowProgress


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--survey', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--watch-entry', type=lambda s:int(s,0))
    args = parser.parse_args()
    inventory = read_json(args.survey/'module_inventory.json')
    source = Path(inventory['input'])
    if args.output.exists() or sha256_file(source) != inventory['input_sha256']:
        parser.error('fresh output and unchanged original source required')
    args.output.mkdir(parents=True)
    workflow = WorkflowProgress(args.output/'progress.json', campaign='read-only callback recovery failure',
        stages=('index-frozen-source-packets','retain-first-rejection'), eta_scope='phase')
    _, _, types = _load_dependencies()
    count, watched = 0, []
    with source.open('rb') as stream:
        elf = types[0](stream)
        index = CallbackRecoveryIndex(elf, inventory['module_id'])
        with workflow.stage('index-frozen-source-packets'):
            last_report = -float('inf')
            def progress(done,total):
                nonlocal last_report
                now = time.monotonic()
                if done not in (0,total) and now-last_report < 2:
                    return
                last_report = now
                workflow.reporter.report(phase='index frozen pre-callback packets',
                    progress=100*done/total if total else 0, cpus_active=1)
            for packet in read_jsonl(args.survey/'functions.incomplete.jsonl.gz', progress_callback=progress):
                index.add_packet(packet)
                count += 1
                boundary = packet['extraction_evidence']['boundary']
                entry = int(elf.get_section(boundary['section_index'])['sh_addr']) + boundary['section_offset']
                if entry == args.watch_entry:
                    watched.append(dict(entry=entry, mode=packet['source_isa'],
                        instruction_pcs=len(packet['instructions']),
                        call_sites=len(packet['extraction_evidence'].get('direct_call_idioms',[]))))
        with workflow.stage('retain-first-rejection'):
            workflow.reporter.report(phase='reproduce first callback rejection without admission',progress=0,cpus_active=1)
            try:
                index.recover()
            except InputError as error:
                trace, failure = error.__traceback__, None
                while trace:
                    if trace.tb_frame.f_code.co_name == 'recover':
                        failure = trace.tb_frame.f_locals
                    trace = trace.tb_next
                if failure is None or 'symbol' not in failure or 'decoded' not in failure:
                    raise
                symbol, decoded = failure['symbol'], failure['decoded']
                veneers = [dict(veneer=v,target=t) for v,t in failure['veneers'].items()
                           if symbol.address in (v,t)]
                result = dict(decision='REPRODUCED', reason=str(error), packet_records=count,
                    entry=symbol.address, size=symbol.size, boundary=symbol.boundary_source,
                    seed_sources=list(symbol.seed_sources), mode='thumb' if symbol.thumb else 'arm',
                    error=decoded.error, regions=decoded.evidence.get('regions',[]),
                    incoming_veneers=veneers, watched_entries=watched,
                    source_admission='STOP', emission='NOT_RUN', execution='NOT_RUN',
                    exact_pc_execution_promotion='UNMEASURED', result_cache_reads=0,result_cache_hits=0)
                write_json(args.output/'first-failure.json', result)
                si = elf.get_section(symbol.section_index)
                offset = symbol.address-int(si['sh_addr'])
                (args.output/'original-source.bin').write_bytes(si.data()[offset:offset+symbol.size])
                lines = [f'{e.address:#010x} {e.instruction.mnemonic} {e.instruction.op_str}'
                         for e in decoded.entries if e.instruction is not None]
                (args.output/'source-context.txt').write_text('\n'.join(lines)+'\n')
                print(f'callback_recovery=REPRODUCED entry={symbol.address:#x} size={symbol.size} '
                      f'packets={count} incoming_veneers={len(veneers)} reason={decoded.error}',flush=True)
            else:
                raise RuntimeError('frozen source rejection did not reproduce')


if __name__ == '__main__':
    main()
