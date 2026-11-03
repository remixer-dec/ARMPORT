#!/usr/bin/env python3
"""Recover only explicitly selected rejected direct-call entries for SR-B1."""
import argparse
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.extract_recovery import DirectCallRecoveryIndex
from armport.io import read_json, read_jsonl, sha256_file, write_json, write_jsonl, write_gzip_jsonl
from armport.progress_reporting import ProgressReporter
from armport.inventory import assess_module_eligibility
from armport.module_builder import plan_module_reconstruction
from armport.ownership import build_executable_ownership


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--scan', type=Path, required=True)
    p.add_argument('--entry', type=lambda value: int(value, 0), action='append', required=True)
    p.add_argument('--mode', choices=('arm', 'thumb'), required=True)
    p.add_argument('--scope', type=Path, help='frozen structural scope to refresh within recovered code only')
    p.add_argument('--exact-pcs', type=Path, help='matching canonical exact-PC stream')
    p.add_argument('-o', '--output', type=Path, required=True)
    args = p.parse_args()
    if bool(args.scope) != bool(args.exact_pcs):
        p.error('--scope and --exact-pcs must be supplied together')
    if args.output.exists():
        raise InputError('DIRECT_CALL_RECOVERY: output namespace already exists')
    reporter = ProgressReporter(script_name='sr-source-entry-recover')
    reporter.report(stage='startup ownership repair', phase='index source calls', progress=0)
    inventory = read_json(args.scan / 'module_inventory.json')
    source = Path(inventory['input'])
    if sha256_file(source) != inventory['input_sha256']:
        raise InputError('DIRECT_CALL_RECOVERY: source identity mismatch')
    packets = list(read_jsonl(next(p for p in (args.scan/'functions.jsonl.gz', args.scan/'functions.jsonl') if p.is_file())))
    rejected = list(read_jsonl(next(p for p in (args.scan/'rejected_decode.jsonl.gz', args.scan/'rejected_decode.jsonl') if p.is_file())))
    recovered, proofs = [], []
    with source.open('rb') as handle:
        index = DirectCallRecoveryIndex(ELFFile(handle), inventory['module_id'])
        for item in packets:
            index.add_packet(item)
        for address in sorted(set(args.entry)):
            packet, proof = index.recover_one(rejected, address, args.mode)
            recovered.append(packet)
            proofs.append(proof)
            index.add_packet(packet)
    packet, proof = recovered[-1], proofs[-1]
    reporter.report(stage='startup ownership repair', phase='rebuild immutable ownership', progress=50)
    packets.extend(recovered)
    ownership = build_executable_ownership(inventory, packets, rejected, image=source.read_bytes())
    plan = plan_module_reconstruction(source, inventory, packets)
    inventory['eligibility'] = assess_module_eligibility(
        inventory, packets, rejected, plan, executable_ownership=ownership)
    scope = exact = None
    if args.scope:
        from armport.extract_recovery import refresh_recovered_scope
        scope, exact = read_json(args.scope), list(read_jsonl(args.exact_pcs))
        for ordinal, item in enumerate(recovered, len(packets)-len(recovered)):
            scope, exact = refresh_recovered_scope(scope, exact, item,
                address=item['extraction_evidence']['direct_call_recovery']['address'],
                source_identity=inventory['input_sha256'], inventory_ordinal=ordinal)
    args.output.mkdir(parents=True)
    write_jsonl(args.output / 'functions.jsonl', packets)
    write_jsonl(args.output / 'recovered-functions.jsonl', recovered)
    write_jsonl(args.output / 'rejected_decode.jsonl', rejected)
    write_json(args.output / 'module_inventory.json', inventory)
    write_json(args.output / 'module_plan.json', plan)
    write_json(args.output / 'executable-ownership.json', ownership)
    if scope is not None:
        write_json(args.output / 'coverage-scope.json', scope)
        write_gzip_jsonl(args.output / 'qualified-exact-pcs.jsonl.gz', exact)
    count = sum(len(item['instructions']) for item in recovered)
    deferred = sum(item['extraction_evidence']['coverage'].get('deferred_unreachable_size', 0) for item in recovered)
    write_json(args.output / 'recovery-summary.json', dict(
        decision='PASS', scope='explicit_direct_call_entries', exact_pcs=count,
        deferred_bytes=deferred, unchanged_functions=len(packets)-len(recovered), proofs=proofs,
        scope_pcs=None if scope is None else len(exact)))
    reporter.report(stage='startup ownership repair', phase='source entry recovered', progress=100)
    print(f'source-entry=PASS recovered={len(recovered)} exact_pcs={count} unchanged={len(packets)-len(recovered)} '
          f'callers={sum(len(p["incoming"]) for p in proofs)} deferred_bytes={deferred}')


if __name__ == '__main__':
    main()
