#!/usr/bin/env python3
"""Recover only explicitly selected rejected direct-call entries for SR-B1."""
import argparse
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.extract_recovery import recover_rejected_direct_call_entry
from armport.io import read_json, read_jsonl, sha256_file, write_json, write_jsonl, write_gzip_jsonl
from armport.inventory import assess_module_eligibility
from armport.module_builder import plan_module_reconstruction
from armport.ownership import build_executable_ownership


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--scan', type=Path, required=True)
    p.add_argument('--entry', type=lambda value: int(value, 0), required=True)
    p.add_argument('--mode', choices=('arm', 'thumb'), required=True)
    p.add_argument('--scope', type=Path, help='frozen structural scope to refresh within recovered code only')
    p.add_argument('--exact-pcs', type=Path, help='matching canonical exact-PC stream')
    p.add_argument('-o', '--output', type=Path, required=True)
    args = p.parse_args()
    if bool(args.scope) != bool(args.exact_pcs):
        p.error('--scope and --exact-pcs must be supplied together')
    if args.output.exists():
        raise InputError('DIRECT_CALL_RECOVERY: output namespace already exists')
    inventory = read_json(args.scan / 'module_inventory.json')
    source = Path(inventory['input'])
    if sha256_file(source) != inventory['input_sha256']:
        raise InputError('DIRECT_CALL_RECOVERY: source identity mismatch')
    packets = list(read_jsonl(args.scan / 'functions.jsonl'))
    rejected = list(read_jsonl(args.scan / 'rejected_decode.jsonl'))
    with source.open('rb') as handle:
        packet, proof = recover_rejected_direct_call_entry(
            ELFFile(handle), module_id=inventory['module_id'], packets=packets,
            rejected=rejected, address=args.entry, mode=args.mode)
    packets.append(packet)
    ownership = build_executable_ownership(inventory, packets, rejected, image=source.read_bytes())
    plan = plan_module_reconstruction(source, inventory, packets)
    inventory['eligibility'] = assess_module_eligibility(
        inventory, packets, rejected, plan, executable_ownership=ownership)
    scope = exact = None
    if args.scope:
        from armport.extract_recovery import refresh_recovered_scope
        scope, exact = refresh_recovered_scope(
            read_json(args.scope), list(read_jsonl(args.exact_pcs)), packet,
            address=args.entry, source_identity=inventory['input_sha256'],
            inventory_ordinal=len(packets)-1)
    args.output.mkdir(parents=True)
    write_jsonl(args.output / 'functions.jsonl', packets)
    write_jsonl(args.output / 'recovered-functions.jsonl', [packet])
    write_jsonl(args.output / 'rejected_decode.jsonl', rejected)
    write_json(args.output / 'module_inventory.json', inventory)
    write_json(args.output / 'module_plan.json', plan)
    write_json(args.output / 'executable-ownership.json', ownership)
    if scope is not None:
        write_json(args.output / 'coverage-scope.json', scope)
        write_gzip_jsonl(args.output / 'qualified-exact-pcs.jsonl.gz', exact)
    count = len(packet['instructions'])
    deferred = packet['extraction_evidence']['coverage'].get('deferred_unreachable_size', 0)
    write_json(args.output / 'recovery-summary.json', dict(
        decision='PASS', scope='explicit_single_direct_call_entry', exact_pcs=count,
        deferred_bytes=deferred, unchanged_functions=len(packets)-1, proof=proof,
        scope_pcs=None if scope is None else len(exact)))
    print(f'source-entry=PASS recovered=1 exact_pcs={count} unchanged={len(packets)-1} '
          f'callers={len(proof["incoming"])} deferred_bytes={deferred}')


if __name__ == '__main__':
    main()
