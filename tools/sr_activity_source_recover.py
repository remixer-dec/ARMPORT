#!/usr/bin/env python3
"""Recover source-proved activity entries and refresh their full frozen scope."""
from __future__ import annotations

import argparse
from pathlib import Path
from elftools.elf.elffile import ELFFile
from armport.errors import InputError
from armport.extract_recovery import refresh_recovered_scope
from armport.inventory import assess_module_eligibility
from armport.io import read_json, read_jsonl, sha256_file, write_json, write_jsonl, write_gzip_jsonl
from armport.module_builder import plan_module_reconstruction
from armport.ownership import build_executable_ownership
from armport.sr_activity_entries import recover_activity_entries


def packet_keys(elf, packets):
    sections = {index: int(section['sh_addr']) for index, section in enumerate(elf.iter_sections())}
    keys = set()
    for packet in packets:
        boundary = packet['extraction_evidence']['boundary']
        start = sections[boundary['section_index']] + boundary['section_offset']
        mode = 'thumb' if packet['source_isa'].startswith('thumb') else 'arm'
        keys.update((start + row['offset'], mode, row['size']) for row in packet['instructions'])
    return keys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scan', type=Path, required=True)
    parser.add_argument('--scope', type=Path, required=True)
    parser.add_argument('--exact-pcs', type=Path, required=True)
    parser.add_argument('--expected-packets', type=Path, required=True)
    parser.add_argument('-o', '--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise InputError('SR_ACTIVITY_ENTRY: output namespace exists')
    inventory = read_json(args.scan / 'module_inventory.json')
    source = Path(inventory['input'])
    source_identity = sha256_file(source)
    if source_identity != inventory['input_sha256']:
        raise InputError('SR_ACTIVITY_ENTRY: source identity differs')
    packets = list(read_jsonl(args.scan / 'functions.jsonl'))
    rejected = list(read_jsonl(args.scan / 'rejected_decode.jsonl'))
    expected = list(read_jsonl(args.expected_packets))
    with source.open('rb') as handle:
        elf = ELFFile(handle)
        recovered, stores = recover_activity_entries(elf, module_id=inventory['module_id'], packets=packets)
        if packet_keys(elf, packets + recovered) != packet_keys(elf, expected):
            raise InputError('SR_ACTIVITY_ENTRY: recovered cohort differs from frozen E4 source PCs')
    scope = read_json(args.scope)
    exact = list(read_jsonl(args.exact_pcs))
    for ordinal, packet in enumerate(recovered, start=len(packets)):
        proof = packet['extraction_evidence']['activity_callback_recovery']
        scope, exact = refresh_recovered_scope(scope, exact, packet,
            address=proof['address'], source_identity=source_identity, inventory_ordinal=ordinal)
    combined = packets + recovered
    ownership = build_executable_ownership(inventory, combined, rejected, image=source.read_bytes())
    plan = plan_module_reconstruction(source, inventory, combined)
    inventory['eligibility'] = assess_module_eligibility(inventory, combined, rejected, plan, executable_ownership=ownership)
    args.output.mkdir(parents=True)
    for name, value in [('functions.jsonl', combined), ('recovered-functions.jsonl', recovered), ('rejected_decode.jsonl', rejected)]:
        write_jsonl(args.output / name, value)
    for name, value in [('module_inventory.json', inventory), ('module_plan.json', plan), ('executable-ownership.json', ownership),
                        ('coverage-scope.json', scope), ('callback-stores.json', {'stores': stores})]:
        write_json(args.output / name, value)
    write_gzip_jsonl(args.output / 'qualified-exact-pcs.jsonl.gz', exact)
    report = {'decision': 'PASS', 'unchanged_functions': len(packets), 'recovered_functions': len(recovered),
              'recovered_exact_pcs': sum(len(packet['instructions']) for packet in recovered),
              'functions': len(combined), 'structural_exact_pcs': len(exact), 'matches_frozen_e4_source_pc_set': True}
    write_json(args.output / 'recovery-summary.json', report)
    print('activity-source=PASS', ' '.join(f'{key}={value}' for key, value in report.items() if key != 'decision'))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
