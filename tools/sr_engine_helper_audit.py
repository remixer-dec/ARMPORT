#!/usr/bin/env python3
"""Audit used compiler helpers; names describe coverage, never authorize lowering."""
import argparse
from collections import Counter
from pathlib import Path
import re

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.io import read_json, write_json
from armport.sr_engine_intrinsics import ABI_OPERATIONS

HELPER = re.compile(r'__aeabi_|__(?:u?div|u?mod|float|fix|mul|ashl|ashr|lshr).*')


def audit(config, ledger):
    bindings = {row['symbol']: row for row in ledger['bindings']}
    exports, imports = {}, {}
    for row in config['libraries']:
        with Path(row['source']).open('rb') as handle:
            elf = ELFFile(handle)
            symbols = list(elf.get_section_by_name('.dynsym').iter_symbols())
        exports[row['name']] = {s.name for s in symbols if s['st_shndx'] != 'SHN_UNDEF'}
        imports[row['name']] = sorted({s.name for s in symbols if s['st_shndx'] == 'SHN_UNDEF'
                                      and HELPER.match(s.name)})
    # The boundary ledger names the generated support image by its logical
    # role. Resolve only this established alias, never an arbitrary basename.
    exports['sr_guest_support'] = exports.get('libsr_guest_support.so', set())
    rows, counts = [], Counter()
    for owner, names in imports.items():
        for name in names:
            binding = bindings.get(name, {})
            kind = binding.get('class')
            if kind == 'G2G':
                target = binding.get('target_image')
                present = binding.get('target_symbol') in exports.get(target, set())
            else:
                target = None
                present = kind == 'IMPORT'
            category = ('runtime-lifecycle' if name.startswith('__aeabi_unwind_') or name=='__aeabi_atexit'
                        else 'native-primitive' if name in ABI_OPERATIONS else 'translated-source')
            counts[category] += 1
            counts['bound' if present else 'missing'] += 1
            rows.append(dict(caller=owner, helper=name, binding=kind or 'MISSING', target=target,
                             available=present, category=category,
                             primitive=ABI_OPERATIONS.get(name)))
    return dict(decision='PASS' if not counts['missing'] else 'STOP',counts=dict(counts),helpers=rows,
                source_qualification='REQUIRED_BEFORE_SUBSTITUTION')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--ledger', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = audit(read_json(args.config), read_json(args.ledger))
    write_json(args.output,result)
    c = result['counts']
    print('helper_audit=%s bound=%d missing=%d native_primitives=%d source_fallback=%d lifecycle=%d' % (
        result['decision'],c.get('bound',0),c.get('missing',0),c.get('native-primitive',0),
        c.get('translated-source',0),c.get('runtime-lifecycle',0)))
    if result['decision'] != 'PASS':
        raise InputError('SR_HELPER_AUDIT: unresolved required compiler helper')


if __name__ == '__main__':
    main()
