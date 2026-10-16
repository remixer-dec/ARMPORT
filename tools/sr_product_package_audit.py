#!/usr/bin/env python3
"""Audit packaged SR library bytes and compare section sizes with a baseline."""
from __future__ import annotations

import argparse
from pathlib import Path
import zipfile

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.io import read_json, write_json
from armport.sr_product import load_product_profile


LIBRARIES = ('libMBExpMobile.so', 'libfmodex.so')


def section_sizes(path):
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        if elf['e_machine'] != 'EM_AARCH64':
            raise InputError('SR_PACKAGE_AUDIT: expected AArch64 library')
        return {section.name: int(section['sh_size']) for section in elf.iter_sections()
                if section.name and section['sh_flags'] & 2}


def audit(apk, libraries, baseline, emit_root, construction_gate, product_profile=None):
    gate = read_json(construction_gate)
    if (gate.get('decision') != 'PASS'
            or gate.get('gate') != 'sr-b4-emission-determinism-size'
            or set(gate.get('declared_libraries', [])) != {*LIBRARIES, 'libsr_guest_support.so'}):
        raise InputError('SR_PACKAGE_AUDIT: three-library construction gate required')
    if {path.name for path in libraries.glob('*.so')} != set(LIBRARIES):
        raise InputError('SR_PACKAGE_AUDIT: product library set differs')
    profile = load_product_profile() if product_profile is None else load_product_profile(product_profile)
    emissions = {name:[] for name in LIBRARIES}
    for image in profile['images']:
        emit_name = 'libsr_guest_support.so' if image['name']=='sr_guest_support' else image['name']
        emissions[image['owner']].append(emit_name)
    if {name for names in emissions.values() for name in names} != set(gate['declared_libraries']):
        raise InputError('SR_PACKAGE_AUDIT: emitted image ownership differs')
    rows = []
    with zipfile.ZipFile(apk) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise InputError('SR_PACKAGE_AUDIT: duplicate APK entry')
        native = [name for name in names if name.startswith('lib/arm64-v8a/') and name.endswith('.so')]
        expected = [f'lib/arm64-v8a/{name}' for name in LIBRARIES]
        if sorted(native) != sorted(expected):
            raise InputError('SR_PACKAGE_AUDIT: APK native library set differs or duplicates')
        for name in LIBRARIES:
            product = libraries/name
            if archive.read(f'lib/arm64-v8a/{name}') != product.read_bytes():
                raise InputError(f'SR_PACKAGE_AUDIT: packaged bytes differ for {name}')
            current, previous = section_sizes(product), section_sizes(baseline/name)
            guards = 0
            for emit_name in emissions[name]:
                sources = sorted((emit_root/emit_name/'functions').glob('*.s'))
                if not sources:
                    raise InputError('SR_PACKAGE_AUDIT: emission sources absent')
                guards += sum(sum(line.strip() == 'brk #32800' for line in source.read_text().splitlines())
                              for source in sources)
            rows.append({'library': name, 'packaged_bytes_identical': True,
                         'file_bytes': product.stat().st_size,
                         'owned_emissions': emissions[name],
                         'alignment_guard_count': guards,
                         'alignment_guard_emitted_bytes': guards*16,
                         'alignment_guard_scope': 'emitted text; four words per shared guard',
                         'sections': [{'section': section, 'bytes': current.get(section, 0),
                                       'baseline_bytes': previous.get(section, 0),
                                       'delta_bytes': current.get(section, 0)-previous.get(section, 0)}
                                      for section in sorted(current.keys() | previous.keys())]})
    return {'schema': 'sr_product_package_audit_v1', 'decision': 'PASS',
            'apk': str(apk.resolve()), 'libraries': rows,
            'b3_binding': 'use these exact library files with --shipped-product-library',
            'execution': 'NOT_RUN', 'promotion': 'NONE'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('apk', 'libraries', 'baseline-libraries', 'emit-root', 'construction-gate', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--product-profile',type=Path)
    args = parser.parse_args()
    if args.output.exists():
        raise InputError('SR_PACKAGE_AUDIT: output already exists')
    report = audit(args.apk, args.libraries, args.baseline_libraries, args.emit_root, args.construction_gate,args.product_profile)
    write_json(args.output, report)
    print('sr-package-audit=PASS libraries=2 same_APK_bytes=yes execution=NOT_RUN promotion=NONE')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
