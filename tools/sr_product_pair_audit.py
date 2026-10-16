#!/usr/bin/env python3
"""Require exact linked translated text equality between O1 configurations."""
import argparse
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile
from armport.progress_reporting import ProgressReporter
from armport.io import read_json
from armport.sr_product import profile_from_manifest


def translated_text(path, tag):
    with path.open('rb') as handle:
        elf = ELFFile(handle)
        symbols = list(elf.get_section_by_name('.symtab').iter_symbols())
        # Module ownership supplies the tag. Runtime entry markers are a
        # separate contract and must never be mistaken for translated text.
        begin = [s for s in symbols if s.name == f'sr_{tag}_text_begin']
        end = [s for s in symbols if s.name == f'sr_{tag}_text_end']
        extent = [s for s in symbols if s.name == f'sr_{tag}_text_end_size']
        if len(begin) != 1 or len(end) != 1 or begin[0]['st_shndx'] != end[0]['st_shndx']:
            raise ValueError('O1_TRANSLATED_EXTENT_AMBIGUOUS')
        section = elf.get_section(begin[0]['st_shndx'])
        low, high = begin[0]['st_value'], end[0]['st_value']
        if (len(extent) != 1 or extent[0]['st_shndx'] != 'SHN_ABS'
                or extent[0]['st_value'] != high - low):
            raise ValueError('O1_TRANSLATED_SIZE_CONTRACT_INVALID')
        if section.name != '.text' or not section['sh_addr'] <= low < high <= section['sh_addr'] + section['sh_size']:
            raise ValueError('O1_TRANSLATED_EXTENT_INVALID')
        data = section.data()[low - section['sh_addr']:high - section['sh_addr']]
        owners = sorted((s['st_value'] - low, s['st_value'] - low + s['st_size'], s.name)
                        for s in symbols if s.name.startswith('sr_f_') and s['st_info']['type'] == 'STT_FUNC'
                        and s['st_shndx'] == begin[0]['st_shndx'] and low <= s['st_value'] < high)
        return data, owners


def audit(product, diagnostic, output, manifest):
    reporter = ProgressReporter(script_name='O1-translated-text')
    reporter.report(stage='O1', phase='linked-translated-text', progress=0)
    names = sorted(p.name for p in product.glob('*.so'))
    profile = profile_from_manifest(read_json(manifest))
    tags = {r['name']:r['tag'] for r in profile['libraries']}
    if not names or names != sorted(p.name for p in diagnostic.glob('*.so')) or set(names) != set(tags):
        raise ValueError('O1_LIBRARY_SET_DIFFERS')
    rows = []
    for name in names:
        left, owners = translated_text(product/name, tags[name])
        right, other = translated_text(diagnostic/name, tags[name])
        failures = []
        if len(left) != len(right) or owners != other:
            failures.append('O1_TRANSLATED_LAYOUT_DIFFERS')
        if left != right:
            failures.append('O1_LINKED_TRANSLATED_TEXT_DIFFERS')
        row = dict(library=name, translated_bytes=len(left), functions=len(owners),
                   byte_identical=left == right, owner_layout_identical=owners == other)
        if left != right:
            offset = next((i for i, pair in enumerate(zip(left, right)) if pair[0] != pair[1]), min(len(left), len(right)))
            row.update(first_differing_offset=offset,
                       first_differing_owner=next((symbol for low, high, symbol in owners if low <= offset < high), 'alignment'))
        rows.append(row)
        if failures:
            result = dict(decision='FAIL', gate='LINKED_TRANSLATED_TEXT', reason_codes=failures,
                          libraries=rows, later_gates='NOT_RUN', promotion='NONE')
            output.write_text(json.dumps(result, indent=2)+'\n')
            reporter.report(stage='O1', phase='linked-translated-text-FAIL', progress=100)
            print('O1_text=FAIL library=%s owner=%s reasons=%s' %
                  (name, row.get('first_differing_owner', 'layout'), ','.join(failures)))
            return 2
    result = dict(decision='PASS', gate='LINKED_TRANSLATED_TEXT', reason_codes=[], libraries=rows,
                  translated_bytes=sum(r['translated_bytes'] for r in rows), promotion='NONE')
    output.write_text(json.dumps(result, indent=2)+'\n')
    reporter.report(stage='O1', phase='linked-translated-text-PASS', progress=100)
    print('O1_text=PASS libraries=%d translated_bytes=%d' % (len(rows), result['translated_bytes']))
    return 0


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('product', 'diagnostic', 'output', 'manifest'):
        parser.add_argument('--'+name, type=Path, required=True)
    args = parser.parse_args()
    raise SystemExit(audit(args.product, args.diagnostic, args.output, args.manifest))
