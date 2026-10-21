#!/usr/bin/env python3
"""Attribute linked RELRO storage to named runtime tables, without hash output."""
import argparse
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile
from armport.progress_reporting import ProgressReporter


def inspect_layout(path):
    with path.open('rb') as handle:
        elf = ELFFile(handle)
        section = elf.get_section_by_name('.data.rel.ro')
        if not section or not any(p['p_type'] == 'PT_GNU_RELRO'
                and p['p_vaddr'] <= section['sh_addr']
                and section['sh_addr'] + section['sh_size'] <= p['p_vaddr'] + p['p_memsz']
                for p in elf.iter_segments()):
            raise ValueError('O1_RELRO_PROTECTION_MISSING')
        symbols = {s.name: s for s in elf.get_section_by_name('.symtab').iter_symbols()}
        root = symbols['sr_library_tables']
        start = root['st_value'] - section['sh_addr']
        header = section.data()[start:start + root['st_size']]
        if len(header) != 176:
            raise ValueError('O1_RUNTIME_TABLE_ABI_UNSUPPORTED')
        count = struct.unpack_from('<I', header, 128)[0]
        map_format = struct.unpack_from('<I', header, 132)[0]
        labels = ['dispatch', 'functions', 'host_map', 'ranges', 'images', 'libraries', 'dependencies']
        ordered = sorted((symbols['sr_library_tables_' + name]['st_value'], name)
                         for name in labels if 'sr_library_tables_' + name in symbols)
        ordered += [(root['st_value'], 'header')]
        ordered.sort()
        categories = {}
        for index, (address, label) in enumerate(ordered):
            if label == 'header':
                size = root['st_size']
            elif label == 'host_map':
                if map_format == 0:
                    size = count * 16
                elif map_format == 1:
                    from armport.sr_pc_map import HEADER, MAGIC
                    at = address-section['sh_addr']
                    h = HEADER.unpack_from(section.data(),at)
                    if h[0] != MAGIC or h[1] != 1 or h[2] != count:
                        raise ValueError('O1_HOST_MAP_HEADER_DIFFERS')
                    size = h[4]
                else:
                    raise ValueError('O1_HOST_MAP_FORMAT_UNSUPPORTED')
                if (index + 1 == len(ordered) or
                        (address + size + 7) // 8 * 8 != ordered[index + 1][0]):
                    raise ValueError('O1_HOST_MAP_EXTENT_DIFFERS')
            else:
                end = ordered[index + 1][0] if index + 1 < len(ordered) else address
                size = end - address
            if not section['sh_addr'] <= address <= address + size <= section['sh_addr'] + section['sh_size']:
                raise ValueError('O1_TABLE_OUTSIDE_RELRO')
            categories[label] = size
        covered = sum(categories.values())
        if covered > section['sh_size']:
            raise ValueError('O1_TABLE_STORAGE_OVERLAP')
        categories['other_relro'] = section['sh_size'] - covered
        return dict(relro_bytes=section['sh_size'],
                    text_bytes=sum(s['sh_size'] for s in elf.iter_sections() if s.name.startswith('.text')),
                    instruction_map_rows=count, storage_bytes=categories, relro_protection=True)


def audit(libraries, baseline, output):
    rows = []
    reporter = ProgressReporter(script_name='O1-layout-attribution')
    reporter.report(stage='O1', phase='RELRO-attribution', progress=0)
    for path in sorted(libraries.glob('*.so')):
        current = inspect_layout(path)
        old = inspect_layout(baseline / path.name)
        rows.append(dict(library=path.name, current=current, baseline=old,
                         relro_growth_bytes=current['relro_bytes'] - old['relro_bytes'],
                         embedded_map_bytes=current['storage_bytes'].get('host_map', 0)))
    if not rows:
        raise ValueError('O1_LIBRARIES_MISSING')
    result = dict(decision='PASS', libraries=rows,
                  relro_growth_bytes=sum(r['relro_growth_bytes'] for r in rows),
                  embedded_map_bytes=sum(r['embedded_map_bytes'] for r in rows))
    result['remaining_growth_bytes'] = result['relro_growth_bytes'] - result['embedded_map_bytes']
    output.write_text(json.dumps(result, indent=2) + '\n')
    for row in rows:
        print('%s relro=%d baseline=%d growth=%d instruction_map=%d' %
              (row['library'], row['current']['relro_bytes'], row['baseline']['relro_bytes'],
               row['relro_growth_bytes'], row['embedded_map_bytes']))
    print('O1_attribution=PASS growth=%d instruction_map=%d remaining=%d' %
          (result['relro_growth_bytes'], result['embedded_map_bytes'], result['remaining_growth_bytes']))
    reporter.report(stage='O1', phase='RELRO-attribution-PASS', progress=100)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('libraries', 'baseline', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    args = parser.parse_args()
    audit(args.libraries, args.baseline, args.output)
