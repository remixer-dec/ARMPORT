#!/usr/bin/env python3
"""Freeze the current product's hook-map and separate M1P variant inputs."""
import argparse
import hashlib
import json
import shutil
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.sr_hook import build_hook_map


def symbols(path):
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        if elf['e_machine'] != 'EM_AARCH64':
            raise ValueError('M1P_ARM64_REQUIRED')
        result = {}
        for section in elf.iter_sections():
            if section['sh_type'] not in ('SHT_SYMTAB', 'SHT_DYNSYM'):
                continue
            for symbol in section.iter_symbols():
                if symbol['st_shndx'] != 'SHN_UNDEF' and symbol.name:
                    result[symbol.name] = int(symbol['st_value'])
    return result


def source_image_regions(path):
    with path.open('rb') as stream:
        elf=ELFFile(stream)
        if elf['e_machine']!='EM_ARM' or elf.elfclass!=32 or not elf.little_endian or elf['e_type']!='ET_DYN':
            raise ValueError('M1P_ORIGINAL_ARM32_IMAGE_REQUIRED')
        regions=[]
        for segment in elf.iter_segments():
            if segment['p_type']!='PT_LOAD': continue
            offset,size,flags=int(segment['p_vaddr']),int(segment['p_memsz']),int(segment['p_flags'])
            if not size or not flags&4 or offset+size>2**32 or segment['p_filesz']>size:
                raise ValueError('M1P_ORIGINAL_IMAGE_REGION_INVALID')
            regions.append(dict(offset=offset,size=size,writable=bool(flags&2)))
    regions.sort(key=lambda row:row['offset'])
    if not regions or any(a['offset']+a['size']>b['offset'] for a,b in zip(regions,regions[1:])):
        raise ValueError('M1P_NONOVERLAPPING_IMAGE_REGIONS_REQUIRED')
    return regions


def prepare(run, baseline, binaries):
    if shutil.disk_usage(run).free < 2 * 1024**3:
        raise ValueError('M1P_WORKSPACE_RESERVE_REQUIRED')
    checkpoint = json.loads((baseline / 'checkpoint.json').read_text())
    if checkpoint['status'] != 'COMPLETE':
        raise ValueError('M1P_PRODUCT_ADMISSION_REQUIRED')
    images = baseline / 'product-android/libraries'
    mb = images / 'libMBExpMobile.so'
    fm = images / 'libfmodex.so'
    hook_map = build_hook_map(baseline / 'emission-v2-5/libMBExpMobile.so', mb,
                             build_id='X18-O2')
    selected = [('replace', 0x1f1100), ('chain', 0x1ef870)]
    indexed = {row['arm32_offset']: row for row in hook_map['map']}
    targets = []
    for behavior, offset in selected:
        if offset not in indexed:
            raise ValueError('M1P_DECLARED_TARGET_NOT_HOOKABLE')
        row = dict(indexed[offset], behavior=behavior)
        with mb.open('rb') as stream:
            elf = ELFFile(stream)
            raw = None
            for segment in elf.iter_segments():
                delta = row['arm64_offset'] - int(segment['p_vaddr'])
                if segment['p_type'] == 'PT_LOAD' and 0 <= delta <= int(segment['p_filesz']) - 16:
                    stream.seek(int(segment['p_offset']) + delta)
                    raw = stream.read(16)
                    break
            if raw != bytes.fromhex('1f2003d5fd7bbea9fd030091aa1300b9'):
                raise ValueError('M1P_TARGET_ENTRY_CONTRACT_MISMATCH')
        targets.append(row)
    runtime_symbols = symbols(fm)
    required = ['sr_rt_window_base', 'sr_rt_thread_context_current', 'sr_rt_window_readable', 'sr_rt_window_writable',
                'sr_rt_heap_malloc','sr_rt_heap_free',
                'sr_rt_call_guest', 'sr_hle_pthread_create', 'sr_rt_hle_dispatch',
                'sr_rt_marshal_dispatch']
    offsets = {name: runtime_symbols[name] for name in required}
    configuration=json.loads((baseline/'product-module-config.json').read_text())
    regions=source_image_regions(Path(configuration['mb_source']))
    # Permissions are a property of the admitted prelinked image, not of an
    # arbitrary file currently found at the saved source path. Reuse its
    # existing contract rather than introducing another artifact identity.
    image=json.loads((Path(configuration['prelink_dir'])/'libMBExpMobile.so.srimg.json').read_text())
    expected=[dict(offset=s['rva'],size=s['memsz'],writable=bool(s['flags']&2))
              for s in image['segments'] if s['flags']&4]
    if (regions!=expected or image['guest_base']!=0x10000000 or image['rva_low']!=0
            or image['rva_high']!=max(r['offset']+r['size'] for r in regions)):
        raise ValueError('M1P_ADMITTED_IMAGE_REGION_MISMATCH')
    dependencies = []
    for name in ['libshadowhook.so', 'libshadowhook_nothing.so', 'libbytehook.so']:
        path = binaries / name
        symbols(path)
        dependencies.append(dict(name=name, bytes=path.stat().st_size,
                                 sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
    plan = dict(schema='armport_sr_m1p_plan_v1', build_id='X18-O2',
                product_package='com.taleworlds.mbwarband',
                variant_package='com.taleworlds.mbwarband.m1p',
                product_replacement=False, hook_release='1.1.1',
                hook_map_entries=hook_map['entries'], targets=targets,
                runtime_offsets=offsets, guest_image_regions=regions, native_dependencies=dependencies,
                libraries=[dict(name=p.name, bytes=p.stat().st_size,
                                sha256=hashlib.sha256(p.read_bytes()).hexdigest())
                           for p in [mb, fm]],
                import_hook=dict(caller='libMBExpMobile.so', symbol='eglSwapBuffers'),
                exception_through_real_frame='V4_SEPARATE', promotion=0)
    (run / 'hook-map.json').write_text(json.dumps(hook_map, indent=2) + '\n')
    (run / 'plan.json').write_text(json.dumps(plan, indent=2) + '\n')
    lines = ['/* Generated from the admitted linked product; offsets are build-specific data. */',
             '#include <stdint.h>', 'struct m1p_map_row { uint32_t guest; uintptr_t offset; };',
             'static const struct m1p_map_row m1p_map[] = {']
    lines += ['{0x%x, 0x%x},' % (row['guest'], row['arm64_offset']) for row in hook_map['map']]
    lines += ['};']
    lines += ['#define M1P_%s_OFFSET 0x%x' % (name.upper(), value) for name, value in offsets.items()]
    lines += ['#define M1P_%s_GUEST 0x%x' % (row['behavior'].upper(), row['guest']) for row in targets]
    (run / 'm1p-plan.h').write_text('\n'.join(lines) + '\n')
    print('M1P prerequisites=PASS map_entries=%d selected_targets=%d dependencies=%d product_replacement=no'
          % (hook_map['entries'], len(targets), len(dependencies)), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', type=Path, required=True)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--binaries', type=Path, required=True)
    args = parser.parse_args()
    prepare(args.run, args.baseline, args.binaries)


if __name__ == '__main__':
    main()
