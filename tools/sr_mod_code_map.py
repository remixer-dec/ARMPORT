#!/usr/bin/env python3
"""Write the compact instruction map the mod patch layer embeds ("SRCM").

Input: the product's offline symbolizer map (sr-map-<build>.json.gz). Output:
header, A32 runs (guest, count, host offset, first length index, function),
per-instruction host lengths in words (u8, 0 = long table), long lengths and
Thumb extents (code that byte patches must not treat as data). Region maps
retain v2–v4 compatibility. V5 bounds cold PC bodies and records the
single-instruction guard shared by each region.
V6 appends patch re-entry recipes for hot-only regions.
V7 shares identical recipe slices and omits entries with no recipes.
"""
import argparse
import gzip
import json
import struct
from pathlib import Path
from armport.errors import InputError
from armport.sr_engine_lowering import lowering_contract, valid_lowering_contract
from armport.sr_engine_observation import cold_extent
from armport.sr_engine_remat import encode_recipes, reentry_groups


def build(map_path, library):
    data = json.load(gzip.open(map_path))
    lib = next(row for row in data['libraries'] if row['library'] == library)
    if lib.get('address_basis') != 'linked_elf_virtual_address':
        raise ValueError('SR_MOD_CODE_MAP_LINKED_IMAGE_REQUIRED')
    return build_rows(lib['instructions'], engine_lowering=lib.get('engine_lowering'),
        scoped_regions=any(row.get('engine_region', {}).get('outlined') is True
                           for row in lib['instructions']))


def build_rows(instructions, *, engine_lowering=None, scoped_regions=False):
    """Encode linked rows, retaining the requested layout for legacy maps."""
    functions, runs, lengths, longs, thumb = {}, [], bytearray(), [], []
    rows = sorted(instructions, key=lambda row: row['guest_pc'])
    lowered = [row for row in rows if 'engine_lowering' in row]
    version = engine_lowering.get('version') if isinstance(engine_lowering, dict) else None
    region_mode = version == 'region-v2'
    contract = engine_lowering.get('contract') if isinstance(engine_lowering, dict) else None
    single_guard = region_mode and contract == lowering_contract(version)
    scoped_regions |= single_guard
    if lowered or engine_lowering is not None:
        if (not isinstance(engine_lowering, dict)
                or not valid_lowering_contract(version, contract)
                or engine_lowering.get('changed_pc_copies') != len(lowered)
                or any(not isinstance(row['engine_lowering'], dict)
                       or row['engine_lowering'].get('version') != version
                       or 'retained-status-batch' in row['engine_lowering'].get('rules', ())
                       for row in lowered)
                or any('fp_status_batch' in row for row in rows)):
            raise ValueError('SR_MOD_CODE_MAP_ENGINE_CONTRACT_REQUIRED: region bodies are not independent PCs')
    region_entries = {}
    if scoped_regions and region_mode:
        for row in rows:
            region = row.get('engine_region')
            if region is not None:
                if type(row.get('rva')) is not int:
                    raise ValueError('SR_MOD_CODE_MAP_REGION_RVA_REQUIRED')
                if row['rva'] == region['entry_rva']:
                    key = (row['function'], region['entry_rva'])
                    if key in region_entries:
                        raise ValueError('SR_MOD_CODE_MAP_DUPLICATE_REGION_ENTRY')
                    region_entries[key] = row
    cold = []
    outlined = any(row.get('engine_region', {}).get('outlined') is True for row in rows)
    bounded_cold = outlined or single_guard
    if outlined and not scoped_regions:
        raise ValueError('SR_MOD_CODE_MAP_OUTLINED_REQUIRES_SCOPED_REGIONS')
    for row in rows:
        region = row.get('engine_region')
        # Every region-forming lowering pass, including coalesced FP status
        # marker runs (sr_engine_status.lower_status_runs) and NEON FPCR runs
        # (sr_engine_fpcr.lower_fpcr_runs).
        region_rules = {'source-ordered-low-lanes', 'native-simd-expression', 'atomic-simd-dag',
                        'adjacent-memory', 'compare-context-forwarding', 'cached-guest-values',
                        'cached-loop-addresses', 'coalesced-status-marker', 'dead-write-window',
                        'coalesced-fpcr-run'}
        rules=row.get('engine_lowering', {}).get('rules', ())
        needs_cold = bool(region_rules.intersection(rules)) or any(
            rule.startswith('native-intrinsic:') for rule in rules)
        if needs_cold != (region is not None):
            raise ValueError('SR_MOD_CODE_MAP_COLD_ENTRY_REQUIRED')
        if region is None:
            continue
        try:
            cold_start, cold_end = cold_extent(row)
            valid_cold = True
        except (InputError, ValueError, TypeError, KeyError):
            valid_cold = False
        if not region_mode or not valid_cold:
            raise ValueError('SR_MOD_CODE_MAP_INVALID_COLD_ENTRY')
        entry = row['rva'] == region['entry_rva'] if single_guard else False
        if (single_guard and entry and
                (type(region.get('guard_offset')) is not int or region['guard_offset'] != 0)):
            raise ValueError('SR_MOD_CODE_MAP_REGION_GUARD_REQUIRED')
        if not entry and 'guard_offset' in region:
            raise ValueError('SR_MOD_CODE_MAP_UNEXPECTED_REGION_GUARD')
        if row['isa'] == 'A32':
            item = (row['guest_pc'], cold_start)
            if bounded_cold:
                item += (cold_end,)
            if scoped_regions:
                first = region_entries.get((row['function'], region.get('entry_rva')))
                if (first is None or first['engine_region']['last_rva'] != region.get('last_rva')
                        or not first['rva'] <= row['rva'] <= region['last_rva']
                        or row['guest_pc']-row['rva'] != first['guest_pc']-first['rva']
                        or (single_guard and first['isa'] != 'A32')):
                    raise ValueError('SR_MOD_CODE_MAP_REGION_ENTRY_REQUIRED')
                guard = first['host_start'] + (0 if single_guard else 12)
                target = first['host_start']+first['engine_region']['cold_offset']
                if target - guard < 4 or (single_guard and target - guard >= 1 << 27):
                    raise ValueError('SR_MOD_CODE_MAP_REGION_GUARD_RANGE')
                item += (guard, target)
            cold.append(item)
    members = sorted((row for group in reentry_groups(rows) for row in group),
                     key=lambda row: row['guest_pc'])
    if members and not single_guard:
        raise ValueError('SR_MOD_CODE_MAP_REENTRY_REQUIRES_CURRENT_REGION_CONTRACT')
    directory, recipes, recipe_offsets = [], [], {}
    previous_guest = -1
    for member in members:
        guest = member['guest_pc']
        if guest % 4 or guest <= previous_guest:
            raise ValueError('SR_MOD_CODE_MAP_INVALID_REENTRY_GUEST')
        previous_guest = guest
        encoded = tuple(encode_recipes(member['engine_reentry']['recipes']))
        if not encoded:
            continue
        if encoded not in recipe_offsets:
            recipe_offsets[encoded] = len(recipes)
            recipes.extend(encoded)
        directory.append((guest, recipe_offsets[encoded], len(encoded)))
    previous = None
    for row in rows:
        if row['isa'] != 'A32':
            end = row['guest_pc'] + row['size']
            if thumb and thumb[-1][1] == row['guest_pc']:
                thumb[-1][1] = end
            else:
                thumb.append([row['guest_pc'], end])
            previous = None
            continue
        words, remainder = divmod(row['host_end'] - row['host_start'], 4)
        if remainder or words <= 0:
            raise ValueError('HOST_RANGE_NOT_WORDS %#x' % row['guest_pc'])
        function = functions.setdefault(row['function'], len(functions))
        if (previous and previous['guest_pc'] + 4 == row['guest_pc'] and
                previous['host_end'] == row['host_start'] and runs[-1][4] == function):
            runs[-1][1] += 1
        else:
            runs.append([row['guest_pc'], 1, row['host_start'], len(lengths), function])
        if words > 255:
            longs.append((len(lengths), words))
            lengths.append(0)
        else:
            lengths.append(words)
        previous = row
    lengths += b'\0' * (-len(lengths) % 4)
    map_version = 7 if directory else 5 if single_guard else 4 if outlined else 3 if region_mode and scoped_regions else 2 if region_mode else 1
    blob = struct.pack('<6I', 0x4d435253, map_version, len(runs), len(lengths), len(longs), len(functions))
    if region_mode:
        blob += struct.pack('<2I', len(thumb), len(cold))
    if directory:
        blob += struct.pack('<2I', len(directory), 3 * len(recipes))
    blob += b''.join(struct.pack('<5I', *run) for run in runs)
    blob += bytes(lengths)
    blob += b''.join(struct.pack('<2I', *item) for item in longs)
    blob += b''.join(struct.pack('<2I', *item) for item in thumb)
    blob += b''.join(struct.pack('<5I' if bounded_cold else '<4I' if scoped_regions else '<2I', *item) for item in cold)
    if directory:
        blob += b''.join(struct.pack('<3I', *item) for item in (*directory, *recipes))
    return blob, dict(runs=len(runs), instructions=sum(run[1] for run in runs), thumb_ranges=len(thumb),
                      long_lengths=len(longs), bytes=len(blob),
                      **(dict(reentry_pcs=len(members), reentry_recipe_pcs=len(directory),
                              reentry_recipes=len(recipes)) if members else {}))



FACTS_MAGIC = 0x46435253  # "SRCF"


def build_facts(instructions, *, source_controls=()):
    """Source facts the patch layer checks (OPTIMIZATION_REPORT T3/T4/T6).

    Header, then one NZCV byte per A32 instruction in length-table order
    (live-in << 4 | live-out; 0xff = unknown), the (guest, relied) pairs of
    PCs whose registers or host state later rewrites rely on, and the sorted
    image words folded into code. Returns b'' when no row carries facts.
    """
    rows = sorted(instructions, key=lambda row: row['guest_pc'])
    if not any('nzcv_live' in row or 'fact_regs' in row or 'folded_words' in row for row in rows):
        return b''
    flags = bytearray()
    facts, folded = [], set()
    for row in rows:
        if row.get('fact_regs'):
            facts.append((row['guest_pc'], row['fact_regs']))
        folded.update(row.get('folded_words', ()))
        if row['isa'] == 'A32':
            flags.append(row.get('nzcv_live', 0xFF))
    flags += b'\0' * (-len(flags) % 4)
    facts.sort()
    if any(left[0] == right[0] for left, right in zip(facts, facts[1:])):
        merged = {}
        for guest, relied in facts:
            merged[guest] = merged.get(guest, 0) | relied
        facts = sorted(merged.items())
    blob = struct.pack('<6I', FACTS_MAGIC, 2 if source_controls else 1,
                       len(flags), len(facts), len(folded), len(source_controls))
    blob += bytes(flags)
    blob += b''.join(struct.pack('<2I', *item) for item in facts)
    blob += b''.join(struct.pack('<I', word) for word in sorted(folded))
    for control in source_controls:
        blob += struct.pack('<4I', control['pc'], control['word'],
                            len(control['words']), len(control['targets']))
        blob += b''.join(struct.pack('<2I', *item) for item in control['words'])
        blob += b''.join(struct.pack('<I', target) for target in control['targets'])
    return blob


def map_assembly(map_name, map_bytes, facts_bytes):
    """The embedded map, then its optional facts, from one binary file."""
    text = ('    .section .rodata.sr_product_code_map,"a"\n    .p2align 3\n'
            '    .global sr_product_code_map\n    .hidden sr_product_code_map\n'
            '    .global sr_product_code_map_end\n    .hidden sr_product_code_map_end\n'
            '    .global sr_product_code_facts\n    .hidden sr_product_code_facts\n'
            '    .global sr_product_code_facts_end\n    .hidden sr_product_code_facts_end\n'
            f'sr_product_code_map:\n    .incbin "{map_name}", 0, {map_bytes}\n'
            'sr_product_code_map_end:\n    .p2align 2\nsr_product_code_facts:\n')
    if facts_bytes:
        text += f'    .incbin "{map_name}", {map_bytes}, {facts_bytes}\n'
    return text + 'sr_product_code_facts_end:\n    .section .note.GNU-stack,"",%progbits\n'

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('map', type=Path)
    parser.add_argument('--library', default='libMBExpMobile.so')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    blob, summary = build(args.map, args.library)
    data = json.load(gzip.open(args.map))
    lib = next(row for row in data['libraries'] if row['library'] == args.library)
    facts = build_facts(lib['instructions'])
    args.output.write_bytes(blob + facts)
    (args.output.parent / 'sr_mod_code_map.S').write_text(
        map_assembly(args.output.name, len(blob), len(facts)))
    summary['fact_bytes'] = len(facts)
    print(' '.join('%s=%s' % item for item in summary.items()))


if __name__ == '__main__':
    main()
