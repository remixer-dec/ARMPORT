#!/usr/bin/env python3
"""Audit the embedded mod-patch map against a linked game without running it.

Optional native replay calls the actual patch binder with the linked code bytes
and entry table. It does not load Android libraries, install hooks, modify the
inputs, or qualify translation semantics. Output deliberately omits identities.
"""
import argparse
from bisect import bisect_right
from collections import Counter
import ctypes
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

from armport.io import env_setting
from armport.progress_reporting import ProgressReporter
from armport.sr_engine_remat import recipe_destination


ROOT = Path(__file__).resolve().parents[1]


def embedded_block(path, symbol):
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        table = elf.get_section_by_name('.symtab')
        if elf['e_machine'] != 'EM_AARCH64' or not elf.little_endian or table is None:
            raise ValueError('AARCH64_SYMBOL_TABLE_REQUIRED')
        wanted = {symbol, symbol + '_end'}
        symbols = {s.name: s['st_value'] for s in table.iter_symbols() if s.name in wanted}
        if symbols.keys() != wanted:
            raise ValueError('EMBEDDED_PATCH_BLOCK_REQUIRED ' + symbol)
        low, high = symbols[symbol], symbols[symbol + '_end']
        if low >= high:
            raise ValueError('EMBEDDED_MAP_EXTENT_INVALID')
        for section in elf.iter_sections():
            if (section['sh_type'] != 'SHT_NOBITS' and section['sh_addr'] <= low
                    and high <= section['sh_addr'] + section['sh_size']):
                at = low - section['sh_addr']
                return section.data()[at:at + high - low]
        raise ValueError('EMBEDDED_MAP_NOT_FILE_BACKED')


def embedded_map(path):
    return embedded_block(path, 'sr_product_code_map')


def decode_map(blob, *, include_reentry=False):
    if len(blob) < 24:
        raise ValueError('TRUNCATED_SRCM')
    magic, version, run_count, length_count, long_count, owners = struct.unpack_from('<6I', blob)
    if magic != 0x4d435253 or not 1 <= version <= 7:
        raise ValueError('SUPPORTED_SRCM_REQUIRED')
    header = 40 if version >= 6 else 32 if version >= 2 else 24
    if len(blob) < header:
        raise ValueError('TRUNCATED_SRCM')
    thumb_count, cold_count = struct.unpack_from('<2I', blob, 24) if version >= 2 else (0, 0)
    entry_count, recipe_words = struct.unpack_from('<2I', blob, 32) if version >= 6 else (0, 0)
    lengths_start = header + 20 * run_count
    lengths_end = lengths_start + ((length_count + 3) & ~3)
    longs_end = lengths_end + 8 * long_count
    cold_start = longs_end + 8 * thumb_count
    cold_width = 20 if version >= 4 else 16 if version == 3 else 8
    cold_end = cold_start + cold_width * cold_count
    recipes_start = cold_end + 12 * entry_count
    if (recipes_start + 4 * recipe_words != len(blob) or recipe_words % 3
            or (version >= 6 and not entry_count)):
        raise ValueError('TRUNCATED_SRCM')
    runs = tuple(struct.iter_unpack('<5I', blob[header:lengths_start]))
    lengths = blob[lengths_start:lengths_start + length_count]
    longs = dict(struct.iter_unpack('<2I', blob[lengths_end:longs_end]))
    cold = tuple(struct.iter_unpack('<5I' if version >= 4 else '<4I' if version == 3 else '<2I',
                                   blob[cold_start:cold_end]))
    reentry = (_validate_reentry(blob, cold_end, recipes_start, runs, cold, shared=version >= 7)
               if version >= 6 else ())
    decoded = version, runs, lengths, longs, cold
    return (*decoded, reentry) if include_reentry else decoded


def _validate_reentry(blob, entries_start, recipes_start, runs, cold, *, shared):
    starts = [run[0] for run in runs]
    cold_guests = {item[0] for item in cold}
    entries = tuple(struct.iter_unpack('<3I', blob[entries_start:recipes_start]))
    recipe_count = (len(blob) - recipes_start) // 12
    previous, cursor, slices = -1, 0, {}
    for guest, first, count in entries:
        at = bisect_right(starts, guest) - 1
        if (guest <= previous or guest % 4 or guest in cold_guests or at < 0
                or (guest - starts[at]) % 4 or (guest - starts[at]) // 4 >= runs[at][1]
                or first + count > recipe_count or (shared and not count)):
            raise ValueError('INVALID_SRCM_REENTRY')
        previous = guest
        if shared and first < cursor and slices.get(first) == count:
            continue
        if first != cursor:
            raise ValueError('INVALID_SRCM_REENTRY')
        destination = -1
        for at in range(first, first + count):
            next_destination = recipe_destination(*struct.unpack_from('<3I', blob, recipes_start + 12 * at))
            if next_destination <= destination:
                raise ValueError('INVALID_SRCM_REENTRY_ORDER')
            destination = next_destination
        if shared:
            slices[first] = count
        cursor = first + count
    if cursor != recipe_count:
        raise ValueError('UNCLAIMED_SRCM_RECIPES')
    return entries


def linked_loads(path):
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        if elf['e_machine'] != 'EM_AARCH64' or not elf.little_endian:
            raise ValueError('AARCH64_GAME_REQUIRED')
        return tuple((p['p_vaddr'], p['p_memsz'], p.data())
                     for p in elf.iter_segments() if p['p_type'] == 'PT_LOAD')


def linked_vfp_layout(path, guest_base):
    """The runtime-table VFP layout code (sr_runtime.h) of the image at guest_base."""
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        table = elf.get_section_by_name('.symtab')
        symbols = {s.name: s['st_value'] for s in table.iter_symbols()
                   if s.name in ('sr_library_tables', 'sr_library_tables_images')}
        loads = [(p['p_vaddr'], p.data()) for p in elf.iter_segments() if p['p_type'] == 'PT_LOAD']
    if len(symbols) != 2:
        raise ValueError('RUNTIME_IMAGE_TABLE_REQUIRED')

    def word(address):
        for begin, data in loads:
            if begin <= address and address + 4 <= begin + len(data):
                return struct.unpack_from('<I', data, address - begin)[0]
        raise ValueError('RUNTIME_IMAGE_TABLE_NOT_FILE_BACKED')

    # struct sr_runtime_tables image_count; struct sr_image_descriptor is 72 bytes.
    for index in range(word(symbols['sr_library_tables'] + 72)):
        descriptor = symbols['sr_library_tables_images'] + 72 * index
        if word(descriptor + 20) == guest_base:
            return word(descriptor + 68)
    raise ValueError('RUNTIME_IMAGE_DESCRIPTOR_REQUIRED')


def linked_functions(path):
    with path.open('rb') as stream:
        table = ELFFile(stream).get_section_by_name('.symtab')
        return sorted(set((s['st_value'], s['st_value']+s['st_size'])
            for s in table.iter_symbols() if s['st_info']['type'] == 'STT_FUNC'
            and s['st_size'] and s['st_shndx'] != 'SHN_UNDEF'))


def outer_function_owner(functions):
    """Map an address to the outermost sized function containing it.

    A nested entry symbol (a secondary entry inside an emitted body) belongs
    to its parent body, including code after the nested symbol's end.
    Partially overlapping functions have no single owner and are rejected.
    """
    outer = []
    for low, high in sorted(functions):
        if outer and low < outer[-1][1]:
            if high > outer[-1][1]:
                raise ValueError('OVERLAPPING_LINKED_FUNCTIONS')
            continue
        outer.append((low, high))
    starts = [low for low, _ in outer]

    def owner_at(address):
        at = bisect_right(starts, address)-1
        return outer[at] if at >= 0 and address < outer[at][1] else None
    return owner_at


def inspect_binding(blob, loads, functions=()):
    version, runs, lengths, longs, cold = decode_map(blob)
    starts = [r[0] for r in runs]
    owner_at = outer_function_owner(functions)

    def locate(guest):
        index = bisect_right(starts, guest) - 1
        if index < 0:
            raise ValueError('COLD_PC_UNMAPPED')
        begin, count, host, first, owner = runs[index]
        delta = guest - begin
        if delta % 4 or delta // 4 >= count:
            raise ValueError('COLD_PC_UNMAPPED')
        for i in range(delta // 4):
            host += 4 * (lengths[first + i] or longs[first + i])
        return host, host + 4 * (lengths[first + delta // 4] or longs[first + delta // 4]), owner

    def code_at(address, size):
        for begin, _, data in loads:
            at = address - begin
            if 0 <= at and at + size <= len(data):
                return data[at:at + size]
        raise ValueError('GUARD_NOT_FILE_BACKED')

    issues, first_bad, guards, encodings = Counter(), None, {}, Counter()
    for entry in cold:
        guest, host = entry[:2]
        low, high, owner = locate(guest)
        if version < 4 and not low < host < high:
            issues['cold_outside_hot_span'] += 1
            if first_bad is None:
                first_bad = dict(guest_pc=hex(guest), hot_start=hex(low),
                                 hot_end=hex(high), cold_start=hex(host))
        if version >= 4:
            end = entry[2]
            if not host < end or (host | end) % 4:
                issues['invalid_cold_extent'] += 1
            if functions and (owner_at(low) is None or owner_at(low) != owner_at(host)
                    or owner_at(host) != owner_at(end-1)):
                issues['cold_function_owner_mismatch'] += 1
        if version < 3:
            continue
        guard, target = entry[-2:]
        if guard in guards:
            if guards[guard] != (owner, target):
                issues['guard_owner_or_target_mismatch'] += 1
            continue
        guards[guard] = owner, target
        if version >= 5:
            if guard != low or target != host:
                issues['guard_entry_mismatch'] += 1
            elif not 0 < target - guard < 1 << 27 or (target | guard) % 4:
                issues['guard_range_rejected'] += 1
            elif code_at(guard, 4) == b'\x1f\x20\x03\xd5':
                encodings['patchable_nop'] += 1
            else:
                issues['guard_encoding_rejected'] += 1
            continue
        if not 0 < target - guard < (1 << (27 if version >= 4 else 20)):
            issues['guard_range_rejected'] += 1
            continue
        words = struct.unpack('<5I', code_at(guard - 12, 20))
        prefix_valid = ((words[0] & 0x9f00001f) == 0x9000000b
                        and (words[1] & 0xffc003ff) == 0xf940016b and words[2] == 0xb940016b)
        direct = 0x3400000b | ((((target - guard) // 4) & 0x7ffff) << 5)
        relaxed = 0x14000000 | (((target - guard - 4) // 4) & 0x3ffffff)
        if prefix_valid and words[3] == direct:
            encodings['direct_cbz'] += 1
        elif prefix_valid and words[3] == 0x3500004b and words[4] == relaxed:
            encodings['relaxed_cbnz_b'] += 1
            if version < 4:
                issues['guard_encoding_rejected'] += 1
        else:
            encodings['other'] += 1
            issues['guard_encoding_rejected'] += 1
    return dict(map_version=version, runs=len(runs), a32_pcs=sum(r[1] for r in runs),
                cold_entries=len(cold), region_guards=len(guards), map_bytes=len(blob),
                guard_encodings=dict(encodings), runtime_layout_issues=dict(issues),
                first_layout_rejection=first_bad)


# Shared by the native patch audits (defined inside their extern "C" block).
# The image is mapped like a loaded library, with a reserved gap after it. A
# Python heap buffer can sit inside a heap larger than the 128 MiB B range,
# leaving no page for patch islands. Release the gap just before patching so
# unrelated allocations cannot take it first.
IMAGE_HARNESS = r'''
static uint8_t* audit_image;
static size_t audit_image_bytes, audit_gap_bytes;
uintptr_t audit_map_image(const void* data,size_t bytes) {
    const size_t page=static_cast<size_t>(sysconf(_SC_PAGESIZE));
    audit_image_bytes=(bytes+page-1)&~(page-1);
    audit_gap_bytes=size_t{16}<<20;
    void* at=mmap(nullptr,audit_image_bytes+audit_gap_bytes,PROT_READ|PROT_WRITE,
                  MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0);
    if (at==MAP_FAILED) { audit_gap_bytes=0; return 0; }
    audit_image=static_cast<uint8_t*>(at);
    if (mprotect(audit_image+audit_image_bytes,audit_gap_bytes,PROT_NONE)) {
        munmap(audit_image,audit_image_bytes+audit_gap_bytes);
        audit_image=nullptr; audit_gap_bytes=0; return 0;
    }
    std::memcpy(audit_image,data,bytes);
    return reinterpret_cast<uintptr_t>(audit_image);
}
void audit_release_gap() {
    if (audit_gap_bytes) munmap(audit_image+audit_image_bytes,audit_gap_bytes);
    audit_gap_bytes=0;
}
void audit_unmap_image() {
    audit_release_gap();
    if (audit_image) munmap(audit_image,audit_image_bytes);
    audit_image=nullptr;
}
'''


def map_native_image(native, image):
    """Copy an assembled image into the harness mapping; return its host address."""
    native.audit_map_image.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    native.audit_map_image.restype = ctypes.c_size_t
    host = native.audit_map_image(bytes(image), len(image))
    if not host:
        raise OSError('NATIVE_DIAGNOSTIC_IMAGE_MAP_FAILED')
    return host


def product_guest_base(header):
    base = re.search(r'sr_product_guest_base\s*=\s*(0x[0-9a-fA-F]+)', header.read_text())
    if base is None:
        raise ValueError('PRODUCT_ENTRY_TABLE_REQUIRED')
    return int(base[1], 16)


def native_bind(blob, loads, header, cpp, vfp_layout=0):
    """Use the shipping binder's code, not a Python reimplementation of it."""
    text = header.read_text()
    table = re.search(r'sr_product_entries\[\]\s*=\s*\{(.*?)\};', text, re.S)
    base = re.search(r'sr_product_guest_base\s*=\s*(0x[0-9a-fA-F]+)', text)
    if table is None or base is None:
        raise ValueError('PRODUCT_ENTRY_TABLE_REQUIRED')
    entries = re.findall(r'\{(0x[0-9a-fA-F]+),\s*(0x[0-9a-fA-F]+)\}', table[1])
    if not entries:
        raise ValueError('PRODUCT_ENTRY_TABLE_EMPTY')
    image_size = max(begin + size for begin, size, _ in loads)
    if image_size > 512 * 1024 * 1024:
        raise ValueError('NATIVE_DIAGNOSTIC_IMAGE_LIMIT')
    image = bytearray(image_size)
    for begin, _, data in loads:
        image[begin:begin + len(data)] = data
    guests = (ctypes.c_uint32 * len(entries))(*(int(g, 16) for g, _ in entries))
    hosts = (ctypes.c_size_t * len(entries))(*(int(h, 16) for _, h in entries))
    with tempfile.TemporaryDirectory(prefix='sr-binding-audit-') as temporary:
        folder = Path(temporary)
        (folder/'android').mkdir()
        (folder/'android/log.h').write_text('#define ANDROID_LOG_ERROR 6\n'
            'extern "C" int __android_log_print(int,const char*,const char*,...);\n')
        (folder/'audit.cpp').write_text('''
#include "sr_mod_patch.cpp"
#include <cstdarg>
#include <cstdio>
static uint8_t* audit_window;
// The patcher reports rejections only through the Android log.
static char audit_reason[192];
static int audit_fail(const char* why) {
    std::snprintf(audit_reason,sizeof(audit_reason),"%s",why);
    return 0;
}
extern "C" {
uint32_t sr_rt_region_cache_enabled = 1;
void sr_hook_entry_common() {}
void* sr_rt_window_base() { return audit_window; }
int sr_rt_window_readable(uint32_t at,uint32_t bytes) {
    return audit_window && uint64_t{at}+bytes <= (uint64_t{1}<<32);
}
void* sr_rt_guest_entry(uint32_t) { return nullptr; }
static uint32_t audit_vfp_layout;
uint32_t sr_rt_guest_vfp_layout(uint32_t) { return audit_vfp_layout; }
void audit_set_vfp_layout(uint32_t layout) { audit_vfp_layout = layout; }
sr_thread_context* sr_rt_thread_context_current() { return nullptr; }
int __android_log_print(int,const char*,const char* format,...) {
    va_list arguments;
    va_start(arguments,format);
    std::vsnprintf(audit_reason,sizeof(audit_reason),format,arguments);
    va_end(arguments);
    return 0;
}
const char* audit_failure() { return audit_reason; }
'''+IMAGE_HARNESS+'''
int audit_bind(const void* blob,size_t bytes,uintptr_t host,uint32_t guest,
               const uint32_t* guests,const uintptr_t* hosts,size_t count) {
    return sr_mod_patch_bind(blob,bytes,host,guest,guests,hosts,count);
}
int audit_patches(const uint32_t* guests,size_t count) {
    audit_window=static_cast<uint8_t*>(mmap(nullptr,size_t{1}<<32,PROT_READ|PROT_WRITE,
        MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0));
    if (audit_window==MAP_FAILED) { audit_window=nullptr; return audit_fail("audit-window-unavailable"); }
    audit_reason[0]=0;
    audit_release_gap();
    const uint32_t expected=0xe1a00000,replacement=0xe3a00007;
    bool success=true;
    for (size_t i=0;i<count && success;++i) {
        std::memcpy(audit_window+guests[i],&expected,4);
        modframework::GamePatchPlan plan{};
        if (sr_mod_patch_resolve("game",guests[i]-bound_guest,&expected,&replacement,4,&plan)!=MF_OK) {
            success=false; break;
        }
        if (plan.count<2 || sr_rt_region_cache_enabled!=1) {
            success=audit_fail("transaction-without-region-edits"); break;
        }
        // Validate the complete transaction before publishing any edit, then
        // verify repeated planning against the already deoptimized guard.
        for (size_t j=0;j<plan.count;++j) {
            const auto& edit=plan.edits[j];
            if (std::memcmp(edit.address,edit.expected_bytes,edit.byte_count))
                success=audit_fail("edit-expected-bytes-differ");
        }
        if (!success) break;
        for (size_t j=0;j<plan.count;++j) {
            const auto& edit=plan.edits[j];
            std::memcpy(edit.address,edit.replacement_bytes,edit.byte_count);
        }
        if (sr_mod_patch_resolve("game",guests[i]-bound_guest,&replacement,&expected,4,&plan)!=MF_OK)
            success=false;  // The patcher logged its reason.
    }
    munmap(audit_window,size_t{1}<<32); audit_window=nullptr;
    return success;
}
}
uintptr_t sr_mod_compat_import_host(uint32_t) { return 0; }
''')
        library = folder/'audit.so'
        subprocess.run(['g++', '-std=c++17', '-shared', '-fPIC', '-O2',
            '-I'+str(folder), '-I'+str(cpp),
            '-I'+str(ROOT/'native/sr_hook'), '-I'+str(ROOT/'native/sr_runtime'),
            str(folder/'audit.cpp'), '-pthread', '-o', str(library)],
            check=True, capture_output=True, text=True, timeout=60)
        native = ctypes.CDLL(str(library))
        native.audit_bind.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t,
            ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
        native.audit_bind.restype = ctypes.c_int
        host = map_native_image(native, image)
        native.audit_set_vfp_layout.argtypes = [ctypes.c_uint32]
        native.audit_set_vfp_layout(vfp_layout)
        accepted = native.audit_bind(blob, len(blob), host, int(base[1], 16),
                                     guests, hosts, len(entries))
        # Preselect a small deterministic spread of nonterminal cold PCs and
        # patch sites whose islands resume at a member with live scratch.
        # These are structural patch transactions, not source mod execution.
        version, runs, _, _, cold, reentry = decode_map(blob, include_reentry=True)
        starts = [r[0] for r in runs]
        def spread(candidates):
            valid = []
            for guest in candidates:
                at = bisect_right(starts, guest) - 1
                nxt = bisect_right(starts, guest+4) - 1
                if (at >= 0 and nxt >= 0 and runs[at][4] == runs[nxt][4]
                        and guest < runs[at][0] + 4*runs[at][1]
                        and guest+4 < runs[nxt][0] + 4*runs[nxt][1]):
                    valid.append(guest)
            return {valid[i*(len(valid)-1)//7] for i in range(8)} if valid else set()
        selected = sorted(spread(guest for guest, *_ in cold)
                          | spread(guest-4 for guest, _, count in reentry if count and guest >= 4))
        patches, failure = 'NOT_APPLICABLE', None
        if accepted and selected and version >= 3:
            native.audit_patches.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            native.audit_patches.restype = ctypes.c_int
            native.audit_failure.restype = ctypes.c_char_p
            sites = (ctypes.c_uint32 * len(selected))(*selected)
            patches = 'PASS' if native.audit_patches(sites, len(selected)) else 'FAIL'
            if patches == 'FAIL':
                failure = native.audit_failure().decode(errors='replace') or 'unreported'
        native.audit_unmap_image()
    return dict(result='ACCEPTED' if accepted else 'REJECTED', entry_count=len(entries),
                patch_transactions=patches, patch_failure=failure, patch_sites=len(selected),
                game_code_executed=False, implementation='native/sr_hook/sr_mod_patch.cpp')


def audit_product(game, launcher, header, cpp, output):
    """Fail publication unless the linked map binds and patch plans validate."""
    if output.exists():
        raise ValueError('RETAIN_EXISTING_BINDING_AUDIT')
    blob = embedded_map(launcher)
    result = inspect_binding(blob, linked_loads(game), linked_functions(game))
    result['native_binder'] = native_bind(blob, linked_loads(game), header, cpp,
                                          linked_vfp_layout(game, product_guest_base(header)))
    native = result['native_binder']
    result['decision'] = ('PASS' if not result['runtime_layout_issues']
        and native['result'] == 'ACCEPTED' and native['patch_transactions'] != 'FAIL' else 'STOP')
    output.write_text(json.dumps(result, indent=2)+'\n')
    if result['decision'] != 'PASS':
        raise ValueError('LINKED_MOD_PATCH_BINDING_REQUIRED')
    return result


def audit_product_isolated(game, launcher, header, cpp, output):
    # The native planner allocates executable islands near the fixture's
    # linked image. Keep that address space independent of the build process.
    env = os.environ.copy()
    env['PYTHONPATH'] = os.pathsep.join(filter(None, (str(ROOT/'src'), env.get('PYTHONPATH'))))
    subprocess.run([
        sys.executable, str(Path(__file__).resolve()), '--require-linked-product',
        '--game', str(game), '--launcher', str(launcher), '--binding-header', str(header),
        '--mod-cpp-dir', str(cpp), '--output', str(output),
    ], env=env, check=True, timeout=120)
    return json.loads(output.read_text())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--game', type=Path, required=True)
    parser.add_argument('--launcher', type=Path, required=True)
    parser.add_argument('--binding-header', type=Path)
    parser.add_argument('--mod-cpp-dir', type=Path, default=env_setting('ARMPORT_MOD_CPP_DIR'),
                        help='mod frontend C++ sources (default: ARMPORT_MOD_CPP_DIR)')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--require-linked-product', action='store_true')
    args = parser.parse_args()
    if args.output.exists():
        parser.error('use a new output file; retain earlier evidence')
    if args.binding_header is not None and args.mod_cpp_dir is None:
        parser.error('--binding-header requires --mod-cpp-dir or ARMPORT_MOD_CPP_DIR')
    if args.require_linked_product:
        if args.binding_header is None:
            parser.error('--require-linked-product requires --binding-header')
        audit_product(args.game, args.launcher, args.binding_header, args.mod_cpp_dir, args.output)
        return
    reporter = ProgressReporter(script_name='SR mod patch binding audit')
    reporter.report(stage='Mod patch binding audit [1/1]', phase='Linked map audit', progress=0)
    blob = embedded_map(args.launcher)
    loads = linked_loads(args.game)
    result = inspect_binding(blob, loads, linked_functions(args.game))
    if args.binding_header:
        result['native_binder'] = native_bind(blob, loads, args.binding_header, args.mod_cpp_dir)
    else:
        result['native_binder'] = dict(result='NOT_RUN')
    result['decision'] = ('STOP' if result['runtime_layout_issues']
        or result['native_binder']['result'] == 'REJECTED'
        or result['native_binder'].get('patch_transactions') == 'FAIL'
        else 'NO_LISTED_INCOMPATIBILITY')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print('mod_patch_map=%s version=%d a32_pcs=%d cold_entries=%d guards=%d native_bind=%s' %
        (result['decision'], result['map_version'], result['a32_pcs'], result['cold_entries'],
         result['region_guards'], result['native_binder']['result']))
    print('layout_issues ' + (' '.join('%s=%d' % item for item in
        result['runtime_layout_issues'].items()) or 'none'))
    print('guard_encodings ' + (' '.join('%s=%d' % item for item in
        result['guard_encodings'].items()) or 'none'))
    if result['first_layout_rejection']:
        print('first_rejection ' + ' '.join('%s=%s' % item for item in
            result['first_layout_rejection'].items()))
    reporter.report(stage='Mod patch binding audit [1/1]', phase='Audit complete', progress=100)
    raise SystemExit(1 if result['decision'] == 'STOP' else 0)


if __name__ == '__main__':
    main()
