#!/usr/bin/env python3
"""Check ARMv7 literal patches and source patch plans against a linked ARM64 build.

This is native patch admission, not game or callback execution. Inputs remain
unchanged; transactions are applied only to anonymous diagnostic mappings.
"""
import argparse
from collections import Counter
import ctypes
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

from armport.io import env_setting, stable_digest
from armport.workflow_progress import WorkflowProgress
from sr_mod_patch_binding_audit import (IMAGE_HARNESS, ROOT, decode_map, embedded_block,
                                        embedded_map, linked_loads, linked_vfp_layout,
                                        map_native_image)


HARNESS = r'''
#include "sr_mod_patch.cpp"
#include <cstdarg>
#include <cstdio>
static uint8_t* audit_window;
static std::vector<std::pair<uint32_t,uint64_t>> ranges;
static std::vector<std::pair<uint32_t,uintptr_t>> entries;
static char error_text[512];
static unsigned edit_kind;
extern "C" {
uint32_t sr_rt_region_cache_enabled=1;
void sr_hook_entry_common() {}
void* sr_rt_window_base() { return audit_window; }
int sr_rt_window_readable(uint32_t at,uint32_t bytes) {
    for (auto range:ranges)
        if (at>=range.first && uint64_t{at}+bytes<=range.second) return true;
    return false;
}
void* sr_rt_guest_entry(uint32_t at) {
    auto i=std::lower_bound(entries.begin(),entries.end(),at,
        [](const auto& row,uint32_t pc){return row.first<pc;});
    return i!=entries.end() && i->first==at ? reinterpret_cast<void*>(i->second) : nullptr;
}
static uint32_t audit_vfp_layout;
uint32_t sr_rt_guest_vfp_layout(uint32_t) { return audit_vfp_layout; }
void audit_set_vfp_layout(uint32_t layout) { audit_vfp_layout=layout; }
sr_thread_context* sr_rt_thread_context_current() { return nullptr; }
int __android_log_print(int,const char*,const char* format,...) {
    va_list args; va_start(args,format);
    vsnprintf(error_text,sizeof(error_text),format,args); va_end(args); return 0;
}
const char* audit_error() { return error_text; }
unsigned audit_edit_kind() { return edit_kind; }
void* audit_start() {
    audit_window=static_cast<uint8_t*>(mmap(nullptr,size_t{1}<<32,
        PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0));
    if (audit_window==MAP_FAILED) audit_window=nullptr;
    return audit_window;
}
'''+IMAGE_HARNESS+r'''
int audit_load(uint32_t guest,uint64_t memsz,const void* data,size_t bytes) {
    if (!audit_window || bytes>memsz || uint64_t{guest}+memsz>(uint64_t{1}<<32)) return 0;
    std::memcpy(audit_window+guest,data,bytes);
    ranges.push_back({guest,uint64_t{guest}+memsz}); return 1;
}
int audit_bind(const void* map,size_t size,const void* facts,size_t fact_size,
               uintptr_t host,uint32_t guest,const uint32_t* guests,
               const uintptr_t* hosts,size_t count) {
    for (size_t i=0;i<count;++i) entries.push_back({guests[i],host+hosts[i]});
    std::sort(entries.begin(),entries.end());
    return sr_mod_patch_bind(map,size,host,guest,guests,hosts,count) &&
        sr_mod_patch_bind_facts(facts,fact_size);
}
uint64_t diagnostic_adapter(uint32_t,uint32_t,uint32_t,uint32_t) { return 0; }
uint32_t audit_token() { return sr_mod_patch_callout(diagnostic_adapter); }
int audit_patch(uint32_t offset,const void* before,const void* after,size_t size) {
    error_text[0]=0;
    edit_kind=0;
    audit_release_gap();
    if (!sr_rt_window_readable(bound_guest+offset,size) ||
        std::memcmp(audit_window+bound_guest+offset,before,size)) return -2;
    modframework::GamePatchPlan plan{};
    auto result=sr_mod_patch_resolve("game",offset,before,after,size,&plan);
    if (result!=MF_OK) return result ? result : -3;
    if (!plan.count) return -4;
    for (size_t i=0;i<plan.count;++i) {
        if (std::memcmp(plan.edits[i].address,plan.edits[i].expected_bytes,
                        plan.edits[i].byte_count)) return -5;
        edit_kind |= plan.edits[i].address == audit_window+bound_guest+offset ? 1U : 2U;
    }
    for (size_t i=0;i<plan.count;++i)
        std::memcpy(plan.edits[i].address,plan.edits[i].replacement_bytes,
                    plan.edits[i].byte_count);
    return 0;
}
int audit_literal(uint32_t offset,const void* before,const void* after,size_t size) {
    const uint32_t site=bound_guest+offset;
    if (offset>UINT32_MAX-bound_guest || size>UINT32_MAX-site)
        return -2;
    for (uint32_t at=site&~3u; uint64_t{at}<uint64_t{site}+size; at+=4) {
        Location location;
        if (locate(at,&location) || in_thumb(at) || in_thumb(at+2)) return -6;
        if (at==UINT32_MAX-3) break;
    }
    const int status=audit_patch(offset,before,after,size);
    // Reverting a literal should itself be an admitted patch.
    return status ? status : audit_patch(offset,after,before,size);
}
}
uintptr_t sr_mod_compat_import_host(uint32_t) { return 0; }
'''


def materialize_callback_words(values, token):
    """Keep complete compiler-typed callback words; reject mixed/torn words."""
    result = bytearray()
    callbacks = 0
    for at in range(0, len(values), 4):
        word = values[at:at+4]
        if any(isinstance(value, dict) for value in word):
            first = word[0]
            if (len(word) != 4 or not isinstance(first, dict)
                    or not first.get('callback') or not first.get('prototype')
                    or word != [dict(first, byte=i) for i in range(4)]):
                raise ValueError('COMPLETE_TYPED_CALLBACK_WORD_REQUIRED')
            result.extend(struct.pack('<I', token))
            callbacks += 1
        else:
            result.extend(bytes(word))
    return bytes(result), callbacks


def split_map(blob):
    _, version, runs, lengths, longs, _ = struct.unpack_from('<6I', blob)
    thumbs, cold = struct.unpack_from('<2I', blob, 24) if version >= 2 else (0, 0)
    size = (32 if version >= 2 else 24) + 20*runs + ((lengths+3)&~3) + 8*(longs+thumbs)
    size += cold*(20 if version >= 4 else 16 if version == 3 else 8)
    if version >= 6:
        entries, recipe_words = struct.unpack_from('<2I', blob, 32)
        size += 8 + 12 * entries + 4 * recipe_words
    decode_map(blob[:size])
    if len(blob) <= size:
        raise ValueError('QUALIFIED_PATCH_FACTS_REQUIRED')
    return blob[:size], blob[size:]


def literal_patch(value):
    """Parse a labelled source RVA and two equal-length byte strings."""
    try:
        label, offset, expected, replacement = value.split(':')
        rva = int(offset, 0)
        before, after = bytes.fromhex(expected), bytes.fromhex(replacement)
        if not label or not 0 <= rva < 2**32 or not 0 < len(before) == len(after) or before == after:
            raise ValueError
    except ValueError as exc:
        raise argparse.ArgumentTypeError('expected NAME:RVA:STOCK_HEX:REPLACEMENT_HEX (different, equal-length bytes)') from exc
    return dict(source=label, rva=rva, expected=before.hex(), replacement=list(after), literal=True)


def audit(game, source, code_map, header, reports, cpp, *, literals=(), launcher=None):
    text = header.read_text()
    table = re.search(r'sr_product_entries\[\]\s*=\s*\{(.*?)\};', text, re.S)
    base = re.search(r'sr_product_guest_base\s*=\s*(0x[0-9a-fA-F]+)', text)
    if table is None or base is None:
        raise ValueError('PRODUCT_ENTRY_TABLE_REQUIRED')
    entries = re.findall(r'\{(0x[0-9a-fA-F]+),\s*(0x[0-9a-fA-F]+)\}', table[1])
    if not entries:
        raise ValueError('PRODUCT_ENTRY_TABLE_EMPTY')
    guest_base = int(base[1], 16)
    guests = (ctypes.c_uint32*len(entries))(*(int(g,16) for g,_ in entries))
    hosts = (ctypes.c_size_t*len(entries))(*(int(h,16) for _,h in entries))
    patches = list(literals)
    for path in reports:
        report = json.loads(path.read_text())
        identity = report.pop('artifact_identity', None)
        if identity != stable_digest(report):
            raise ValueError('SOURCE_BUFFER_REPORT_CHANGED')
        if report.get('decision') != 'EXTRACTED_AWAITING_QUALIFICATION':
            raise ValueError('COMPLETE_SOURCE_BUFFER_REPORT_REQUIRED')
        patches.extend(report['declarations'])
    if not patches:
        raise ValueError('NONEMPTY_SOURCE_PATCH_COHORT_REQUIRED')
    if launcher is None:
        map_data, fact_data = split_map(code_map.read_bytes())
    else:
        map_data = embedded_map(launcher)
        decode_map(map_data)
        fact_data = embedded_block(launcher, 'sr_product_code_facts')
    map_buffer, fact_buffer = ctypes.create_string_buffer(map_data), ctypes.create_string_buffer(fact_data)
    loads = linked_loads(game)
    image_size = max(at+size for at,size,_ in loads)
    if image_size > 512*1024*1024:
        raise ValueError('DIAGNOSTIC_IMAGE_SIZE_REJECTED')
    image = bytearray(image_size)
    for at,_,data in loads:
        image[at:at+len(data)] = data
    with tempfile.TemporaryDirectory(prefix='sr-source-patch-audit-') as temporary:
        folder = Path(temporary)
        (folder/'android').mkdir()
        (folder/'android/log.h').write_text('#define ANDROID_LOG_ERROR 6\nextern "C" int __android_log_print(int,const char*,const char*,...);\n')
        (folder/'audit.cpp').write_text(HARNESS)
        library = folder/'audit.so'
        subprocess.run(['g++','-std=c++17','-shared','-fPIC','-O2',
            '-I'+str(folder),'-I'+str(cpp),
            '-I'+str(ROOT/'native/sr_hook'),'-I'+str(ROOT/'native/sr_runtime'),
            str(folder/'audit.cpp'),'-pthread','-o',str(library)],check=True,
            capture_output=True,text=True,timeout=90)
        native = ctypes.CDLL(str(library))
        native.audit_start.restype = ctypes.c_void_p
        native.audit_set_vfp_layout.argtypes = [ctypes.c_uint32]
        native.audit_set_vfp_layout(linked_vfp_layout(game, guest_base))
        if not native.audit_start():
            raise ValueError('DIAGNOSTIC_WINDOW_UNAVAILABLE')
        native.audit_load.argtypes = [ctypes.c_uint32,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_size_t]
        source_loads = []
        with source.open('rb') as stream:
            elf = ELFFile(stream)
            if elf['e_machine'] != 'EM_ARM' or elf.elfclass != 32:
                raise ValueError('ORIGINAL_ARM32_GAME_REQUIRED')
            for segment in elf.iter_segments():
                if segment['p_type'] == 'PT_LOAD':
                    data = segment.data()
                    source_loads.append((segment['p_vaddr'], len(data)))
                    if not native.audit_load(guest_base+segment['p_vaddr'],segment['p_memsz'],data,len(data)):
                        raise ValueError('ORIGINAL_GAME_WINDOW_LOAD_FAILED')
        native.audit_bind.argtypes = [ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,
            ctypes.c_size_t,ctypes.c_size_t,ctypes.c_uint32,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t]
        if not native.audit_bind(map_buffer,len(map_data),fact_buffer,len(fact_data),
                map_native_image(native,image),guest_base,guests,hosts,len(entries)):
            raise ValueError('QUALIFIED_MAP_AND_FACTS_BINDING_FAILED')
        native.audit_token.restype = ctypes.c_uint32
        token = native.audit_token()
        if not token:
            raise ValueError('DIAGNOSTIC_CALLBACK_REGISTRATION_FAILED')
        native.audit_error.restype = ctypes.c_char_p
        native.audit_edit_kind.restype = ctypes.c_uint
        native.audit_patch.argtypes = native.audit_literal.argtypes = [
            ctypes.c_uint32,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t]
        rows = []
        for patch in patches:
            before = bytes.fromhex(patch['expected'])
            after, callbacks = materialize_callback_words(patch['replacement'],token)
            if len(before) != len(after):
                raise ValueError('PATCH_SOURCE_BUFFER_SIZE_DIFFERS')
            rva = patch['rva']
            literal = patch.get('literal', False)
            if literal and not any(at <= rva and rva + len(before) <= at + size for at, size in source_loads):
                status, reason = -7, 'literal-not-file-backed'
            else:
                apply = native.audit_literal if literal else native.audit_patch
                status = apply(rva,before,after,len(before))
                reason = {-2: 'stock-bytes-mismatch', -6: 'literal-is-translated-code'}.get(
                    status, native.audit_error().decode(errors='replace') if status else '')
            kind = None if status else {1: 'guest-data', 2: 'host-code', 3: 'host-code-and-data'}[
                native.audit_edit_kind()]
            rows.append(dict(source=patch['source'],rva=rva,bytes=len(before),edit_kind=kind,
                callback_words=callbacks,decision='PASS' if not status else 'STOP',
                reason=reason or (str(status) if status else '')))
    return dict(decision='PASS' if all(row['decision']=='PASS' for row in rows) else 'STOP',
        scope='declared source patch admission',patches=rows,
        game_execution='NOT_RUN',callback_execution='NOT_RUN',
        callback_binding='compiler-typed words with diagnostic adapter')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('game','source','binding-header','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    product = parser.add_mutually_exclusive_group(required=True)
    product.add_argument('--code-map',type=Path,help='combined code map and source facts')
    product.add_argument('--launcher',type=Path,help='read the map and source facts from the linked libmodlauncher.so')
    parser.add_argument('--patch-report',type=Path,action='append',default=[])
    parser.add_argument('--literal',type=literal_patch,action='append',default=[],
        metavar='NAME:RVA:STOCK_HEX:REPLACEMENT_HEX',help='compare ARMv7 stock bytes and try both ARM64 patch directions')
    parser.add_argument('--mod-cpp-dir',type=Path,default=env_setting('ARMPORT_MOD_CPP_DIR'),
        help='mod frontend C++ sources (default: ARMPORT_MOD_CPP_DIR)')
    args = parser.parse_args()
    if args.mod_cpp_dir is None:
        parser.error('set ARMPORT_MOD_CPP_DIR or pass --mod-cpp-dir')
    if not (args.patch_report or args.literal):
        parser.error('specify --literal or --patch-report')
    if args.output.exists():
        parser.error('retain old evidence; use a fresh output')
    workflow = WorkflowProgress(args.output.with_suffix('.progress.json'),
        campaign='Warband actual source patch admission',stages=['Native source/map/facts admission'])
    with workflow.stage(workflow.stages[0]):
        result = audit(args.game,args.source,args.code_map,args.binding_header,args.patch_report,args.mod_cpp_dir,
                       literals=args.literal,launcher=args.launcher)
        args.output.write_text(json.dumps(result,indent=2)+'\n')
        counts = Counter(row['decision'] for row in result['patches'])
        print('source_patch_admission=%s pass=%d rejected=%d game_execution=NOT_RUN' %
            (result['decision'],counts['PASS'],counts['STOP']),flush=True)
        for row in result['patches']:
            if row['decision'] != 'PASS':
                print('rejected source=%s rva=%#x reason=%s' % (Path(row['source']).stem,row['rva'],row['reason']),flush=True)
        if result['decision'] != 'PASS':
            raise SystemExit(1)
