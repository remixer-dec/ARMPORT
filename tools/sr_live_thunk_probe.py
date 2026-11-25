#!/usr/bin/env python3
"""Prepare a diagnostic driver for an actual linked product thunk on Android.

The product libraries are loaded unchanged. Invalid handles enter their normal
fail-closed path; the supplied guest LR names a source-proved import call.
This tests fatal attribution, not execution or promotion of that caller.
"""
import argparse
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection
from armport.extract_elf import collect_plt_symbols
from armport.sr_decode import decode
from armport.sr_import_veneers import prove_import_veneer
from armport.sr_symbolizer import load_symbolizer_artifact


DRIVER = r'''
#define _GNU_SOURCE
#include "sr_runtime.h"
#include "probe-plan.h"
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

extern void sr_probe_invoke(void *, struct sr_thread_context *, void *, uint32_t);
static void *required(void *handle, const char *name) {
    void *value = dlsym(handle, name);
    if (!value) { fprintf(stderr, "PROBE_SYMBOL_MISSING %s\n", name); exit(3); }
    return value;
}
int main(int argc, char **argv) {
    if (argc != 2) return 64;
    char path[4096];
    if (snprintf(path, sizeof(path), "%s/libfmodex.so", argv[1]) >= (int)sizeof(path)) return 65;
    void *runtime = dlopen(path, RTLD_NOW | RTLD_GLOBAL);
    if (!runtime) { fprintf(stderr, "PROBE_DLOPEN_RUNTIME %s\n", dlerror()); return 2; }
    if (snprintf(path, sizeof(path), "%s/libMBExpMobile.so", argv[1]) >= (int)sizeof(path)) return 65;
    void *product = dlopen(path, RTLD_NOW | RTLD_GLOBAL);
    if (!product) { fprintf(stderr, "PROBE_DLOPEN_PRODUCT %s\n", dlerror()); return 2; }
    Dl_info info;
    if (!dladdr(required(product, "ANativeActivity_onCreate"), &info)) return 3;
    struct sr_thread_context *(*context_current)(void) = required(runtime, "sr_rt_thread_context_current");
    void *(*window_base)(void) = required(runtime, "sr_rt_window_base");
    struct sr_thread_context *context = context_current();
    void *window = window_base();
    if (!context || !window) return 4;
    fprintf(stderr, "PROBE_READY thunk=sr_thunk_eglSwapBuffers guest_lr=0x%08x injection=invalid_handles\n", SR_PROBE_LR);
    fflush(stderr);
    sr_probe_invoke((char *)info.dli_fbase + SR_PROBE_THUNK, context, window, SR_PROBE_LR);
    return 5;
}
'''

INVOKER = r'''
#include "sr_runtime.h"
    .text
    .p2align 2
    .global sr_probe_invoke
    .type sr_probe_invoke, %function
sr_probe_invoke:
    stp x29, x30, [sp, #-32]!
    stp x27, x28, [sp, #16]
    mov x29, sp
    mov x16, x0
    mov x15, x1
    mov x28, x2
    mov w10, w3
    ldr w27, [x15, #SR_CTX_GUEST_SP]
    mov w0, #-1
    mov w1, #-1
    blr x16
    ldp x27, x28, [sp, #16]
    ldp x29, x30, [sp], #32
    ret
    .size sr_probe_invoke, .-sr_probe_invoke
'''


def prepare(config, libraries, map_path, output):
    if output.exists():
        raise ValueError('NEW_THUNK_PROBE_NAMESPACE_REQUIRED')
    settings = json.loads(config.read_text())
    artifact = load_symbolizer_artifact(map_path)
    if artifact['build_id'] != settings['build_id']:
        raise ValueError('PROBE_MAP_BUILD_MISMATCH')
    owner = next(v for v in artifact['libraries'] if v['library'] == 'libMBExpMobile.so')
    with (libraries / owner['library']).open('rb') as stream:
        elf = ELFFile(stream)
        symbols = [s for s in elf.get_section_by_name('.symtab').iter_symbols()
                   if s.name == 'sr_thunk_eglSwapBuffers' and s['st_size'] > 0
                   and s['st_info']['type'] == 'STT_FUNC']
        if len(symbols) != 1:
            raise ValueError('PROBE_THUNK_EXTENT_AMBIGUOUS')
        thunk = int(symbols[0]['st_value'])
    with Path(settings['mb_source']).open('rb') as stream:
        plts = collect_plt_symbols(ELFFile(stream), RelocationSection, SymbolTableSection)
    image = Path(settings['prelink_dir']) / 'libMBExpMobile.so.srimg'
    facts = json.loads(image.with_name(image.name + '.json').read_text())
    base = facts['guest_base']; data = image.read_bytes()
    contents = {base + offset: data[offset:offset + 4096] for offset in range(0, len(data), 4096)}
    # The ARM32 prelink ledger and native dispatch kit have distinct import
    # slots. Prove the source veneer against its own original ledger binding.
    bindings = [v for v in json.loads(Path(settings['boundary_ledger']).read_text())['bindings']
                if v['symbol'] == 'eglSwapBuffers' and v['class'] == 'IMPORT']
    if len(bindings) != 1:
        raise ValueError('PROBE_SOURCE_IMPORT_BINDING_AMBIGUOUS')
    target = bindings[0]['guest_address']
    entries = {base + address for address, name in plts.items() if name == 'eglSwapBuffers'}
    for entry in entries:
        prove_import_veneer(contents, entry, target)
    calls = []
    for row in owner['instructions']:
        if row.get('instruction') != 'bl' or row.get('isa') != 'A32':
            continue
        instruction = decode('A32', bytes.fromhex(row['encoding']), row['guest_pc'])
        control = instruction.control
        if control and control.kind == 'call' and control.target and control.target.address in entries:
            pc = row['guest_pc']; encoding = bytes.fromhex(row['encoding'])
            if data[pc-base:pc-base+len(encoding)] != encoding:
                raise ValueError('PROBE_SOURCE_CALL_BYTES_DIFFER')
            calls.append(row)
    if not calls:
        raise ValueError('PROBE_SOURCE_PROVED_IMPORT_CALL_ABSENT')
    row = min(calls, key=lambda r: r['guest_pc']); lr = row['guest_pc'] + row['size']
    output.mkdir()
    (output / 'driver.c').write_text(DRIVER)
    (output / 'invoke.S').write_text(INVOKER)
    (output / 'probe-plan.h').write_text(f'#define SR_PROBE_THUNK {thunk}UL\n#define SR_PROBE_LR {lr}U\n')
    plan = dict(build_id=settings['build_id'], configuration='diagnostic driver, unchanged product DSOs',
                native_symbol='sr_thunk_eglSwapBuffers', thunk_vaddr=thunk, guest_lr=lr,
                guest_call_site=row['guest_pc'], source_proved_callers=len(calls),
                injection='invalid EGL handles; supplied LR from real ARM32 import call',
                expected_fatal='SR_HANDLE_INVALID', promotion='NONE')
    (output / 'plan.json').write_text(json.dumps(plan, indent=2) + '\n')
    print(f"thunk_probe=PREPARED build={settings['build_id']} source_proved_callers={len(calls)} product_bytes=UNCHANGED promotion=NONE")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('config', 'libraries', 'map', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    a = p.parse_args()
    prepare(a.config, a.libraries, a.map, a.output)


if __name__ == '__main__':
    main()
