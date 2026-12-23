"""Relink immutable translations against a native launcher runtime owner.

The translation profile continues to describe guest image/table ownership.
This separate native link declaration owns no guest image and changes no
translation cache or accepted object identity.
"""
from __future__ import annotations

import copy
import re
import shlex
import shutil
from pathlib import Path

from elftools.elf.elffile import ELFFile

from .errors import InputError
from .io import read_json, write_json
from .io import tree_identity
from .sr_module import SR_DISPATCH_TRAMPOLINE
from .sr_product import (profile_from_manifest, product_link_order, render_device_settings, safe_library_name,
                         validate_product_profile)


def link_declaration(profile: dict, provider: str) -> dict:
    if not re.fullmatch(r'lib[A-Za-z0-9_+.-]+\.so', provider):
        raise InputError('SR_LAUNCHER_PROVIDER: invalid library name')
    names = {r['name'] for r in profile['libraries']}
    if provider in names:
        raise InputError('SR_LAUNCHER_PROVIDER: provider must be a native-only owner')
    libraries = copy.deepcopy(profile['libraries'])
    for row in libraries:
        row['dependencies'] = sorted(set(row['dependencies']) | {provider})
    declaration = dict(schema='armport_sr_launcher_integration_v1', runtime_owner=provider,
        libraries=[dict(name=provider, dependencies=[]), *libraries],
        translated_libraries=sorted(names), guest_table_ownership='PRESERVED',
        window='embedded-v1', game_execution='NOT_RUN')
    product_link_order(declaration)
    return declaration


def configure_launcher_integration(kit: Path, output: Path, provider='libmodlauncher.so', *,
                                   settings: dict | None = None) -> dict:
    """``settings`` is the current product profile; its device settings replace the
    kit's, which may predate them."""
    manifest = read_json(kit/'manifest.json')
    if (manifest.get('artifact_identity') != tree_identity(kit, exclude=('manifest.json',)) or
            not (kit/'native-integration.json').is_file() or not (kit/'translation-layout.json').is_file()):
        raise InputError('SR_LAUNCHER_PROVIDER: bound native kit with stable translation layout required')
    if output.exists():
        raise InputError('SR_LAUNCHER_PROVIDER: fresh integration required')
    profile = profile_from_manifest(manifest)
    if settings is not None:
        validate_product_profile(settings)
        if {r['name'] for r in settings['libraries']} != {r['name'] for r in profile['libraries']}:
            raise InputError('SR_LAUNCHER_PROVIDER: the product profile is for other libraries')
    declaration = link_declaration(profile, provider)
    if (kit/'launcher-integration.json').exists():
        previous = read_json(kit/'launcher-integration.json')
        if {k:v for k,v in previous.items() if k != 'caller_scoped_imports'} != declaration:
            raise InputError('SR_LAUNCHER_PROVIDER: existing ownership declaration differs')
    shutil.copytree(kit, output)
    root = Path(__file__).resolve().parents[2]
    shutil.copyfile(root/'native/sr_module/build-android.sh', output/'build-android.sh')
    from .sr_native_product import native_source_inventory
    for target, source in native_source_inventory(root).items():
        (output/target).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, output/target)
    from .sr_marshal import refresh_special_import_calls
    refresh_special_import_calls(output)
    declaration['caller_scoped_imports'] = 'native-got-v1'
    lines = ['# Generated from the validated native ownership declaration.', 'sr_build_product() {',
             '    sr_use_provider '+shlex.quote(provider)]
    rows = {r['name']:r for r in declaration['libraries']}
    for name in product_link_order(profile):
        row = rows[name]
        directory = 'libraries/'+safe_library_name(name)
        # Keep native JNI/export bindings, changing only runtime ownership.
        path = output/directory/'exports.map'
        exports = path.read_text().replace('        sr_rt_*;\n', '')
        if name == profile['runtime_owner']:
            for symbol in ('sr_window_base', 'sr_guest_base', 'sr_guest_to_host', 'sr_host_to_guest'):
                if symbol+';' not in exports:
                    raise InputError('SR_LAUNCHER_PROVIDER: original lookup exports missing')
        path.write_text(exports)
        args = (name, row['tag'], safe_library_name(name), ' '.join(row['dependencies']),
                ' '.join('-l'+n for n in row['android_libraries']), '0',
                str(int(name == profile['runtime_owner'] or name in profile['lookup_owners'])),
                str(int(name == profile['boundary_owner'])), directory+'/exports.map')
        lines.append('    sr_link_owner '+' '.join(shlex.quote(a) for a in args))
    lines += ['}', 'sr_product_library_count='+str(len(rows)),
              *render_device_settings(settings if settings is not None else profile), '']
    (output/'product-build.conf').write_text('\n'.join(lines))
    (output/'sr-runtime-provider.h').write_text('#pragma once\n#define SR_RUNTIME_PROVIDER "'+provider+'"\n')
    write_json(output/'launcher-integration.json', declaration)
    manifest['native_runtime_owner'] = provider
    manifest['artifact_identity'] = tree_identity(output, exclude=('manifest.json',))
    write_json(output/'manifest.json', manifest)
    return declaration


def audit_launcher_libraries(libraries: Path, declaration: dict, *, host: bool = True) -> dict:
    """Reject missing services, duplicate owners and accidental loader edges.

    ``host=False`` audits a link-only provider (runtime services only); the
    embedded window and host bindings are then checked by the real host link.
    """
    provider = declaration['runtime_owner']
    rows = {r['name']:r for r in declaration['libraries']}
    if provider not in rows or rows[provider]['dependencies']:
        raise InputError('SR_LAUNCHER_AUDIT: invalid provider dependency graph')
    product_link_order(declaration)
    definitions, imports, needed = {}, {}, {}
    for name in rows:
        with (libraries/name).open('rb') as stream:
            elf = ELFFile(stream)
            if elf['e_machine'] != 'EM_AARCH64' or elf['e_type'] != 'ET_DYN':
                raise InputError('SR_LAUNCHER_AUDIT: native architecture differs')
            symbols = list(elf.get_section_by_name('.dynsym').iter_symbols())
            definitions[name] = {s.name for s in symbols if s['st_shndx'] != 'SHN_UNDEF'}
            imports[name] = {s.name for s in symbols if s['st_shndx'] == 'SHN_UNDEF'
                             and s['st_info']['bind'] != 'STB_WEAK' and s.name.startswith('sr_rt_')}
            dynamic = list(elf.get_section_by_name('.dynamic').iter_tags())
            needed[name] = {t.needed for t in dynamic if t.entry.d_tag == 'DT_NEEDED'}
            sonames = [t.soname for t in dynamic if t.entry.d_tag == 'DT_SONAME']
            if sonames != [name] or needed[name] & set(rows) != set(rows[name]['dependencies']):
                raise InputError('SR_LAUNCHER_AUDIT: SONAME or dependency graph differs '+name)
            if any(n.startswith('libsr') for n in needed[name]):
                raise InputError('SR_LAUNCHER_AUDIT: separate SR dependency '+name)
            if name == provider and host:
                audit_embedded_window(elf)
    services = {n for n in definitions[provider] if n.startswith('sr_rt_')}
    required = {'sr_rt_register', 'sr_rt_process_runtime', 'sr_rt_window_base', 'sr_rt_call_guest',
                'sr_rt_marshal_handle_resolve', 'sr_rt_marshal_handle_create', 'sr_rt_marshal_file_close',
                'sr_rt_export_activity_wait_created', 'sr_rt_hle_thread_create'}
    if declaration.get('caller_scoped_imports') == 'native-got-v1':
        required.add('sr_rt_marshal_dispatch_import')
    required |= {'sr_rt_'+n for n in ('thread_context_current', 'heap_malloc', 'heap_memalign',
                 'heap_realloc', 'heap_free', 'window_readable', 'window_writable', 'window_commit', 'window_release')}
    if host:
        required |= {'sr_mod_launcher_bind_'+n for n in ('memory', 'game', 'handles', 'creation', 'threads')}
        required |= {'Java_com_taleworlds_mbwarband_game_NativeCompatibility_'+n
                     for n in ('loadHost', 'bindGame', 'lastError')}
    if not required <= definitions[provider]:
        raise InputError('SR_LAUNCHER_AUDIT: provider services missing')
    for name in rows:
        if name != provider and any(n.startswith('sr_rt_') for n in definitions[name]):
            raise InputError('SR_LAUNCHER_AUDIT: duplicate runtime owner '+name)
        if not imports[name] <= services:
            raise InputError('SR_LAUNCHER_AUDIT: unresolved runtime services '+name)
    return dict(decision='PASS', libraries=len(rows), runtime_owners=1,
                runtime_services=len(services), separate_sr_dependencies=0, game_execution='NOT_RUN')


def audit_embedded_window(elf: ELFFile) -> None:
    symbols = {s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols()}
    base = symbols.get('sr_embedded_window_base')
    low, high = symbols.get('sr_embedded_native_start'), symbols.get('sr_embedded_native_end')
    if base != 0x10000 or low != 0x1020000 or high is None or not low < high < 0x10010000 or high % 65536:
        raise InputError('SR_LAUNCHER_AUDIT: embedded window bounds')
    loads = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
    if not loads or max(s['p_vaddr']+s['p_memsz'] for s in loads) != 0x100030000:
        raise InputError('SR_LAUNCHER_AUDIT: embedded window reservation')
    previous = 0
    for s in loads:
        start, end = s['p_vaddr'], s['p_vaddr']+s['p_memsz']
        if start < previous or s['p_align'] < 65536 or s['p_flags'] & 3 == 3:
            raise InputError('SR_LAUNCHER_AUDIT: overlapping, unaligned or writable code segments')
        previous = (end+65535) & ~65535
        if s['p_filesz'] and start != 0 and not low <= start < high:
            raise InputError('SR_LAUNCHER_AUDIT: file bytes outside native region')
    pairs = (('native_start','ro_end'), ('rx_start','rx_end'),
             ('relro_start','relro_end'), ('rw_start','native_end'))
    spans = [(symbols.get('sr_embedded_'+a), symbols.get('sr_embedded_'+b)) for a,b in pairs]
    if any(a is None or b is None or a >= b for a,b in spans):
        raise InputError('SR_LAUNCHER_AUDIT: native permission spans')
    # Prove separation for every possible 4 KiB and 16 KiB Android load bias.
    for bias in range(0,65536,4096):
        previous=low
        for a,b in spans:
            start=(a+bias)&~65535; end=(b+bias+65535)&~65535
            if start < previous:
                raise InputError('SR_LAUNCHER_AUDIT: permission spans share a guest granule')
            previous=end
    padding={'.sr_window_low','.sr_window_tail','.sr_pad_ro','.sr_pad_rx','.sr_pad_relro'}
    for section in elf.iter_sections():
        if section['sh_flags'] & 2 and section.name not in padding and section['sh_size']:
            start, end=section['sh_addr'],section['sh_addr']+section['sh_size']
            owners=[i for i,(a,b) in enumerate(spans) if a <= start < end <= b]
            if (len(owners) != 1 or (section['sh_flags'] & 4 and owners[0] != 1)
                    or (section['sh_flags'] & 1 and owners[0] not in (2,3))):
                raise InputError('SR_LAUNCHER_AUDIT: native section outside its permission span')
    relro=[s for s in elf.iter_segments() if s['p_type']=='PT_GNU_RELRO']
    if len(relro)!=1 or not spans[2][0] <= relro[0]['p_vaddr'] < relro[0]['p_vaddr']+relro[0]['p_memsz'] <= spans[2][1]:
        raise InputError('SR_LAUNCHER_AUDIT: native RELRO extent')


def rebind_import_header(header: str, before: dict, after: dict) -> tuple[str, int]:
    """Keep source import proof, rebinding only its verified native route.

    Dispatch values are (ISA, kind, host offset). Primary entry coordinates
    also bind the instruction map and must remain identical.
    """
    entries = re.search(r'(sr_product_entries\[\] = \{\n)(.*?)(\n\};)', header, re.S)
    imports = re.search(r'(sr_product_import_calls\[\] = \{\n)(.*?)(\n\};)', header, re.S)
    if not entries or not imports:
        raise InputError('SR_LAUNCHER_BINDING: generated binding tables required')
    for line in entries[2].splitlines():
        match = re.fullmatch(r'\{(0x[0-9a-f]+), (0x[0-9a-f]+)\},', line)
        if not match:
            raise InputError('SR_LAUNCHER_BINDING: unsupported entry row')
        guest, host = (int(v, 16) for v in match.groups())
        old, new = before.get(guest & ~1), after.get(guest & ~1)
        isa = 2 if guest & 1 else 1
        if not old or not new or not old[0] & isa or old != new or old[2] != host:
            raise InputError('SR_LAUNCHER_BINDING: primary entry changed or stale')
    lines, changed = [], 0
    for line in imports[2].splitlines():
        match = re.fullmatch(r'\{(0x[0-9a-f]+), (0x[0-9a-f]+), (0x[0-9a-f]+)\},', line)
        if not match:
            raise InputError('SR_LAUNCHER_BINDING: unsupported import row')
        source, target, host = (int(v, 16) for v in match.groups())
        old, new = before.get(target), after.get(target)
        if (not old or not new or old[2] != host or old[:2] != new[:2]
                or not old[0] & 1 or old[1] != SR_DISPATCH_TRAMPOLINE or new[2] <= 0):
            raise InputError('SR_LAUNCHER_BINDING: import route changed or stale')
        changed += host != new[2]
        lines.append('{%s, %s, %s},' % (hex(source), hex(target), hex(new[2])))
    return header[:imports.start(2)]+'\n'.join(lines)+header[imports.end(2):], changed


def verified_dispatch(path: Path, plan: dict, library: str) -> dict:
    from .sr_mod_imports import linked_import_dispatch
    from .sr_patch import _Elf
    symbols = {}
    with path.open('rb') as stream:
        for symbol in ELFFile(stream).get_section_by_name('.symtab').iter_symbols():
            if symbol['st_info']['type'] == 'STT_FUNC' and symbol['st_shndx'] != 'SHN_UNDEF' and symbol['st_size']:
                symbols.setdefault(symbol.name, []).append(symbol['st_value'])
    return linked_import_dispatch(_Elf(path, machine='EM_AARCH64', bits=64),
        plan['trampolines'], library=library, symbols=symbols)
