"""Call-only import coordinates proved from source PLT/GOT and product thunks.

Hook maps remain unchanged. A source import stub is callable only when its
frozen bytes name the ledger binding and the matching importer-owned thunk
exists in the admitted native artifact.
"""
from pathlib import Path
import json
import struct

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection

from .extract_elf import collect_plt_symbols
from .sr_import_veneers import prove_import_veneer
from .sr_module import SR_RUNTIME_ABI_VERSION, SR_DISPATCH_TRAMPOLINE, SR_ISA_ARM
from .sr_patch import _Elf


def import_call_rows(plts, *, library, guest_base, contents, bindings, trampolines, symbols, dispatch):
    rows = []
    for source, item in source_imports(plts, library=library, guest_base=guest_base,
                                        contents=contents, bindings=bindings, trampolines=trampolines):
        addresses = symbols.get(item['thunk_symbol'], ())
        if len(addresses) != 1 or addresses[0] <= 0:
            raise ValueError('PRODUCT_IMPORT_NATIVE_THUNK_REQUIRED')
        route = dispatch.get(int(item['guest_address']))
        if route is None or route[1] != SR_DISPATCH_TRAMPOLINE or not route[0] & SR_ISA_ARM or route[2] <= 0:
            raise ValueError('PRODUCT_IMPORT_LINKED_DISPATCH_REQUIRED')
        rows.append(dict(source_guest=source, target_guest=int(item['guest_address']),
                         host_offset=route[2]))
    return rows


def source_imports(plts, *, library, guest_base, contents, bindings, trampolines):
    source_targets = {}
    for item in bindings:
        if item['class'] != 'IMPORT':
            continue
        name = item['symbol']
        target = int(item['guest_address'])
        if name in source_targets and source_targets[name] != target:
            raise ValueError('PRODUCT_IMPORT_SOURCE_AMBIGUOUS')
        source_targets[name] = target
    targets = {}
    for item in trampolines:
        if item['image'] != library:
            continue
        if item['symbol'] in targets:
            raise ValueError('PRODUCT_IMPORT_THUNK_AMBIGUOUS')
        target = int(item['guest_address'])
        if not target or target & 3 or item['size'] <= 0:
            raise ValueError('PRODUCT_IMPORT_THUNK_INVALID')
        targets[item['symbol']] = item
    for offset, name in sorted(plts.items()):
        # No guesses for imports outside the admitted product boundary.
        if name not in source_targets or name not in targets:
            continue
        source = guest_base + offset
        if not 0 <= source < 2**32:
            raise ValueError('PRODUCT_IMPORT_SOURCE_RANGE')
        prove_import_veneer(contents, source, source_targets[name])
        yield source, targets[name]


def prove_thunk_route(linked, host, native):
    """A final linker veneer must branch to the declared import thunk exactly."""
    seen = set()
    for _ in range(8):
        linked.read(host, 4, execute=True)
        if host == native:
            return
        if host in seen:
            break
        seen.add(host)
        instruction = int.from_bytes(linked.read(host, 4, execute=True), 'little')
        if instruction & 0xfc000000 != 0x14000000:
            break
        immediate = instruction & 0x3ffffff
        if immediate & 0x2000000:
            immediate -= 0x4000000
        host += immediate * 4
    raise ValueError('PRODUCT_IMPORT_LINKER_ROUTE_UNPROVED')


def linked_import_dispatch(linked, trampolines, *, library, symbols):
    root = linked.symbols.get('sr_library_tables')
    anchor = linked.symbols.get('sr_library_tables_anchor')
    table = linked.symbols.get('sr_library_tables_dispatch')
    if root is None or anchor is None or table is None or root[1] != 176:
        raise ValueError('PRODUCT_IMPORT_RUNTIME_TABLE_REQUIRED')
    header = linked.read(root[0], root[1])
    # Fixed LP64 runtime ABI fields, also checked by the diagnostic map auditor.
    count = struct.unpack_from('<I', header, 104)[0]
    if (struct.unpack_from('<I', header)[0] != SR_RUNTIME_ABI_VERSION or not 0 < count <= 2**20 or
            linked.local_pointer(root[0]+112) != table[0] or
            linked.local_pointer(root[0]+160) != anchor[0]):
        raise ValueError('PRODUCT_IMPORT_RUNTIME_TABLE_BINDING')
    records = struct.iter_unpack('<IHH i', linked.read(table[0], count*12))
    dispatch = {}
    previous = -1
    for guest, isa, kind, relative in records:
        if guest <= previous or guest & 1 or isa not in (1, 2, 3) or kind not in (1, 2, 3, 4):
            raise ValueError('PRODUCT_IMPORT_RUNTIME_DISPATCH_INVALID')
        previous = guest
        dispatch[guest] = (isa, kind, anchor[0]+relative)
    for item in trampolines:
        if item['image'] != library:
            continue
        addresses = symbols.get(item['thunk_symbol'], ())
        route = dispatch.get(int(item['guest_address']))
        if len(addresses) != 1 or route is None or route[1] != SR_DISPATCH_TRAMPOLINE or not route[0] & SR_ISA_ARM:
            raise ValueError('PRODUCT_IMPORT_LINKED_DISPATCH_REQUIRED')
        prove_thunk_route(linked, route[2], addresses[0])
    return dispatch


def product_import_inputs(configuration):
    library = 'libMBExpMobile.so'
    image_path = Path(configuration['prelink_dir']) / (library + '.srimg')
    image = json.loads(image_path.with_name(image_path.name + '.json').read_text())
    ledger = json.loads(Path(configuration['boundary_ledger']).read_text())
    plan = json.loads((Path(configuration['thunk_kit']) / 'thunk-plan.json').read_text())
    if plan['boundary_ledger_id'] != ledger['boundary_ledger_id']:
        raise ValueError('PRODUCT_IMPORT_LEDGER_MISMATCH')
    data = image_path.read_bytes()
    base = image['guest_base']
    if image['rva_low'] != 0 or len(data) != image['image_bytes']:
        raise ValueError('PRODUCT_IMPORT_SOURCE_IMAGE_EXTENT')
    contents = {base + offset: data[offset:offset+4096] for offset in range(0, len(data), 4096)}
    with Path(configuration['mb_source']).open('rb') as stream:
        elf = ELFFile(stream)
        if elf.elfclass != 32 or elf['e_machine'] != 'EM_ARM':
            raise ValueError('PRODUCT_IMPORT_SOURCE_ARCHITECTURE')
        plts = collect_plt_symbols(elf, RelocationSection, SymbolTableSection)
    return plts, dict(library=library, guest_base=base, contents=contents,
                      bindings=ledger['bindings'], trampolines=plan['trampolines'])


def product_import_calls(configuration, libraries):
    plts, inputs = product_import_inputs(configuration)
    library = inputs['library']
    symbols = {}
    with (Path(libraries) / library).open('rb') as stream:
        elf = ELFFile(stream)
        table = elf.get_section_by_name('.symtab')
        if table is None:
            raise ValueError('PRODUCT_IMPORT_NATIVE_SYMBOLS_REQUIRED')
        for symbol in table.iter_symbols():
            if symbol['st_info']['type'] == 'STT_FUNC' and symbol['st_shndx'] != 'SHN_UNDEF' and symbol['st_size']:
                symbols.setdefault(symbol.name, []).append(int(symbol['st_value']))
    linked = _Elf(Path(libraries) / library, machine='EM_AARCH64', bits=64)
    dispatch = linked_import_dispatch(linked, inputs['trampolines'], library=library, symbols=symbols)
    return import_call_rows(plts, **inputs, symbols=symbols, dispatch=dispatch)
