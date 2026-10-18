"""Keep accepted translated code independent of native diagnostic layout.

Undefined branch targets get one tail-branch veneer each. The linker places
these immediately after page-aligned translated text, then its EH descriptors.
Native code and PLT precede that island; variable tables follow it. Accepted
objects are neither edited nor reassembled.
"""
from __future__ import annotations

import re
import shutil
from bisect import bisect_right
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.sr_aarch64_literals import local_literal_references, mapping_data_ranges
from armport.io import read_json, write_json
from armport.sr_module import _tree_identity
from armport.sr_product import safe_library_name


LINKER_SCRIPT = """SECTIONS {
  .text.sr_native : {
    *(EXCLUDE_FILE (*text-begin.o *translated.o *text-end.o *sr_translation_veneers.o) .text .text.*)
  }
  .plt : { *(.plt) *(.iplt) }
  .text ALIGN(CONSTANT(MAXPAGESIZE)) : {
    *text-begin.o(.text)
    *translated.o(.text)
    *text-end.o(.text)
    *sr_translation_veneers.o(.text)
  }
  .data.rel.ro ALIGN(CONSTANT(MAXPAGESIZE)) : {
    *translated.o(.data.rel.ro.sr_eh)
    *(.data.rel.ro .data.rel.ro.*)
  }
} INSERT BEFORE .fini_array;
"""

GOT_LINKER_SCRIPT = LINKER_SCRIPT.replace(
    '    *(.data.rel.ro .data.rel.ro.*)',
    '  }\n  .got : { *(.got) *(.igot) }\n  .data.rel.ro : {\n'
    '    *(.data.rel.ro .data.rel.ro.*)')


def branch_targets(translated: Path) -> list[str]:
    """Validate supported stable references and return branch veneer targets."""
    return _stable_references(translated)[0]


def _stable_references(translated: Path) -> tuple[list[str], bool]:
    """Validate stable references and collect undefined branch destinations.

    The build links translated.o before native objects. Its GOT entries therefore
    occupy the fixed prefix immediately following translated EH data; native GOT
    entries and native RELRO data may grow after that prefix. Disable linker
    relaxation so symbol definitions cannot change these instruction forms.
    """
    names = set()
    uses_got = False
    with translated.open('rb') as stream:
        elf = ELFFile(stream)
        if elf['e_machine'] != 'EM_AARCH64' or elf['e_type'] != 'ET_REL':
            raise InputError('SR_STABLE_LAYOUT: AArch64 relocatable object required')
        text = elf.get_section_by_name('.text')
        symbol_table = elf.get_section_by_name('.symtab')
        if text is None or symbol_table is None:
            raise InputError('SR_STABLE_LAYOUT: translated text symbols required')
        text_index = elf.get_section_index('.text')
        data_ranges = mapping_data_ranges(symbol_table.iter_symbols(), text_index, text['sh_size'])
        data_starts = [start for start, _ in data_ranges]
        def is_data(addend):
            index = bisect_right(data_starts, addend)-1
            return index >= 0 and addend < data_ranges[index][1]
        for section in elf.iter_sections():
            if section['sh_type'] not in {'SHT_RELA', 'SHT_REL'}:
                continue
            target = elf.get_section(section['sh_info'])
            if not target['sh_flags'] & 4:
                continue
            if target.name != '.text':
                raise InputError('SR_STABLE_LAYOUT: unsupported translated code section')
            symbols = elf.get_section(section['sh_link'])
            got = {}
            local_relocations = []
            required_literals = []
            for relocation in section.iter_relocations():
                symbol = symbols.get_symbol(relocation['r_info_sym'])
                kind = relocation['r_info_type']
                offset = relocation['r_offset']
                if section['sh_type'] != 'SHT_RELA' or offset < 0 or offset % 4 or offset+4 > text['sh_size']:
                    raise InputError('SR_STABLE_LAYOUT: unsupported code relocation offset or format')
                local_relocations.append((offset, kind, symbol.name, symbol['st_shndx'],
                                          symbol['st_info']['type'], relocation['r_addend']))
                if kind in (311, 312):
                    uses_got = True
                    offset = relocation['r_offset']
                    if (section['sh_type'] != 'SHT_RELA'
                            or symbol['st_shndx'] != 'SHN_UNDEF'
                            or relocation['r_addend'] != 0
                            or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', symbol.name)
                            or symbol.name.startswith(('__wrap_', '__real_'))
                            or offset % 4 or offset + 4 > target['sh_size']
                            or offset in got):
                        raise InputError('SR_STABLE_LAYOUT: unsupported GOT relocation')
                    got[offset] = (kind, relocation['r_info_sym'])
                    continue
                if kind in (286, 299):
                    index = symbol['st_shndx']
                    addend = relocation.entry.get('r_addend', 0)
                    if (section['sh_type'] != 'SHT_RELA' or not isinstance(index, int)
                            or elf.get_section(index).name != '.text'
                            or symbol['st_info']['type'] != 'STT_SECTION'
                            or not is_data(addend)):
                        raise InputError('SR_STABLE_LAYOUT: unsupported local literal target')
                    required_literals.append((offset, kind))
                    continue
                if kind not in (282, 283, 275, 277):
                    raise InputError('SR_STABLE_LAYOUT: unsupported code relocation kind=' + str(kind))
                if symbol['st_shndx'] == 'SHN_UNDEF':
                    if (kind not in (282, 283) or relocation.entry.get('r_addend', 0) != 0
                            or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', symbol.name)
                            or symbol.name.startswith(('__wrap_', '__real_'))):
                        raise InputError('SR_STABLE_LAYOUT: unsupported undefined relocation')
                    names.add(symbol.name)
                elif kind in (275, 277):
                    index = symbol['st_shndx']
                    if not isinstance(index, int) or elf.get_section(index).name not in {
                            '.text', '.data.rel.ro.sr_eh'}:
                        raise InputError('SR_STABLE_LAYOUT: unsupported addressed section')
                    if kind == 275 and index == text_index and is_data(relocation['r_addend']):
                        required_literals.append((offset, kind))
                else:
                    index = symbol['st_shndx']
                    if not isinstance(index, int) or elf.get_section(index).name != '.text':
                        raise InputError('SR_STABLE_LAYOUT: unsupported defined branch target')
            code = target.data() if got else b''
            for offset, (kind, symbol) in got.items():
                page = offset if kind == 311 else offset - 4
                if (got.get(page) != (311, symbol)
                        or got.get(page + 4) != (312, symbol)):
                    raise InputError('SR_STABLE_LAYOUT: unsupported GOT instruction pair')
                adrp = int.from_bytes(code[page:page + 4], 'little')
                load = int.from_bytes(code[page + 4:page + 8], 'little')
                if (adrp & 0x9f000000 != 0x90000000
                        or load & 0xffc00000 != 0xf9400000
                        or adrp & 31 == 31 or (load >> 5) & 31 != adrp & 31):
                    raise InputError('SR_STABLE_LAYOUT: unsupported GOT instruction pair')
            if required_literals:
                proved = local_literal_references(target.data(), local_relocations, text_index, data_ranges)
                if any(reference not in proved for reference in required_literals):
                    raise InputError('SR_STABLE_LAYOUT: unsupported local literal load pair')
        symbols = elf.get_section_by_name('.symtab')
        if symbols is None:
            raise InputError('SR_STABLE_LAYOUT: object symbols required')
        wrappers = {'__wrap_' + n for n in names}
        if any(s.name in wrappers for s in symbols.iter_symbols()):
            raise InputError('SR_STABLE_LAYOUT: veneer symbol collision')
    return sorted(names), uses_got


def write_layout_assets(kit: Path, libraries: list[str], *, targets: dict | None = None) -> dict:
    """Populate a new configuration before publishing its boundary identity."""
    rows = []
    uses_got = False
    for library in libraries:
        directory = kit / 'libraries' / safe_library_name(library)
        names, got = (targets[library] if targets is not None else
                      _stable_references(directory / 'translated.o'))
        uses_got |= got
        lines = ['.arch armv8-a', '.text', '.p2align 2']
        for name in names:
            label = '__wrap_' + name
            lines += [f'.global {label}', f'.hidden {label}', f'.type {label}, %function',
                      f'{label}:', f'    b __real_{name}', f'.size {label}, .-{label}']
        lines += ['.section .note.GNU-stack,"",%progbits', '']
        (directory / 'sr_translation_veneers.S').write_text('\n'.join(lines))
        (directory / 'sr_translation_wrap.rsp').write_text(
            ('-Wl,--no-relax\n' if got else '') +
            ''.join(f'-Wl,--wrap={name}\n' for name in names))
        rows.append(dict(library=library, branch_targets=len(names)))
    (kit / 'sr_translation_layout.ld').write_text(GOT_LINKER_SCRIPT if uses_got else LINKER_SCRIPT)
    report = dict(schema='armport_sr_stable_translation_layout_v1', decision='GENERATED',
                  libraries=rows, translated_objects='PRESERVED',
                  alignment='Android max-page-size', gate='exact linked byte equality required')
    write_json(kit / 'translation-layout.json', report)
    return report


def integrate_stable_layout(kit: Path, output: Path) -> dict:
    """Derive a fresh configured boundary; leave all earlier evidence untouched."""
    manifest = read_json(kit / 'manifest.json')
    if (manifest.get('build_configuration') not in {'product', 'diagnostic'}
            or manifest.get('artifact_identity') != _tree_identity(kit, exclude=('manifest.json',))):
        raise InputError('SR_STABLE_LAYOUT: bound explicit configuration required')
    if output.exists():
        raise InputError('SR_STABLE_LAYOUT: fresh output required')
    # Preflight before copying or publishing output, once per library.
    targets = {library: _stable_references(kit / 'libraries' / safe_library_name(library) / 'translated.o')
               for library in manifest['libraries']}
    shutil.copytree(kit, output)
    (output / 'manifest.json').unlink()
    report = write_layout_assets(output, manifest['libraries'], targets=targets)
    root = Path(__file__).resolve().parents[2]
    shutil.copyfile(root / 'native/sr_module/build-android.sh', output / 'build-android.sh')
    manifest['stable_translation_layout'] = True
    manifest['artifact_identity'] = _tree_identity(output, exclude=('manifest.json',))
    write_json(output / 'manifest.json', manifest)
    return report
