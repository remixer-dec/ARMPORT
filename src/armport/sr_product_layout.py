"""Keep accepted translated code independent of native diagnostic layout.

Undefined branch targets get one tail-branch veneer each. The linker places
these immediately after page-aligned translated text, then its EH descriptors.
Native code and PLT precede that island; variable tables follow it. Accepted
objects are neither edited nor reassembled.
"""
from __future__ import annotations

import re
import shutil
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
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


def branch_targets(translated: Path) -> list[str]:
    """Accept only undefined CALL26/JUMP26 references from executable text."""
    names = set()
    with translated.open('rb') as stream:
        elf = ELFFile(stream)
        if elf['e_machine'] != 'EM_AARCH64' or elf['e_type'] != 'ET_REL':
            raise InputError('SR_STABLE_LAYOUT: AArch64 relocatable object required')
        for section in elf.iter_sections():
            if section['sh_type'] not in {'SHT_RELA', 'SHT_REL'}:
                continue
            target = elf.get_section(section['sh_info'])
            if not target['sh_flags'] & 4:
                continue
            if target.name != '.text':
                raise InputError('SR_STABLE_LAYOUT: unsupported translated code section')
            symbols = elf.get_section(section['sh_link'])
            for relocation in section.iter_relocations():
                symbol = symbols.get_symbol(relocation['r_info_sym'])
                kind = relocation['r_info_type']
                if kind not in (282, 283, 275, 277):
                    raise InputError('SR_STABLE_LAYOUT: unsupported code relocation')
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
                else:
                    index = symbol['st_shndx']
                    if not isinstance(index, int) or elf.get_section(index).name != '.text':
                        raise InputError('SR_STABLE_LAYOUT: unsupported defined branch target')
        symbols = elf.get_section_by_name('.symtab')
        if symbols is None:
            raise InputError('SR_STABLE_LAYOUT: object symbols required')
        wrappers = {'__wrap_' + n for n in names}
        if any(s.name in wrappers for s in symbols.iter_symbols()):
            raise InputError('SR_STABLE_LAYOUT: veneer symbol collision')
    return sorted(names)


def write_layout_assets(kit: Path, libraries: list[str], *, targets: dict | None = None) -> dict:
    """Populate a new configuration before publishing its boundary identity."""
    rows = []
    for library in libraries:
        directory = kit / 'libraries' / safe_library_name(library)
        names = targets[library] if targets is not None else branch_targets(directory / 'translated.o')
        lines = ['.arch armv8-a', '.text', '.p2align 2']
        for name in names:
            label = '__wrap_' + name
            lines += [f'.global {label}', f'.hidden {label}', f'.type {label}, %function',
                      f'{label}:', f'    b __real_{name}', f'.size {label}, .-{label}']
        lines += ['.section .note.GNU-stack,"",%progbits', '']
        (directory / 'sr_translation_veneers.S').write_text('\n'.join(lines))
        (directory / 'sr_translation_wrap.rsp').write_text(
            ''.join(f'-Wl,--wrap={name}\n' for name in names))
        rows.append(dict(library=library, branch_targets=len(names)))
    (kit / 'sr_translation_layout.ld').write_text(LINKER_SCRIPT)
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
    targets = {library: branch_targets(kit / 'libraries' / safe_library_name(library) / 'translated.o')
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
