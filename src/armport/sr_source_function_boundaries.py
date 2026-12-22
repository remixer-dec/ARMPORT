"""Opaque ABI boundaries for declared source functions omitted from translation.

An ELF function declaration establishes a callable entry independently of decode
success. These entries receive no translated body or execution promotion.
Never intercept an instruction owned by any emitted function this way.
"""
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

from .errors import InputError
from .io import read_json, sha256_file
from .sr_function_abi import SrFunctionIntercept

SOURCE_FUNCTION_BOUNDARY_POLICY = 'source-elf-declared-untranslated-functions-v1'


def load_declared_function_boundaries(inventory_path, *, module_id, guest_base,
                                      known_entries, mapped_pc_values,
                                      noreturn_symbols=frozenset()):
    """Validate source identity, then select only unmapped declared function heads.

    Keep a sparse set of missing heads, not a second index of millions of PCs.
    A single pass through the existing PC index removes all represented heads.
    Unknown code pointers, data symbols, zero-sized symbols and decode guesses
    cannot introduce boundaries. Existing entry and cache identities are intact.
    """
    inventory_path = Path(inventory_path)
    inventory = read_json(inventory_path)
    source = Path(inventory['input'])
    if inventory.get('module_id') != module_id:
        raise InputError('SR_SOURCE_FUNCTIONS: inventory module differs from source packets')
    if not source.is_file() or sha256_file(source) != inventory.get('input_sha256'):
        raise InputError('SR_SOURCE_FUNCTIONS: original source identity differs')
    if (type(guest_base) is not int or not 0 <= guest_base <= 0xffffffff
            or guest_base % 4096):
        raise InputError('SR_SOURCE_FUNCTIONS: guest base is invalid')
    heads = {}
    with source.open('rb') as handle:
        elf = ELFFile(handle)
        if elf.elfclass != 32 or elf['e_machine'] != 'EM_ARM' or not elf.little_endian:
            raise InputError('SR_SOURCE_FUNCTIONS: little-endian ELF32 ARM required')
        executable = tuple((int(s['p_vaddr']), int(s['p_vaddr']) + int(s['p_filesz']))
            for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD' and int(s['p_flags']) & 1)
        for table in elf.iter_sections():
            if not isinstance(table, SymbolTableSection):
                continue
            for symbol in table.iter_symbols():
                if (symbol['st_info']['type'] != 'STT_FUNC'
                        or symbol['st_shndx'] == 'SHN_UNDEF' or int(symbol['st_size']) <= 0):
                    continue
                value, size = int(symbol['st_value']), int(symbol['st_size'])
                rva, isa = value & ~1, 2 if value & 1 else 1
                if rva % (2 if isa == 2 else 4) or not any(
                        low <= rva and rva + size <= high for low, high in executable):
                    continue
                address = guest_base + rva
                if address > 0xffffffff - size + 1:
                    raise InputError('SR_SOURCE_FUNCTIONS: declared function exceeds guest address space')
                key = (address, isa)
                if key not in known_entries:
                    heads.setdefault(key, set()).add(symbol.name)
    pending = {address for address, _ in heads}
    for values in mapped_pc_values.values():
        if not pending:
            break
        pending.difference_update(values)
        # Conservatively exclude a possible second halfword of an emitted
        # A32/Thumb-2 instruction too. Ambiguous overlapping declarations
        # cannot authorize a new opaque boundary.
        pending.difference_update(value + 2 for value in values)
    boundaries = tuple(SrFunctionIntercept(address, isa,
        5 if names and names <= noreturn_symbols else 1, address | int(isa == 2))
        for (address, isa), names in sorted(heads.items()) if address in pending)
    return boundaries, source
