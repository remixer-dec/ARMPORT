"""Map shipped AArch64 instruction bytes at their final ELF relative addresses.

This is a B3 interception image, not an Android native runtime. Constructors
never run. Undefined functions trap and undefined data is inaccessible. Only
declared opaque native boundaries may be patched, outside translated text.
Dynamic relocations may change data pointers, never executable bytes.
"""
from __future__ import annotations

import ctypes
from dataclasses import dataclass
import io
import mmap
from pathlib import Path
import re

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

from .errors import InputError
from .io import read_jsonl


BRK = (0xd4200000 | (0x8b30 << 5)).to_bytes(4, 'little')
NOP = bytes.fromhex('1f2003d5')
SUPPORTED_RELOCATIONS = frozenset({0, 257, 1025, 1026, 1027})


def product_intercept_symbols(emit_library: Path):
    objects = tuple(sorted((emit_library/'functions').glob('*.o')))
    if not objects:
        raise InputError('SR_SHIPPED_TARGET: emitted objects absent')
    defined = {record['symbol'] for record in read_jsonl(emit_library/'entries.jsonl')}
    undefined = set()
    for path in objects:
        with path.open('rb') as stream:
            table = ELFFile(stream).get_section_by_name('.symtab')
            if table is None:
                raise InputError('SR_SHIPPED_TARGET: object symbol table absent')
            undefined.update(symbol.name for symbol in table.iter_symbols()
                             if symbol['st_shndx'] == 'SHN_UNDEF' and symbol.name.startswith('sr_'))
    if any(name.startswith(('sr_f_', 'sr_fc_')) and name not in defined for name in undefined):
        raise InputError('SR_SHIPPED_TARGET: unresolved translated function')
    names = tuple(sorted(undefined-defined))
    if any(not re.fullmatch(r'sr_[A-Za-z0-9_.$]+', name) for name in names):
        raise InputError('SR_SHIPPED_TARGET: unsupported boundary symbol spelling')
    return len(objects), names


def intercept_assembly(names):
    lines = ['.arch armv8-a', '.text', '.p2align 2']
    for name in names:
        if not re.fullmatch(r'sr_[A-Za-z0-9_.$]+', name):
            raise InputError('SR_SHIPPED_TARGET: unsupported boundary symbol spelling')
        lines.extend((f'.global {name}', f'.type {name}, %function', f'{name}:',
                      'brk #0x8b30', f'.size {name}, .-{name}'))
    lines.extend(('.section .note.GNU-stack,"",%progbits', ''))
    return '\n'.join(lines)


@dataclass(frozen=True)
class LoadSegment:
    address: int
    memory_size: int
    executable: bool
    data: bytes


@dataclass(frozen=True)
class ElfSymbol:
    address: int
    size: int
    kind: str
    defined: bool
    absolute: bool = False


@dataclass(frozen=True)
class DataRelocation:
    address: int
    kind: int
    addend: int
    symbol: ElfSymbol | None
    name: str


@dataclass(frozen=True)
class ShippedElfPlan:
    segments: tuple[LoadSegment, ...]
    symbols: dict[str, ElfSymbol]
    relocations: tuple[DataRelocation, ...]
    translated_ranges: tuple[tuple[int, int], ...]
    end: int

    @classmethod
    def read(cls, path: Path, *, required_symbols=()):
        required_symbols = frozenset(required_symbols)
        raw = path.read_bytes()
        if len(raw) > 512*1024**2:
            raise InputError('SR_SHIPPED_ELF: artifact exceeds bound')
        elf = ELFFile(io.BytesIO(raw))
        if (elf.elfclass != 64 or not elf.little_endian or elf['e_type'] != 'ET_DYN'
                or elf['e_machine'] != 'EM_AARCH64'):
            raise InputError('SR_SHIPPED_ELF: expected little-endian AArch64 shared library')
        segments = []
        for segment in elf.iter_segments():
            if segment['p_type'] != 'PT_LOAD':
                continue
            start, memory_size, file_size = (int(segment[key]) for key in
                                              ('p_vaddr', 'p_memsz', 'p_filesz'))
            if (not 0 <= file_size <= memory_size or start < 0
                    or start+memory_size > 512*1024**2
                    or segment['p_offset']+file_size > len(raw)):
                raise InputError('SR_SHIPPED_ELF: load segment is out of bounds')
            segments.append(LoadSegment(start, memory_size, bool(segment['p_flags'] & 1), segment.data()))
        if not segments:
            raise InputError('SR_SHIPPED_ELF: no load segments')
        for a, b in zip(sorted(segments, key=lambda s:s.address), sorted(segments, key=lambda s:s.address)[1:]):
            if a.address+a.memory_size > b.address:
                raise InputError('SR_SHIPPED_ELF: overlapping load segments')
        symbols = {}
        for section in elf.iter_sections():
            if section['sh_type'] not in ('SHT_DYNSYM', 'SHT_SYMTAB'):
                continue
            for item in section.iter_symbols():
                if item['st_info']['type'] in ('STT_FILE', 'STT_SECTION'):
                    continue
                if not item.name or (item['st_info']['bind'] == 'STB_LOCAL'
                                     and item.name not in required_symbols
                                     and not item.name.startswith(('sr_f_', 'sr_fc_'))):
                    continue
                value = ElfSymbol(int(item['st_value']), int(item['st_size']),
                                  item['st_info']['type'], item['st_shndx'] != 'SHN_UNDEF',
                                  item['st_shndx'] == 'SHN_ABS')
                old = symbols.get(item.name)
                if old and old.defined and value.defined and old.address != value.address:
                    raise InputError('SR_SHIPPED_ELF: ambiguous symbol')
                if old is None or value.defined:
                    symbols[item.name] = value
        ranges = sorted((symbol.address, symbol.address+symbol.size)
                        for name, symbol in symbols.items()
                        if name.startswith(('sr_f_', 'sr_fc_')) and symbol.defined and symbol.size)
        if not ranges:
            raise InputError('SR_SHIPPED_ELF: translated function extents are absent')
        merged = []
        for start, end in ranges:
            if not any(s.executable and s.address <= start < end <= s.address+len(s.data) for s in segments):
                raise InputError('SR_SHIPPED_ELF: translated extent is outside file-backed executable text')
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
            else:
                merged.append((start, end))
        for name, symbol in symbols.items():
            if (name.startswith(('sr_f_', 'sr_fc_')) and symbol.defined
                    and not any(start <= symbol.address < end for start, end in merged)):
                raise InputError('SR_SHIPPED_ELF: translated entry has no owning extent')
        relocations = []
        for section in elf.iter_sections():
            if not isinstance(section, RelocationSection):
                continue
            if section['sh_type'] != 'SHT_RELA':
                raise InputError('SR_SHIPPED_ELF: unsupported relocation representation')
            table = elf.get_section(section['sh_link'])
            for item in section.iter_relocations():
                kind, address = int(item['r_info_type']), int(item['r_offset'])
                if kind not in SUPPORTED_RELOCATIONS:
                    raise InputError('SR_SHIPPED_ELF: unsupported dynamic relocation')
                if kind == 0:
                    continue
                if (not any(s.address <= address and address+8 <= s.address+s.memory_size for s in segments)
                        or any(s.executable and address < s.address+s.memory_size
                               and s.address < address+8 for s in segments)):
                    raise InputError('SR_SHIPPED_ELF: relocation would change executable bytes or unmapped data')
                name, symbol = '', None
                if item['r_info_sym']:
                    entry = table.get_symbol(item['r_info_sym']); name = entry.name
                    symbol = ElfSymbol(int(entry['st_value']), int(entry['st_size']),
                                       entry['st_info']['type'], entry['st_shndx'] != 'SHN_UNDEF',
                                       entry['st_shndx'] == 'SHN_ABS')
                if (kind == 1027 and symbol is not None) or (kind != 1027 and symbol is None):
                    raise InputError('SR_SHIPPED_ELF: relocation symbol binding differs')
                relocations.append(DataRelocation(address, kind, int(item['r_addend']), symbol, name))
        return cls(tuple(segments), symbols, tuple(relocations), tuple(merged),
                   max(s.address+s.memory_size for s in segments))

    def original(self, address, size):
        for segment in self.segments:
            offset = address-segment.address
            if 0 <= offset and offset+size <= len(segment.data):
                return segment.data[offset:offset+size]
        raise InputError('SR_SHIPPED_ELF: text range is outside file bytes')


class ShippedElfImage:
    def __init__(self, path: Path, *, required_symbols=()):
        self.plan = ShippedElfPlan.read(path, required_symbols=required_symbols)
        self.owner_sizes = {}
        for symbol in self.plan.symbols.values():
            if symbol.defined and symbol.size:
                self.owner_sizes[symbol.address] = max(self.owner_sizes.get(symbol.address, 0), symbol.size)
        page = mmap.PAGESIZE
        self.mapping = mmap.mmap(-1, (self.plan.end+page-1)//page*page,
                                  flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,
                                  prot=mmap.PROT_READ|mmap.PROT_WRITE|mmap.PROT_EXEC)
        self.base = ctypes.addressof(ctypes.c_char.from_buffer(self.mapping))
        for segment in self.plan.segments:
            self.mapping[segment.address:segment.address+len(segment.data)] = segment.data
        externals = {r.name:r.symbol for r in self.plan.relocations if r.symbol and not r.symbol.defined}
        self.stubs = mmap.mmap(-1, max(page, (len(externals)*16+page-1)//page*page),
                               flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,
                               prot=mmap.PROT_READ|mmap.PROT_WRITE|mmap.PROT_EXEC)
        stub_base = ctypes.addressof(ctypes.c_char.from_buffer(self.stubs))
        self.guard = mmap.mmap(-1, page, prot=mmap.PROT_READ|mmap.PROT_WRITE)
        guard_base = ctypes.addressof(ctypes.c_char.from_buffer(self.guard))
        libc = ctypes.CDLL(None)
        protect = libc.mprotect; protect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        protect.restype = ctypes.c_int
        if protect(guard_base, page, 0):
            raise InputError('SR_SHIPPED_ELF: inaccessible external-data guard failed')
        self.external_addresses = {}
        for ordinal, (name, symbol) in enumerate(sorted(externals.items())):
            self.stubs[ordinal*16:ordinal*16+4] = BRK
            self.external_addresses[name] = (guard_base if symbol.kind == 'STT_OBJECT'
                                             else stub_base+ordinal*16)
        for relocation in self.plan.relocations:
            symbol = relocation.symbol
            if symbol is None:
                value = self.base+relocation.addend
            elif symbol.defined:
                value = symbol.address+relocation.addend+(0 if symbol.absolute else self.base)
            else:
                value = self.external_addresses[relocation.name]+relocation.addend
            self.mapping[relocation.address:relocation.address+8] = value.to_bytes(8, 'little')
        self.flush = ctypes.CDLL('libgcc_s.so.1').__getattr__('__clear_cache')
        self.flush.argtypes = [ctypes.c_void_p, ctypes.c_void_p]; self.flush.restype = None
        self.flush(self.base, self.base+len(self.mapping))
        self.flush(stub_base, stub_base+len(self.stubs))
        self.assert_translated_bytes()

    def symbol_address(self, name):
        symbol = self.plan.symbols.get(name)
        if symbol and symbol.defined:
            return symbol.address+(0 if symbol.absolute else self.base)
        if name in self.external_addresses:
            return self.external_addresses[name]
        raise InputError('SR_SHIPPED_ELF: required symbol is absent')

    def install_intercepts(self, names, runner):
        addresses = []
        for name in sorted(set(names)):
            symbol = self.plan.symbols.get(name)
            if symbol is None:
                raise InputError('SR_SHIPPED_ELF: declared intercept symbol is absent')
            if not symbol.defined:
                if symbol.kind == 'STT_OBJECT':
                    raise InputError('SR_SHIPPED_ELF: data symbol cannot be a boundary')
                continue
            address = symbol.address
            if (symbol.kind != 'STT_FUNC' or symbol.size < 4
                    or any(address < end and start < address+4 for start,end in self.plan.translated_ranges)
                    or not any(s.executable and s.address <= address < s.address+len(s.data) for s in self.plan.segments)):
                raise InputError('SR_SHIPPED_ELF: boundary overlaps translated text or is not a native function')
            self.mapping[address:address+4] = NOP
            addresses.append((self.base+address, False))
        runner.patch_entries(tuple(sorted(addresses)))
        self.assert_translated_bytes()

    def assert_translated_bytes(self):
        for start, end in self.plan.translated_ranges:
            if self.mapping[start:end] != self.plan.original(start, end-start):
                raise InputError('SR_SHIPPED_ELF: translated instruction bytes differ from shipped artifact')

    def assert_owner_bytes(self, addresses):
        for address in addresses:
            relative = address-self.base
            size = self.owner_sizes.get(relative)
            if size is None:
                # Secondary entries may be zero-sized; the primary extent covers them.
                if self.mapping[relative:relative+4] != self.plan.original(relative, 4):
                    raise InputError('SR_SHIPPED_ELF: active secondary entry differs')
                continue
            if self.mapping[relative:relative+size] != self.plan.original(relative, size):
                raise InputError('SR_SHIPPED_ELF: active owner bytes differ')
