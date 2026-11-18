"""Batch GNU AArch64 assembly and reconstruct independent emission objects."""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass

from .sr_emission_object import _SECTION, _SYMBOL

_ELF = struct.Struct("<16sHHIQQQIHHHHHH")
_RELA = struct.Struct("<QQq")
_SECTIONS = (".text", ".data", ".bss", ".data.rel.ro.sr_eh", ".sr_map", ".note.GNU-stack")
_PRIVATE_SECTIONS = {".text", ".data.rel.ro.sr_eh", ".sr_map"}
_SYMBOL_TOKEN = re.compile(r"(?<![.a-zA-Z0-9_$])(?:\.L|sr_)[.a-zA-Z0-9_$]*")
_LABEL = re.compile(r"^([.a-zA-Z_$][.a-zA-Z0-9_$]*):$")
_DIRECTIVES = {".arch", ".p2align", ".word", ".byte", ".hword", ".quad", ".xword",
               ".globl", ".global", ".hidden", ".type", ".size"}
_SHARED_SECTIONS = {"", ".text", ".data", ".bss", ".note.GNU-stack"}
_METADATA_SECTIONS = {".symtab", ".strtab", ".shstrtab"}


def _section_name(name: str, index: int) -> str:
    return f"{name}.sr_batch_{index}"


def _symbol_prefix(index: int) -> str:
    return f"__sr_batch_{index}_"


def batch_source(source: str, index: int) -> str | None:
    """Isolate a generated source's sections and symbols, or decline its format."""
    lines = source.splitlines()
    if lines[:3] != [".arch armv8-a", ".text", ".p2align 2"]:
        return None
    labels, declared, result = {}, set(), []
    prefix = _symbol_prefix(index)
    for raw in lines:
        code = raw.partition("//")[0].strip()
        if code.endswith(":"):
            label = _LABEL.fullmatch(code)
            if label is None:
                return None
            name = label[1]
            if name in labels or not name.startswith((".L", "sr_")):
                return None
            labels[name] = ".L" + prefix + name[2:] if name.startswith(".L") else prefix + name
        elif ";" in code or "__sr_batch_" in code:
            return None
        elif code == ".text":
            result.append(f'.section {_section_name(".text", index)},"ax",%progbits')
            continue
        elif code.startswith(".section "):
            name, separator, attributes = code.removeprefix(".section ").partition(",")
            if name in _PRIVATE_SECTIONS and separator:
                result.append(f".section {_section_name(name, index)},{attributes}")
            elif code == '.section .note.GNU-stack,"",%progbits':
                result.append(code)
            else:
                return None
            continue
        elif code.startswith("."):
            directive = code.split(maxsplit=1)[0]
            if directive not in _DIRECTIVES:
                return None
            if directive in {".globl", ".global", ".hidden", ".type", ".size"}:
                parts = code.split(maxsplit=1)
                if len(parts) != 2:
                    return None
                declared.add(parts[1].partition(",")[0].strip())
        result.append(raw)
    if declared - labels.keys():
        return None
    # Scope private labels as well as public definitions. References to names
    # defined in another owner remain undefined in this owner's symbol table.
    return _SYMBOL_TOKEN.sub(lambda match: labels.get(match[0], match[0]), "\n".join(result) + "\n")


@dataclass(frozen=True)
class _Section:
    name: str
    kind: int
    flags: int
    alignment: int
    stride: int
    link: int
    info: int
    data: bytes
    size: int


class _Strings:
    def __init__(self):
        self.data = bytearray(b"\0")
        self.offsets = {"": 0}

    def add(self, value: str) -> int:
        if value not in self.offsets:
            self.offsets[value] = len(self.data)
            self.data.extend(value.encode("ascii") + b"\0")
        return self.offsets[value]


def _cstring(data, offset):
    return data[offset:data.index(b"\0", offset)].decode("ascii")


class BatchObject:
    """Index one assembler result and split only independently bound sections."""

    def __init__(self, data: bytes):
        header = _ELF.unpack_from(data)
        if (header[0][:6] != b"\x7fELF\x02\x01" or header[1:3] != (1, 183)
                or header[10] or header[11] != _SECTION.size):
            raise ValueError("expected a little-endian AArch64 relocatable object")
        table, count, strings = header[6], header[12], header[13]
        if not 0 < strings < count or not table or table + count * _SECTION.size > len(data):
            raise ValueError("invalid section table")
        rows = [_SECTION.unpack_from(data, table + index * _SECTION.size) for index in range(count)]

        def payload(row):
            if row[1] == 8:
                return b""
            offset, size = row[4:6]
            if offset + size > len(data):
                raise ValueError("truncated ELF section")
            return data[offset:offset + size]

        names = payload(rows[strings])
        self.header = header
        self.sections = [_Section(_cstring(names, row[0]), row[1], row[2], row[8], row[9],
                                  row[6], row[7], payload(row), row[5]) for row in rows]
        self.by_name = {section.name: index for index, section in enumerate(self.sections)}
        if len(self.by_name) != len(self.sections):
            raise ValueError("ambiguous ELF section names")
        self.symtab = self.by_name[".symtab"]
        symbols = self.sections[self.symtab]
        if symbols.kind != 2 or symbols.stride != _SYMBOL.size:
            raise ValueError("invalid symbol table")
        strings = self.sections[symbols.link].data
        self.symbols = tuple((_cstring(strings, name), info, other, section, value, size)
                             for name, info, other, section, value, size in _SYMBOL.iter_unpack(symbols.data))
        self.symbols_by_section = {}
        for index, (_, _, _, section, _, _) in enumerate(self.symbols):
            self.symbols_by_section.setdefault(section, []).append(index)
        self.relocations = {}
        for section in self.sections:
            if section.kind == 4:
                if section.info in self.relocations or section.link != self.symtab or section.stride != _RELA.size:
                    raise ValueError("invalid or ambiguous relocation table")
                self.relocations[section.info] = section
            elif section.name in _SHARED_SECTIONS:
                if section.size:
                    raise ValueError("shared ELF section is not empty")
            elif section.name not in _METADATA_SECTIONS:
                name, _, ordinal = section.name.rpartition(".sr_batch_")
                if name not in _PRIVATE_SECTIONS or not ordinal.isdecimal():
                    raise ValueError("unexpected ELF section")
        if any(self.by_name[name] in self.relocations for name in _SHARED_SECTIONS if name in self.by_name):
            raise ValueError("unexpected shared section relocations")

    def owner_map(self, index: int):
        text = self.by_name[_section_name(".text", index)]
        mapping = self.by_name[_section_name(".sr_map", index)]
        if mapping in self.relocations:
            raise ValueError("unresolved instruction-map relocation")
        prefix = _symbol_prefix(index)
        region_symbols = {}
        for entry in self.symbols_by_section.get(text, ()):
            name, _, _, _, value, _ = self.symbols[entry]
            if not name.startswith(prefix + "sr_region_"):
                continue
            name = name[len(prefix):]
            if name in region_symbols:
                raise ValueError("ambiguous region symbol")
            region_symbols[name] = value
        return self.sections[mapping].data, self.sections[text].size, region_symbols

    def owner_object(self, index: int, *, keep_map: bool = True) -> bytes:
        prefix = _symbol_prefix(index)
        included = []
        remap = {}
        relocs = {}
        references = set()
        for name in _SECTIONS:
            key = _section_name(name, index) if name in _PRIVATE_SECTIONS else name
            if name == ".sr_map" and not keep_map:
                continue
            old = self.by_name.get(key)
            if old is None and name != ".data.rel.ro.sr_eh":
                raise ValueError(f"missing owner section {name}")
            if old is None:
                continue
            section = self.sections[old]
            if section.kind not in {1, 8} or section.link or section.info:
                raise ValueError("unsupported owner section")
            remap[old] = len(included) + 1
            included.append((name, section))
            if old in self.relocations:
                if name == ".sr_map":
                    raise ValueError("unresolved instruction-map relocation")
                rel = self.relocations[old]
                entries = list(_RELA.iter_unpack(rel.data))
                references.update(info >> 32 for _, info, _ in entries)
                relocs[remap[old]] = entries
                included.append((f".rela{name}", rel))

        symbol_indices = {i for old in remap for i in self.symbols_by_section.get(old, ())}
        symbol_indices.update(references)
        symbols = bytearray(_SYMBOL.size)
        symbol_index = {0: 0}
        names = _Strings()
        first_global = 1
        for original in sorted(symbol_indices - {0}):
            name, info, other, section, value, size = self.symbols[original]
            if section == 0:
                if not name or info >> 4 == 0:
                    raise ValueError("invalid unresolved symbol")
            elif section not in remap:
                raise ValueError("relocation crosses owner boundary")
            else:
                section = remap[section]
                if name.startswith(prefix):
                    name = name[len(prefix):]
                elif name.startswith(".L" + prefix):
                    name = ".L" + name[len(prefix)+2:]
                elif info & 15 != 3 and not name.startswith(("$x", "$d")):
                    raise ValueError("unscoped owner symbol")
            symbol_index[original] = len(symbols) // _SYMBOL.size
            symbols.extend(_SYMBOL.pack(names.add(name), info, other, section, value, size))
            first_global += int(info >> 4 == 0)
        return self._serialize(included, relocs, symbol_index, bytes(symbols), names, first_global)

    def _serialize(self, included, relocs, symbol_index, symbols, names, first_global):
        strtab = len(included) + 2
        symtab = strtab - 1
        shstrtab = strtab + 1
        section_names = _Strings()
        output = bytearray(_ELF.size)
        headers = [bytes(_SECTION.size)]

        def pad(alignment):
            output.extend(bytes(-len(output) % max(alignment, 1)))

        def add(name, kind, flags, alignment, stride, link, info, data, size):
            pad(alignment)
            headers.append(_SECTION.pack(section_names.add(name), kind, flags, 0,
                                         len(output), size, link, info, alignment, stride))
            output.extend(data)

        for name, section in included:
            if section.kind == 4:
                target = len(headers) - 1
                data = b"".join(_RELA.pack(offset, symbol_index[info >> 32] << 32 | (info & 0xffffffff), addend)
                                for offset, info, addend in relocs[target])
                add(name, 4, section.flags, section.alignment, _RELA.size, symtab, target, data, len(data))
            else:
                add(name, section.kind, section.flags, section.alignment, section.stride, 0, 0,
                    section.data, section.size)
        add(".symtab", 2, 0, 8, _SYMBOL.size, strtab, first_global, symbols, len(symbols))
        add(".strtab", 3, 0, 1, 0, 0, 0, names.data, len(names.data))
        section_names.add(".shstrtab")
        add(".shstrtab", 3, 0, 1, 0, 0, 0, section_names.data, len(section_names.data))
        pad(8)
        header = list(self.header)
        header[6] = len(output)
        header[12:14] = len(headers), shstrtab
        _ELF.pack_into(output, 0, *header)
        output.extend(b"".join(headers))
        return bytes(output)
