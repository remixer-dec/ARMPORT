"""Read the map and region symbols from a GNU AArch64 emission object."""
import struct

from .errors import ToolchainError

_SECTION = struct.Struct("<IIQQQQIIQQ")
_SYMBOL = struct.Struct("<IBBHQQ")


def emission_object_map(path):
    """Return raw map rows, text size and offsets of defined region symbols."""
    data = path.read_bytes()
    try:
        if (data[:6] != b"\x7fELF\x02\x01"
                or struct.unpack_from("<HH", data, 16) != (1, 183)):
            raise ValueError("expected little endian AArch64 relocatable ELF")
        table, = struct.unpack_from("<Q", data, 40)
        stride, count, strings = struct.unpack_from("<HHH", data, 58)
        if (stride != _SECTION.size or not table or not 0 < strings < count
                or table + stride * count > len(data)):
            raise ValueError("invalid section table")
        sections = [_SECTION.unpack_from(data, table + stride * i) for i in range(count)]

        def payload(section):
            offset, size = section[4:6]
            if offset + size > len(data):
                raise ValueError("truncated section")
            return data[offset:offset + size]

        names = payload(sections[strings])
        by_name = {}
        for i, section in enumerate(sections):
            start = section[0]
            name = names[start:names.index(b"\0", start)]
            if name in (b".text", b".sr_map", b".symtab"):
                if name in by_name:
                    raise ValueError("ambiguous emission section")
                by_name[name] = i
        map_index = by_name[b".sr_map"]
        if any(row[1] in (4, 9) and row[5] and row[7] == map_index for row in sections):
            raise ValueError("map needs relocation")
        text_index = by_name[b".text"]
        offsets = {}
        if b".symtab" in by_name:
            symbols = sections[by_name[b".symtab"]]
            if symbols[9] != _SYMBOL.size:
                raise ValueError("invalid symbol stride")
            names = payload(sections[symbols[6]])
            for name, _, _, index, value, _ in _SYMBOL.iter_unpack(payload(symbols)):
                if index != text_index or not names.startswith(b"sr_region_", name):
                    continue
                symbol = names[name:names.index(b"\0", name)].decode("ascii")
                if symbol in offsets:
                    raise ValueError("ambiguous region symbol")
                offsets[symbol] = value
        return payload(sections[map_index]), sections[text_index][5], offsets
    except (IndexError, KeyError, UnicodeError, ValueError, struct.error) as failure:
        raise ToolchainError(f"SR_EMIT_MAP: {path.name} has invalid map or ELF metadata: {failure}") from failure
