"""Unreachable framework methods are emptied; everything the game can reach stays."""

from __future__ import annotations

import struct
import unittest

from armport.csharp_strip import strip_framework

_STUB = bytes([0x0A, 0x14, 0x7A])
_VIRTUAL, _STATIC = 0x40, 0x10


def assembly(types, *, references=(), member_refs=(), user_strings=()):
    """A PE32 assembly. ``types``: (namespace, name, extends row or 0, [(method, flags, IL)]).

    ``references``: (assembly, namespace, name) TypeRefs; ``member_refs``:
    (TypeRef row, name). Rows are 1-based, as tokens count them.
    """
    strings, places = bytearray(b"\0"), {}

    def text(value):
        if value not in places:
            places[value] = len(strings)
            strings.extend(value.encode() + b"\0")
        return places[value]

    us = bytearray(b"\0")
    us_places = {}
    for value in user_strings:
        us_places[value] = len(us)
        encoded = value.encode("utf-16-le")
        us.extend(bytes([len(encoded) + 1]) + encoded + b"\0")
    blob = b"\0\x03\x00\x00\x01"  # 1: a static void method without parameters.
    assemblies = sorted({name for name, _, _ in references})

    def metadata(rvas):
        rows = {0: 1, 1: len(references), 2: len(types) + 1, 6: sum(len(t[3]) for t in types),
                10: len(member_refs), 35: len(assemblies)}
        valid = sum(1 << table for table in rows)
        tables = struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1, valid, 0)
        tables += b"".join(struct.pack("<I", rows[table]) for table in sorted(rows))
        tables += struct.pack("<HHHHH", 0, text("test.dll"), 0, 0, 0)
        for name, namespace, tname in references:
            tables += struct.pack("<HHH", (assemblies.index(name) + 1) << 2 | 2, text(tname), text(namespace))
        tables += struct.pack("<IHHHHH", 0, text("<Module>"), 0, 0, 1, 1)
        method = 1
        for namespace, name, extends, methods in types:
            tables += struct.pack("<IHHHHH", 0, text(name), text(namespace), extends << 2, 1, method)
            method += len(methods)
        rva = iter(rvas)
        for _namespace, _name, _extends, methods in types:
            for mname, flags, _code in methods:
                tables += struct.pack("<IHHHHH", next(rva), 0, flags, text(mname), 1, 1)
        for row, name in member_refs:
            tables += struct.pack("<HHH", row << 3 | 1, text(name), 1)
        for name in assemblies:
            tables += struct.pack("<HHHHIHHHH", 0, 0, 0, 0, 0, 0, text(name), 0, 0)
        heaps = [(b"#~\0\0", bytes(tables)), (b"#Strings\0\0\0\0", bytes(strings)),
                 (b"#US\0", bytes(us)), (b"#Blob\0\0\0", blob)]
        heaps = [(name, data.ljust(-(-len(data) // 4) * 4, b"\0")) for name, data in heaps]
        cursor = 32 + sum(8 + len(name) for name, _ in heaps)
        root = struct.pack("<IHHII", 0x424A5342, 1, 1, 0, 12) + b"v2.0.50727\0\0" + struct.pack("<HH", 0, len(heaps))
        for name, data in heaps:
            root += struct.pack("<II", cursor, len(data)) + name
            cursor += len(data)
        return root + b"".join(data for _, data in heaps)

    bodies = [bytes([len(code) << 2 | 2]) + code for t in types for _, _, code in t[3]]
    size = len(metadata([0] * len(bodies)))
    rvas, at = [], 0x2048 + -(-size // 4) * 4
    for body in bodies:
        rvas.append(at)
        at += -(-len(body) // 4) * 4
    section = struct.pack("<IHHII", 72, 2, 5, 0x2048, size).ljust(72, b"\0")
    section += metadata(rvas).ljust(-(-size // 4) * 4, b"\0")
    section += b"".join(body.ljust(-(-len(body) // 4) * 4, b"\0") for body in bodies)
    header = bytearray(0x200)
    struct.pack_into("<I", header, 60, 0x80)
    struct.pack_into("<H", header, 0x86, 1)
    struct.pack_into("<H", header, 0x94, 224)
    struct.pack_into("<H", header, 0x98, 0x10B)
    struct.pack_into("<II", header, 0x98 + 96 + 14 * 8, 0x2000, 72)
    struct.pack_into("<IIII", header, 0x98 + 224 + 8, len(section), 0x2000, len(section), 0x200)
    return bytes(header) + section


def body_at(data, rva):
    return data[0x200 + rva - 0x2000:][:3]


_BODY = bytes([0x16, 0x26, 0x2A])  # ldc.i4.0; pop; ret


class CSharpStripTests(unittest.TestCase):
    def test_only_unreachable_framework_methods_are_emptied(self) -> None:
        corlib = assembly([
            ("System", "Object", 0, [(".ctor", 0, _BODY), ("ToString", _VIRTUAL, _BODY)]),
            ("System", "Used", 2, [("Called", _STATIC, _BODY), ("Unused", _STATIC, _BODY),
                                   ("Named", _STATIC, _BODY), ("Update", _VIRTUAL, _BODY)]),
            ("System", "Dead", 2, [("Foo", _STATIC, _BODY)]),
            ("System", "Engine", 2, [("FromNative", _STATIC, _BODY)]),
        ])
        game_code = bytes([0x28]) + struct.pack("<I", 0x0A000001) + bytes([0x72]) + struct.pack("<I", 0x70000001) \
            + bytes([0x26, 0x2A])
        game = assembly([("", "Game", 0, [("Run", _STATIC, game_code)])],
                           references=[("mscorlib", "System", "Used")], member_refs=[(1, "Called")],
                           user_strings=["Named"])
        rvas = {}
        for name, data in (("mscorlib", corlib), ("Assembly-CSharp", game)):
            rvas[name] = [struct.unpack_from("<I", data, at)[0] for at in self._method_rows(data)]
        native = b"\0System\0Engine\0FromNative\0"
        stripped, counts = strip_framework({"mscorlib": corlib, "Assembly-CSharp": game}, [native])
        self.assertEqual(counts, {"mscorlib": 2})
        names = [".ctor", "ToString", "Called", "Unused", "Named", "Update", "Foo", "FromNative"]
        emptied = {name for name, rva in zip(names, rvas["mscorlib"])
                   if body_at(stripped["mscorlib"], rva) == _STUB}
        # Used is live through the game's call, so its base Object and the virtuals
        # of both stay; Named is kept by the game's string, FromNative by the engine's.
        self.assertEqual(emptied, {"Unused", "Foo"})
        self.assertEqual(stripped["Assembly-CSharp"], game)
        self.assertEqual(len(stripped["mscorlib"]), len(corlib))

    @staticmethod
    def _method_rows(data):
        from armport.dotnet_metadata import Metadata
        md = Metadata(data)
        return [md.row(6, n) for n in range(md.rows[6])]


if __name__ == "__main__":
    unittest.main()
