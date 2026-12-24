"""P/Invoke declarations read from assembly metadata."""

from __future__ import annotations

import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from armport.cil_imports import dlopen_name, game_imports, platform_imports, system_functions
from armport.errors import InputError


def assembly(imports: list[tuple[str, str]]) -> bytes:
    """A PE32 file whose metadata has only a module, its references and an ImplMap."""
    strings, places = bytearray(b"\0"), {}
    for name in sorted({name for pair in imports for name in pair}):
        places[name] = len(strings)
        strings += name.encode() + b"\0"
    modules = sorted({library for library, _ in imports})
    tables = struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1, 1 << 0 | 1 << 26 | 1 << 28, 0)
    tables += struct.pack("<III", 1, len(modules), len(imports)) + bytes(10)
    tables += b"".join(struct.pack("<H", places[name]) for name in modules)
    tables += b"".join(struct.pack("<HHHH", 0, 3, places[function], modules.index(library) + 1)
                       for library, function in imports)
    names = b"#~\0\0", b"#Strings\0\0\0\0"
    first = 32 + sum(8 + len(name) for name in names)
    metadata = struct.pack("<IHHII", 0x424A5342, 1, 1, 0, 12) + b"v2.0.50727\0\0" + struct.pack("<HH", 0, 2)
    metadata += struct.pack("<II", first, len(tables)) + names[0]
    metadata += struct.pack("<II", first + len(tables), len(strings)) + names[1] + tables + strings
    section = struct.pack("<IHHII", 72, 2, 5, 0x2048, len(metadata)).ljust(72, b"\0") + metadata
    header = bytearray(0x200)
    struct.pack_into("<I", header, 60, 0x80)
    struct.pack_into("<H", header, 0x86, 1)
    struct.pack_into("<H", header, 0x94, 224)
    struct.pack_into("<H", header, 0x98, 0x10B)
    struct.pack_into("<II", header, 0x98 + 96 + 14 * 8, 0x2000, 72)
    struct.pack_into("<IIII", header, 0x98 + 224 + 8, len(section), 0x2000, len(section), 0x200)
    return bytes(header) + section


class CilImportTests(unittest.TestCase):
    def test_declared_functions_of_android_libraries(self) -> None:
        declared = [("libc", "uname"), ("iphlpapi.dll", "GetIfEntry"), ("libm.so", "cos"), ("__Internal", "read")]
        self.assertEqual(platform_imports(assembly(declared)), set(declared))
        with tempfile.TemporaryDirectory() as temporary:
            apk = Path(temporary) / "game.apk"
            with zipfile.ZipFile(apk, "w") as archive:
                archive.writestr("assets/bin/Data/Managed/System.dll", assembly(declared))
                archive.writestr("assets/other.dll", assembly([("libc", "kill")]))
            self.assertEqual(game_imports(apk), set(declared))
        self.assertEqual(system_functions(declared), {"uname", "cos"})

    def test_library_names_as_mono_opens_them(self) -> None:
        for library, name in (("advapi32.dll", "advapi32.dll"), ("libfam.so.0", "fam"), ("MonoPosixHelper", "MonoPosixHelper"),
                              ("/System/Library/Frameworks/Security.framework/Security", "Security")):
            self.assertEqual(dlopen_name(library), name)

    def test_rejects_a_file_that_is_not_an_assembly(self) -> None:
        with self.assertRaisesRegex(InputError, "CIL_IMPORTS"):
            platform_imports(b"MZ" + bytes(200))


if __name__ == "__main__":
    unittest.main()
