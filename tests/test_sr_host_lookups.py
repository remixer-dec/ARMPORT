"""Bridges for Android functions that a game finds with dlsym."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.sr_host_lookups import LOOKUP_SOURCES, ManagedImports, looked_up_symbols, render_lookup_sources

ROOT = Path(__file__).resolve().parents[1]


def arm_library(directory: Path, imports: tuple[str, ...], strings: tuple[str, ...]) -> bytes:
    source, objects, output = (directory / name for name in ("game.s", "game.o", "game.so"))
    calls = "".join(f"bl {name}(PLT)\n" for name in imports)
    data = "".join(f'.asciz "{value}"\n' for value in strings)
    source.write_text(f".text\n.arm\n.global ANativeWindow_getWidth\nANativeWindow_getWidth:\n{calls}bx lr\n"
                      f'.section .rodata\n.asciz "first"\n{data}')
    subprocess.run(["arm-linux-gnueabihf-as", "-march=armv7-a", str(source), "-o", str(objects)], check=True)
    subprocess.run(["arm-linux-gnueabihf-ld", "-shared", str(objects), "-o", str(output)], check=True)
    return output.read_bytes()


class HostLookupTests(unittest.TestCase):
    def test_names_come_from_data_of_libraries_that_use_dlsym(self) -> None:
        strings = ("AMotionEvent_getRawX", "some AMotionEvent_getRawY text", "memcpy", "AInputEvent_getType",
                   "ANativeWindow_getWidth")
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            library = arm_library(directory, ("dlsym", "AInputEvent_getType"), strings)
            self.assertEqual(looked_up_symbols(library), {"AMotionEvent_getRawX"})
            self.assertEqual(looked_up_symbols(arm_library(directory, ("search",), strings)), set())
            extensions = arm_library(directory, ("eglGetProcAddress",), ("glDiscardFramebufferEXT", "glFogf"))
            self.assertEqual(looked_up_symbols(extensions), {"glDiscardFramebufferEXT"})

    def test_sources_compile_and_reuse_the_owners_bridges(self) -> None:
        names = {"AMotionEvent_getHistoricalAxisValue", "AMotionEvent_getEventTime", "ALooper_forThread",
                 "AInputEvent_getType", "ALooper_pollAll", "__android_log_print",
                 "ANativeWindow_lock", "ANativeWindow_unlockAndPost", "eglGetProcAddress", "eglGetSystemTimeNV",
                 "glDiscardFramebufferEXT", "glGetProgramBinaryOES"}
        sources = render_lookup_sources(names, "owner.so", {"AInputEvent_getType"},
                                        error_strings=True, file_views=True)
        self.assertEqual(set(sources), set(LOOKUP_SOURCES))
        for name in names:
            self.assertIn(f'{{"{name}", sr_thunk_{name}}}', sources["sr_host_lookups.c"])
        self.assertNotIn("AInputEvent_getType", sources["sr_host_lookups.S"])
        self.assertNotIn("AInputEvent_getType", sources["sr_host_lookup_calls.c"])
        self.assertEqual(render_lookup_sources(set(), "owner.so", ()), {})
        self.compile(sources)
        missing = render_lookup_sources(set(), "owner.so", (), ManagedImports(
            frozenset({("advapi32.dll", "RegOpenKey"), ("libc", "kqueue")}), (0x1000, 0x2001, 0x3000)))
        self.assertIn('{"RegOpenKey", "kqueue", 0}', missing["sr_host_lookups.c"])
        self.compile(missing)

    def compile(self, sources: dict[str, str]) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for name, source in sources.items():
                (directory / name).write_text(source)
                result = subprocess.run(
                    ["gcc", "-D_GNU_SOURCE", "-O2", "-Wall", "-Wextra", "-Werror", "-c", str(directory / name),
                     "-o", str(directory / (name + ".o")),
                     *(f"-I{ROOT / 'native' / part}" for part in ("sr_runtime", "sr_hle", "sr_marshal"))],
                    capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
