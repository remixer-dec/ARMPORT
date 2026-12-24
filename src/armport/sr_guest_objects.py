"""Find platform objects whose handling a game splits between itself and the system.

A native object crosses the boundary as a handle or a partial view, which is
enough only while every function that touches it is imported. A library that
carries part of a platform API (a statically linked libc, for example) reads
the object's fields directly. Such a split is either supported here or stops
the product build; it must never surface as a startup fault.
"""
from __future__ import annotations

import io
import re
import struct
from bisect import bisect_right
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from elftools.elf.elffile import ELFFile

from .errors import InputError
from .sr_exports import _original_libraries

_STDIO_CREATORS: Final = frozenset({"fopen", "fdopen", "freopen", "tmpfile", "popen", "funopen", "fmemopen"})
_STDIO_USERS: Final = frozenset("""
    fclose pclose fread fwrite fflush fseek fseeko ftell ftello fgetpos fsetpos rewind feof ferror clearerr
    fileno fgets fgetc getc ungetc fputs fputc putc fprintf vfprintf fscanf vfscanf __svfscanf setbuf setbuffer
    setlinebuf setvbuf fpurge fgetwc getwc fgetws ungetwc fputwc putwc fputws fwide fwprintf vfwprintf fwscanf
    vfwscanf getdelim getline fgetln __srget __swbuf _fgetwln _fparseln _fileno
""".split())
OBJECT_FAMILIES: Final[dict[str, frozenset[str]]] = {
    "FILE": _STDIO_CREATORS | _STDIO_USERS,
    "DIR": frozenset("opendir fdopendir readdir readdir_r closedir rewinddir seekdir telldir dirfd".split()),
    "gzFile": frozenset("""gzopen gzdopen gzread gzwrite gzgets gzputs gzgetc gzputc gzungetc gzprintf gzflush
        gzseek gztell gzrewind gzeof gzerror gzclearerr gzsetparams gzclose""".split()),
    "deflate stream": frozenset("""deflateInit_ deflateInit2_ deflate deflateEnd deflateReset deflateCopy
        deflateParams deflateSetDictionary deflateSetHeader deflateTune deflatePrime""".split()),
    "inflate stream": frozenset("""inflateInit_ inflateInit2_ inflate inflateEnd inflateReset inflateReset2
        inflateCopy inflateSync inflateSetDictionary inflateGetHeader inflatePrime""".split()),
    "addrinfo": frozenset({"getaddrinfo", "freeaddrinfo"}),
    "ifaddrs": frozenset({"getifaddrs", "freeifaddrs"}),
    "pthread_mutex_t": frozenset("""pthread_mutex_init pthread_mutex_lock pthread_mutex_trylock
        pthread_mutex_unlock pthread_mutex_destroy pthread_cond_wait pthread_cond_timedwait""".split()),
    "pthread_cond_t": frozenset("""pthread_cond_init pthread_cond_wait pthread_cond_timedwait pthread_cond_signal
        pthread_cond_broadcast pthread_cond_destroy""".split()),
    "pthread_key_t": frozenset("pthread_key_create pthread_key_delete pthread_getspecific pthread_setspecific".split()),
    "sem_t": frozenset("sem_init sem_wait sem_trywait sem_timedwait sem_post sem_getvalue sem_destroy".split()),
}
# Imports that build a complete guest stream, or borrow a native one for the call.
_GUEST_STDIO_IMPORTS: Final = frozenset({"fopen", "tmpfile", "setvbuf", "vfprintf", "vfscanf", "__svfscanf",
                                       "_fgetwln", "_fparseln", "_fileno"})
_SF_BYTES: Final = 3 * 84


def guest_definitions(apk: Path, images: Mapping[str, int]) -> dict[str, dict[str, tuple[int, int]]]:
    """Return {image: {symbol: (guest address, size)}} for the game's own images."""
    found: dict[str, dict[str, tuple[int, int]]] = {}
    for _, image, raw in _original_libraries(apk):
        if image not in images:
            continue
        table = ELFFile(io.BytesIO(raw)).get_section_by_name(".dynsym")
        if table is None:
            raise InputError(f"SR_NATIVE_OBJECTS: {image} has no dynamic symbols")
        found[image] = {
            symbol.name: (images[image] + int(symbol["st_value"]), int(symbol["st_size"]))
            for symbol in table.iter_symbols()
            if symbol.name and symbol["st_shndx"] != "SHN_UNDEF"
            and symbol["st_info"]["bind"] in ("STB_GLOBAL", "STB_WEAK")}
    return found


def _supported_syscalls() -> frozenset[int]:
    source = (Path(__file__).resolve().parents[2] / "native/sr_hle/sr_hle_syscall.c").read_text()
    return frozenset(int(number) for name, number in re.findall(r"\b(ARM_NR_\w+) = (\d+)", source)
                     if name != "ARM_NR_EXIT")


def unsupported_syscalls(apk: Path, images: Mapping[str, int]) -> dict[str, dict[int, list[str]]]:
    """Return {image: {number: functions}} for system calls the game makes itself
    (MOV r7, #number; SVC #0) and the runtime does not implement.

    The game gets ENOSYS for these (exit ends the process). A crash reporter
    holds many that run only after a crash, so this is a report and not a
    build error.
    """
    supported = _supported_syscalls()
    found: dict[str, dict[int, list[str]]] = {}
    for _, image, raw in _original_libraries(apk):
        elf = ELFFile(io.BytesIO(raw))
        text, table = elf.get_section_by_name(".text"), elf.get_section_by_name(".dynsym")
        if image not in images or text is None or table is None:
            continue
        functions = sorted((int(s["st_value"]) & ~1, int(s["st_size"]), s.name) for s in table.iter_symbols()
                           if s["st_info"]["type"] == "STT_FUNC" and s["st_value"])
        code, base = text.data(), int(text["sh_addr"])
        sites = []
        for match in re.finditer(rb"..\xa0\xe3\x00\x00\x00\xef", code, re.DOTALL):
            word = struct.unpack_from("<I", code, match.start())[0]
            if match.start() % 4 == 0 and word >> 12 & 15 == 7:
                turn = 2 * (word >> 8 & 15)
                sites.append((match.start(), ((word & 255) >> turn | (word & 255) << 32 - turn) & 0xffffffff))
        sites += [(match.start(), code[match.start()]) for match in re.finditer(rb".\x27\x00\xdf", code, re.DOTALL)
                  if match.start() % 2 == 0]
        for offset, number in sites:
            if number in supported:
                continue
            at = bisect_right(functions, (base + offset, 1 << 32, "")) - 1
            inside = at >= 0 and base + offset < functions[at][0] + functions[at][1]
            name = functions[at][2] if inside else f"0x{base + offset:x}"
            owners = found.setdefault(image, {}).setdefault(number, [])
            if name not in owners:
                owners.append(name)
    return found


def resolve_guest_objects(ledger: Mapping[str, Any],
                          definitions: Mapping[str, Mapping[str, tuple[int, int]]]) -> int | None:
    """Reject unsupported splits; return the guest's __sF when it owns stdio."""
    imported = {str(entry["symbol"]) for entry in ledger["entries"]
                if entry["kind"] == "import" and entry["boundary_class"] != "G2G"}
    table = None
    for family, symbols in OBJECT_FAMILIES.items():
        system = imported & symbols
        owners = {image: sorted(symbols & set(names)) for image, names in definitions.items()
                  if symbols & set(names)}
        if not system or not owners:
            continue
        image, own = next(iter(owners.items()))
        split = (f"{image} carries its own {', '.join(own[:4])} but uses the system's "
                 f"{', '.join(sorted(system)[:4])} on the same {family}")
        if family != "FILE":
            raise InputError(f"SR_NATIVE_OBJECTS: {split}; this split is not supported")
        unsupported = sorted(system - _GUEST_STDIO_IMPORTS)
        if unsupported:
            raise InputError(f"SR_NATIVE_OBJECTS: {split}; no complete-stream support for {', '.join(unsupported)}")
        tables = {name: names["__sF"] for name, names in definitions.items() if "__sF" in names}
        if len(owners) != 1 or set(tables) != set(owners) or tables[image][1] != _SF_BYTES:
            raise InputError(f"SR_NATIVE_OBJECTS: {split}; a single library with bionic's 252-byte __sF is required")
        table = tables[image][0]
    return table
