"""SR-C4 landing-pad analysis from ``.ARM.exidx``/``.ARM.extab``.

Every function whose EHABI entry uses the generic model carries a
language-specific data area after its unwind opcodes.  The GCC-format LSDA
(``__gxx_personality_v0``, ``__gcc_personality_v0`` and libc++abi's
personality all share it) lists call sites and their landing pads; a pad is
``LPStart + landing_pad`` with ``LPStart`` defaulting to the function start.
The personality installs the pad with ``_Unwind_SetIP``, which keeps the
Thumb bit of the frame, so the resume target is the pad address with the
owning function's interworking bit.

Compact entries (inline Su16, ``__aeabi_unwind_cpp_pr0``) cannot own pads.
``pr1``/``pr2`` entries may carry ARM descriptor lists; those are accepted only
when the list is empty.  Anything else that cannot be proved is an error: a
missed landing pad would turn a caught exception into a resume miss at run
time.
"""

from __future__ import annotations

import struct
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from elftools.elf.elffile import ELFFile

from .errors import InputError


SR_EH_SCHEMA_VERSION: Final = 1
_CANTUNWIND: Final = 1
_OMIT: Final = 0xFF


@dataclass(frozen=True, slots=True)
class EhFunction:
    """One exidx function range and the landing pads its LSDA names."""

    fnstart: int            # interworking function start (bit 0 = Thumb)
    personality: int        # personality routine address (generic model)
    pads: tuple[int, ...]   # even pad addresses, sorted, unique

    @property
    def start(self) -> int:
        return self.fnstart & ~1

    @property
    def thumb(self) -> bool:
        return bool(self.fnstart & 1)


@dataclass(slots=True)
class EhAnalysis:
    entries: int = 0
    models: Counter[str] = field(default_factory=Counter)
    personalities: Counter[int] = field(default_factory=Counter)
    functions: dict[int, EhFunction] = field(default_factory=dict)  # by even start

    def summary(self) -> dict[str, Any]:
        return {
            "schema_version": SR_EH_SCHEMA_VERSION,
            "exidx_entries": self.entries,
            "models": dict(sorted(self.models.items())),
            "personalities": {f"0x{key:x}": value for key, value in sorted(self.personalities.items())},
            "pad_owning_functions": len(self.functions),
            "landing_pads": sum(len(item.pads) for item in self.functions.values()),
        }


class _Image:
    def __init__(self, elf: ELFFile) -> None:
        self.segments = [
            (int(segment["p_vaddr"]), int(segment["p_offset"]), int(segment["p_filesz"]))
            for segment in elf.iter_segments() if segment["p_type"] == "PT_LOAD"
        ]
        self.stream = elf.stream

    def read(self, address: int, size: int) -> bytes:
        for vaddr, offset, filesz in self.segments:
            if vaddr <= address and address + size <= vaddr + filesz:
                self.stream.seek(offset + address - vaddr)
                return self.stream.read(size)
        raise InputError(f"SR_EH_READ: 0x{address:x}+{size} is outside file-backed segments")

    def u8(self, address: int) -> int:
        return self.read(address, 1)[0]

    def u32(self, address: int) -> int:
        return struct.unpack("<I", self.read(address, 4))[0]

    def prel31(self, address: int) -> int:
        value = self.u32(address) & 0x7FFF_FFFF
        if value & 0x4000_0000:
            value -= 0x8000_0000
        return (address + value) & 0xFFFF_FFFF


def _uleb128(image: _Image, address: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        byte = image.u8(address)
        address += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            return result, address
        if shift > 35:
            raise InputError("SR_EH_LSDA: uleb128 value is too long")


def _encoded(image: _Image, address: int, encoding: int) -> tuple[int, int]:
    """Read one DW_EH_PE value; only absolute call-site/LPStart forms occur."""

    if encoding & 0x70:
        raise InputError(f"SR_EH_LSDA: unsupported pointer application 0x{encoding:02x}")
    form = encoding & 0x0F
    if form == 0x01:
        return _uleb128(image, address)
    if form in (0x02, 0x0A):
        value = struct.unpack("<H", image.read(address, 2))[0]
        if form == 0x0A and value & 0x8000:
            value -= 0x1_0000
        return value, address + 2
    if form in (0x00, 0x03, 0x0B):
        value = image.u32(address)
        if form == 0x0B and value & 0x8000_0000:
            value -= 0x1_0000_0000
        return value, address + 4
    raise InputError(f"SR_EH_LSDA: unsupported value encoding 0x{encoding:02x}")


def _lsda_pads(image: _Image, lsda: int, fnstart: int) -> tuple[int, ...]:
    address = lsda
    lpstart_encoding = image.u8(address)
    address += 1
    lpstart = fnstart & ~1
    if lpstart_encoding != _OMIT:
        lpstart, address = _encoded(image, address, lpstart_encoding)
    ttype_encoding = image.u8(address)
    address += 1
    if ttype_encoding != _OMIT:
        _, address = _uleb128(image, address)
    call_site_encoding = image.u8(address)
    address += 1
    length, address = _uleb128(image, address)
    end = address + length
    pads: set[int] = set()
    while address < end:
        start, address = _encoded(image, address, call_site_encoding)
        size, address = _encoded(image, address, call_site_encoding)
        pad, address = _encoded(image, address, call_site_encoding)
        _, address = _uleb128(image, address)
        if start < 0 or size <= 0 or pad < 0:
            raise InputError(f"SR_EH_LSDA: malformed call site at 0x{lsda:x}")
        if pad:
            pads.add((lpstart + pad) & 0xFFFF_FFFE)
    if address != end:
        raise InputError(f"SR_EH_LSDA: call-site table overruns at 0x{lsda:x}")
    return tuple(sorted(pads))


def analyze_exception_tables(source: Path) -> EhAnalysis:
    """Return every pad-owning function of one ARM32 ELF."""

    analysis = EhAnalysis()
    with source.open("rb") as handle:
        elf = ELFFile(handle)
        image = _Image(elf)
        exidx = next((segment for segment in elf.iter_segments()
                      if segment["p_type"] == "PT_ARM_EXIDX"), None)
        if exidx is None:
            return analysis
        base = int(exidx["p_vaddr"])
        count = int(exidx["p_memsz"]) // 8
        analysis.entries = count
        for index in range(count):
            entry = base + 8 * index
            fnstart = image.prel31(entry)
            data = image.u32(entry + 4)
            if data == _CANTUNWIND:
                analysis.models["cantunwind"] += 1
                continue
            if data & 0x8000_0000:
                analysis.models["inline"] += 1
                continue
            table = image.prel31(entry + 4)
            first = image.u32(table)
            if first & 0x8000_0000:
                personality_index = (first >> 24) & 0x0F
                analysis.models[f"compact_pr{personality_index}"] += 1
                if personality_index == 0:
                    continue
                if personality_index not in (1, 2):
                    raise InputError(f"SR_EH_MODEL: unknown compact personality at 0x{entry:x}")
                words = (first >> 16) & 0xFF
                if image.u32(table + 4 + 4 * words) != 0:
                    raise InputError(f"SR_EH_MODEL: ARM descriptor list at 0x{entry:x} is unsupported")
                continue
            personality = image.prel31(table)
            analysis.models["generic"] += 1
            analysis.personalities[personality] += 1
            words = (image.u32(table + 4) >> 24) & 0xFF
            pads = _lsda_pads(image, table + 8 + 4 * words, fnstart)
            if pads:
                start = fnstart & ~1
                if start in analysis.functions:
                    raise InputError(f"SR_EH_EXIDX: duplicate function start 0x{start:x}")
                analysis.functions[start] = EhFunction(fnstart, personality, pads)
    return analysis


def bind_landing_pads(
    analysis: EhAnalysis,
    functions: Iterable[Any],
) -> dict[int, tuple[int, ...]]:
    """Map packet ordinals to pad RVAs; every pad must be its owner's own PC.

    An exidx range starts at a packet's primary entry.  A pad outside that
    packet, at a non-instruction PC, or in a packet of the other ISA is a
    build error, never a dropped catch.
    """

    by_start: dict[int, Any] = {}
    for function in functions:
        by_start[function.entries[0][0]] = function
    result: dict[int, tuple[int, ...]] = {}
    for start, item in sorted(analysis.functions.items()):
        function = by_start.get(start)
        if function is None:
            raise InputError(f"SR_EH_OWNER: exidx function 0x{start:x} is not a packet entry")
        if (function.mode == "thumb") != item.thumb:
            raise InputError(f"SR_EH_OWNER: exidx ISA differs for 0x{start:x}")
        pcs = {pc.rva for pc in function.pcs}
        missing = [pad for pad in item.pads if pad not in pcs]
        if missing:
            raise InputError(
                f"SR_EH_PAD: pad 0x{missing[0]:x} is not an instruction of 0x{start:x}"
            )
        result[function.ordinal] = item.pads
    return result


def pad_records(
    library: str,
    image_base: int,
    functions: Iterable[Any],
    symbols: Mapping[int, str],
) -> list[dict[str, Any]]:
    """Landing-pad artifact rows for the dispatch-table generator (SR-C5)."""

    rows = []
    for function in functions:
        thumb = int(function.mode == "thumb")
        for rva, source in sorted(function.catch_pads.items()):
            rows.append({
                "library": library,
                "function": function.function_id,
                "symbol": symbols[function.ordinal],
                "rva": rva,
                "guest": (image_base + rva) & 0xFFFF_FFFF,
                "target": ((image_base + rva) | thumb) & 0xFFFF_FFFF,
                "source": source,
            })
    rows.sort(key=lambda item: (item["guest"], item["function"]))
    return rows
