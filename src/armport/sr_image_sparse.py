"""Sparse guest images: embed only bytes translated code can still read.

A prelinked ``.srimg`` copies the whole ARM32 library, but translated code
never executes guest bytes. With ``guest_code: omit`` an image keeps

- every byte that is not a translated instruction (literal pools, jump
  tables, data, EH tables, headers), and
- every word a translated PC-relative literal load reads, even where the
  survey also decoded it as an instruction,

and drops translated instruction bytes and the dynamic loader tables
(``.hash``, ``.gnu.hash``, ``.dynsym``, ``.dynstr``, relocations, symbol
versions), which only a loader reads. The prelink already applied relocations.

The window is committed zero-filled, so only nonzero runs are stored. Guest
reads of its own instruction bytes (none in compiled code) and mod patches that
verify or rewrite guest code bytes need ``guest_code: embed``.

sr_image_address_proof checks every address the code forms from the PC and
every relocated pointer. Addresses into dropped bytes that are not code
entries keep those bytes; an address it cannot bound keeps the whole image
(the stats then say ``embed`` and name the unresolved PCs).
"""
from __future__ import annotations

import gzip
import json
import re
from pathlib import Path

from elftools.elf.elffile import ELFFile

from .errors import InputError

GUEST_CODE_POLICIES = ("embed", "omit")
# A run header costs 8 bytes, so shorter zero gaps are stored inline.
_GAP = 16
_LOADER_TYPES = {"SHT_HASH", "SHT_GNU_HASH", "SHT_DYNSYM", "SHT_REL", "SHT_RELA",
                 "SHT_GNU_versym", "SHT_GNU_verdef", "SHT_GNU_verneed"}
_NONZERO = re.compile(rb"[^\x00]+")


def _a32_literal(word: int, pc: int) -> tuple[int, int] | None:
    """(address, size) read by an A32 PC-relative load, else None."""
    if word >> 28 == 0xF or (word >> 16) & 0xF != 15:
        return None
    base = pc + 8
    up = word & (1 << 23)
    if (word >> 25) & 7 == 2 and word & (1 << 20):              # LDR/LDRB (immediate)
        if not word & (1 << 24):
            return base, 4                                         # post-indexed: reads [pc]
        offset = word & 0xFFF
        return base + offset if up else base - offset, 1 if word & (1 << 22) else 4
    if (word >> 25) & 7 == 0 and word & (1 << 22) and word & 0x90 == 0x90 and (word >> 5) & 3:
        op2 = (word >> 5) & 3
        if word & (1 << 20):
            size = {1: 2, 2: 1, 3: 2}[op2]                         # LDRH, LDRSB, LDRSH
        elif op2 == 2:
            size = 8                                               # LDRD
        else:
            return None                                            # STRD
        offset = ((word >> 4) & 0xF0) | (word & 0xF)
        return base + offset if up else base - offset, size
    if word & 0x0F300E00 == 0x0D100A00:                           # VLDR
        offset = (word & 0xFF) * 4
        return base + offset if up else base - offset, 8 if word & 0x100 else 4
    return None


def _t32_literal(data: bytes, pc: int) -> tuple[int, int] | None:
    """(address, size) read by a T32 PC-relative load, else None."""
    first = int.from_bytes(data[:2], "little")
    base = (pc + 4) & ~3
    if len(data) == 2:
        if first & 0xF800 == 0x4800:                               # LDR (literal) T1
            return base + (first & 0xFF) * 4, 4
        return None
    second = int.from_bytes(data[2:4], "little")
    up = first & 0x80
    sizes = {0xF85F: 4, 0xF81F: 1, 0xF83F: 2, 0xF91F: 1, 0xF93F: 2}
    if first & 0xFF7F in sizes:
        offset = second & 0xFFF
        return base + offset if up else base - offset, sizes[first & 0xFF7F]
    if first & 0xFE5F == 0xE85F:                                   # LDRD (literal)
        offset = (second & 0xFF) * 4
        return base + offset if up else base - offset, 8
    if first & 0xFF3F == 0xED1F and second & 0x0E00 == 0x0A00:    # VLDR
        offset = (second & 0xFF) * 4
        return base + offset if up else base - offset, 8 if second & 0x100 else 4
    return None


def sparse_image(data: bytes, source: Path, emit_dir: Path, image_base: int) -> tuple[list[tuple[int, int]], bytes, dict]:
    """Return (runs, payload, stats) for one prelinked image."""
    map_path = emit_dir / "sr-map.jsonl.gz"
    if not map_path.is_file():
        raise InputError(f"SR_IMAGE_SPARSE: {emit_dir.name} has no emission map")
    image = bytearray(data)
    code: list[tuple[int, int]] = []
    keep: list[tuple[int, int]] = []
    with gzip.open(map_path, "rt", encoding="utf-8") as handle:
        for line in handle:
            row = json.loads(line)
            rva, size = int(row["rva"]), int(row["size"])
            if int(row["guest_pc"]) != image_base + rva or size not in (2, 4):
                raise InputError("SR_IMAGE_SPARSE: map row differs from the image base")
            encoding = bytes.fromhex(row["encoding"])
            if rva + size > len(image) or bytes(image[rva:rva + size]) != encoding:
                raise InputError(f"SR_IMAGE_SPARSE: map instruction at 0x{rva:x} differs from the image")
            code.append((rva, size))
            read = (_t32_literal(encoding, rva) if row.get("isa") == "T32"
                    else _a32_literal(int.from_bytes(encoding, "little"), rva))
            if read is not None and 0 <= read[0] and read[0] + read[1] <= len(image):
                keep.append(read)
    loader = []
    with source.open("rb") as stream:
        for section in ELFFile(stream).iter_sections():
            if not section["sh_flags"] & 0x2 or section["sh_type"] == "SHT_NOBITS":
                continue
            if section["sh_type"] in _LOADER_TYPES or section.name == ".dynstr":
                low = int(section["sh_addr"])
                loader.append((low, min(len(image), low + int(section["sh_size"]))))
    dropped = bytearray(len(image))
    for low, high in loader:
        dropped[low:high] = b"\2" * (high - low)
    for rva, size in code:
        dropped[rva:rva + size] = b"\1" * size
    from .sr_image_address_proof import prove_code_omission
    proof = prove_code_omission(source, emit_dir, image_base, dropped)
    if not proof.unresolved:
        for low, high in loader:
            image[low:high] = bytes(high - low)
        for rva, size in code:
            image[rva:rva + size] = bytes(size)
    # A word decoded as code but read as a literal or through a formed
    # address stays readable.
    overlap = 0
    for address, size in (*keep, *proof.keep):
        original = data[address:address + size]
        if image[address:address + size] != original:
            overlap += 1
            image[address:address + size] = original
    runs: list[list[int]] = []
    for match in _NONZERO.finditer(image):
        low, high = match.span()
        if runs and low - runs[-1][1] < _GAP:
            runs[-1][1] = high
        else:
            runs.append([low, high])
    payload = b"".join(bytes(image[low:high]) for low, high in runs)
    stats = {
        "guest_code": "omit" if not proof.unresolved else "embed",
        "image_bytes": len(data),
        "payload_bytes": len(payload),
        "runs": len(runs),
        "code_bytes_dropped": 0 if proof.unresolved else sum(size for _, size in code),
        "loader_bytes_dropped": 0 if proof.unresolved else sum(high - low for low, high in loader),
        "literal_reads": len(keep),
        "literal_reads_over_code": overlap,
        "address_proof": {
            "decision": "PASS" if not proof.unresolved else "UNRESOLVED",
            "kept_ranges": len(proof.keep),
            "unresolved": len(proof.unresolved),
            "unresolved_rvas": [f"0x{rva:x}" for rva in proof.unresolved[:16]],
            "counts": dict(sorted(proof.counts.items())),
        },
    }
    return [(low, high - low) for low, high in runs], payload, stats
