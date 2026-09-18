"""Immutable ELF image preparation and page templates for Mproj execution."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .mproj_bridge import MprojCacheError

PAGE_SIZE = 0x1000

@dataclass(frozen=True, slots=True)
class _ElfImageRegion:
    name: str
    start: int
    data: bytes
    memory_size: int
    permissions: str


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & -alignment


def _load_elf_regions(source: Path, mapping_base: int) -> tuple[_ElfImageRegion, ...]:
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError as error:  # pragma: no cover - project dependency
        raise MprojCacheError("MPROJ_EMULATOR_ELF: pyelftools is required") from error

    result: list[_ElfImageRegion] = []
    with source.open("rb") as handle:
        elf = ELFFile(handle)
        if elf.elfclass != 32 or elf.header["e_machine"] != "EM_ARM":
            raise MprojCacheError("MPROJ_EMULATOR_ELF: expected ELF32 ARM")
        bias = mapping_base if elf.header["e_type"] == "ET_DYN" else 0
        loads = [
            segment for segment in elf.iter_segments() if segment["p_type"] == "PT_LOAD"
        ]
        for index, segment in enumerate(loads):
            flags = int(segment["p_flags"])
            result.append(
                _ElfImageRegion(
                    name=f"elf_pt_load_{index}",
                    start=bias + int(segment["p_vaddr"]),
                    data=segment.data(),
                    memory_size=int(segment["p_memsz"]),
                    permissions=(
                        ("r" if flags & 4 else "")
                        + ("w" if flags & 2 else "")
                        + ("x" if flags & 1 else "")
                    ),
                )
            )
        if not loads:
            for index, section in enumerate(elf.iter_sections()):
                flags = int(section["sh_flags"])
                if not flags & 0x2 or not int(section["sh_size"]):
                    continue
                result.append(
                    _ElfImageRegion(
                        name=f"elf_section_{index}_{section.name}",
                        start=bias + int(section["sh_addr"]),
                        data=section.data(),
                        memory_size=int(section["sh_size"]),
                        permissions=(
                            "r"
                            + ("w" if flags & 0x1 else "")
                            + ("x" if flags & 0x4 else "")
                        ),
                    )
                )
    if not result:
        raise MprojCacheError("MPROJ_EMULATOR_ELF: source has no loadable image")
    return tuple(result)


def _add_page_region(
    page_images: dict[int, bytes | bytearray],
    page_permissions: dict[int, int],
    *,
    start: int,
    data: bytes,
    memory_size: int,
    permissions: str,
    materialize_zero_fill: bool = True,
    page_size: int = PAGE_SIZE,
) -> None:
    import unicorn

    if (
        type(page_size) is not int
        or page_size <= 0
        or page_size & (page_size - 1)
    ):
        raise MprojCacheError("MPROJ_EMULATOR_MEMORY: invalid page size")
    if memory_size < len(data) or memory_size <= 0:
        raise MprojCacheError("MPROJ_EMULATOR_MEMORY: invalid mapped extent")
    protection = (
        (unicorn.UC_PROT_READ if "r" in permissions else 0)
        | (unicorn.UC_PROT_WRITE if "w" in permissions else 0)
        | (unicorn.UC_PROT_EXEC if "x" in permissions else 0)
    )
    first = start & -page_size
    limit = _align(start + memory_size, page_size)
    for page in range(first, limit, page_size):
        page_permissions[page] = page_permissions.get(page, 0) | protection
    image_limit = (
        limit
        if materialize_zero_fill
        else (_align(start + len(data), page_size) if data else first)
    )
    for page in range(first, image_limit, page_size):
        if page not in page_images:
            page_images[page] = bytearray(page_size)
    position = 0
    while position < len(data):
        address = start + position
        page = address & -page_size
        offset = address - page
        count = min(page_size - offset, len(data) - position)
        if isinstance(page_images[page], bytes):
            page_images[page] = bytearray(page_images[page])
        page_images[page][offset:offset + count] = data[position:position + count]
        position += count
