"""SR-M2 literal words: positive data ownership and the actual embedded image.

No pointer value is guessed and no guest text bytes are patched as data. The
existing C2 and C5 artifact identities remain the authority for placement.
"""

from __future__ import annotations

from bisect import bisect_left
from dataclasses import dataclass
from pathlib import Path

from elftools.elf.relocation import RelocationSection

from .errors import InputError
from .io import read_json, sha256_file, stable_digest
from .sr_ledger import require_identity


@dataclass(frozen=True)
class LiteralImage:
    srimg: Path
    ownership: Path
    link_kit: Path


class _Intervals:
    def __init__(self, ranges):
        ordered = sorted(ranges)
        self.starts = [low for low, _ in ordered]
        self.ends = []
        for low, high in ordered:
            if type(low) is not int or type(high) is not int or low < 0 or high <= low:
                raise InputError("SR_PATCH_DATA_OWNERSHIP: invalid byte interval")
            self.ends.append(max(high, self.ends[-1] if self.ends else 0))

    def overlaps(self, low: int, high: int) -> bool:
        index = bisect_left(self.starts, high)
        return bool(index and self.ends[index - 1] > low)


class DataOwnershipIndex:
    """Build once; queries prove an entire word, including region boundaries."""

    def __init__(self, source, ownership: dict, instruction_ranges):
        self.code = _Intervals(instruction_ranges)
        self.data = []
        sections = list(source.elf.iter_sections())
        published = {}
        for row in ownership.get("sections", []):
            index = row.get("section_index")
            if type(index) is not int or index in published or not 0 <= index < len(sections):
                raise InputError("SR_PATCH_DATA_OWNERSHIP: duplicate or invalid section")
            published[index] = row
        for index, section in enumerate(sections):
            flags = int(section["sh_flags"])
            if not flags & 2 or section["sh_type"] != "SHT_PROGBITS":
                continue
            low, size = int(section["sh_addr"]), int(section["sh_size"])
            if not size:
                continue
            if not flags & 4:
                # Allocated, file-backed, non-executable ELF sections are data.
                self.data.append((low, low + size))
                continue
            row = published.get(index)
            if row is None:
                continue
            if row.get("section") != section.name or row.get("size") != size:
                raise InputError("SR_PATCH_DATA_OWNERSHIP: source section binding differs")
            cursor = 0
            for region in row.get("regions", []):
                offset, length = region.get("offset"), region.get("size")
                if (type(offset) is not int or type(length) is not int or length <= 0
                        or offset != cursor or offset + length > size):
                    raise InputError("SR_PATCH_DATA_OWNERSHIP: incomplete section partition")
                cursor += length
                if region.get("classification") == "proved_embedded_data":
                    self.data.append((low + offset, low + cursor))
            if cursor != size:
                raise InputError("SR_PATCH_DATA_OWNERSHIP: incomplete section partition")
        self.data.sort()
        merged = []
        for low, high in self.data:
            if merged and low < merged[-1][1]:
                raise InputError("SR_PATCH_DATA_OWNERSHIP: allocated data sections overlap")
            if merged and low == merged[-1][1]:
                merged[-1] = merged[-1][0], high
            else:
                merged.append((low, high))
        self.data = merged
        self.starts = [low for low, _ in merged]
        relocations = []
        for section in sections:
            if isinstance(section, RelocationSection):
                target = int(section["sh_info"])
                if not 0 <= target < len(sections):
                    raise InputError("SR_PATCH_DATA_OWNERSHIP: invalid relocation section target")
                if target and not int(sections[target]["sh_flags"]) & 2:
                    continue  # A relocation of an unallocated debug section.
                for relocation in section.iter_relocations():
                    if int(relocation["r_info_type"]) != 0:
                        offset = int(relocation["r_offset"])
                        # Eight bytes conservatively include two-word TLS data.
                        relocations.append((offset, offset + 8))
        self.relocations = _Intervals(relocations)

    def prove(self, rva: int, size: int) -> None:
        if type(rva) is not int or rva < 0 or size != 4 or rva % 4:
            raise InputError("SR_PATCH_LITERAL_WORD: expected an aligned four-byte word")
        self.prove_bytes(rva, size)

    def prove_bytes(self, rva: int, size: int) -> None:
        """Prove a complete bounded byte span, including unaligned strings.

        Byte-sized data is not an instruction or a pointer relocation. The
        same positive ownership and exclusion gates apply at every size.
        """
        if (type(rva) is not int or rva < 0 or type(size) is not int
                or not 0 < size <= 65536 or rva + size > 1 << 32):
            raise InputError('SR_PATCH_DATA_SPAN: invalid bounded byte span')
        high = rva + size
        index = bisect_left(self.starts, rva + 1) - 1
        if (index < 0 or self.data[index][1] < high or self.code.overlaps(rva, high)):
            raise InputError("SR_PATCH_DATA_OWNERSHIP_REQUIRED: literal span is not wholly proved data")
        if self.relocations.overlaps(rva, high):
            raise InputError("SR_PATCH_LITERAL_RELOCATION: literal word overlaps a relocation target")


class LiteralBinding:
    def __init__(self, binding: LiteralImage, *, source, linked, library: str,
                 guest_base: int, build_id: str, census: dict, instruction_ranges):
        # The C5 identity covers the entire immutable link kit, including tables
        # and their source inputs. Reuse it; do not invent per-table identities.
        from .io import tree_identity
        from .sr_module import SR_RUNTIME_ABI_VERSION

        manifest = read_json(binding.link_kit / "manifest.json")
        if (manifest.get("build_id") != build_id
                or manifest.get("artifact_identity") != tree_identity(binding.link_kit, exclude=("manifest.json",))):
            raise InputError("SR_PATCH_LITERAL_BUILD: C5 link kit differs")
        table = manifest.get("tables", {}).get(library)
        if not isinstance(table, dict):
            raise InputError("SR_PATCH_LITERAL_BUILD: source library has no owner-local table")
        require_identity(table, "artifact_identity", "C5 image table")
        if table.get("library") != library or table.get("build_id") != build_id:
            raise InputError("SR_PATCH_LITERAL_BUILD: image table belongs to another build")
        images = [(index, image) for index, image in enumerate(table.get("images", []))
                  if image.get("name") == library]
        if len(images) != 1:
            raise InputError("SR_PATCH_LITERAL_BUILD: missing or ambiguous source image")
        index, image = images[0]
        symbol = linked.symbols.get(f"sr_library_tables_image_bytes_{index}")
        if symbol is None:
            raise InputError("SR_PATCH_LITERAL_BUILD: embedded image symbol is unavailable")
        self.address = symbol[0]
        self.data = binding.srimg.read_bytes()
        image_manifest = read_json(binding.srimg.with_name(binding.srimg.name + ".json"))
        identity = stable_digest({"schema": "sr_guest_image_v1", "library": library,
                                  "guest_base": guest_base, "image_sha256": sha256_file(binding.srimg),
                                  "relocations": image_manifest.get("relocations")})
        segments = [{"rva": int(segment["p_vaddr"]), "filesz": int(segment["p_filesz"]),
                     "memsz": int(segment["p_memsz"]), "flags": int(segment["p_flags"]),
                     "align": int(segment["p_align"])}
                    for segment in sorted(source.loads, key=lambda item: int(item["p_vaddr"]))]
        if (image_manifest.get("schema_version") != 1 or image_manifest.get("library") != library
                or image_manifest.get("guest_base") != guest_base
                or image_manifest.get("artifact_identity") != identity
                or image_manifest.get("rva_low") != 0 or image_manifest.get("segments") != segments
                or image_manifest.get("image_bytes") != len(self.data)
                or image_manifest.get("rva_high") != len(self.data)
                or image.get("span") != len(self.data)):
            raise InputError("SR_PATCH_LITERAL_IMAGE: C2 image binding or layout differs")
        self.byte_count = len(self.data.rstrip(b"\0"))
        if image.get("byte_count") != self.byte_count or self.byte_count == 0:
            raise InputError("SR_PATCH_LITERAL_IMAGE: embedded image size differs")
        # Follow the actual runtime table, not just a conveniently named copy.
        table_symbol = linked.symbols.get("sr_library_tables")
        images_symbol = linked.symbols.get("sr_library_tables_images")
        build_symbol = linked.symbols.get("sr_library_tables_build_id")
        name_symbol = linked.symbols.get(f"sr_library_tables_image_name_{index}")
        if any(value is None for value in (table_symbol, images_symbol, build_symbol, name_symbol)):
            raise InputError("SR_PATCH_LITERAL_BUILD: C5 runtime table symbols are unavailable")
        table_address, images_address, build_address, name_address = (value[0] for value in
                                                                     (table_symbol, images_symbol, build_symbol, name_symbol))
        if image.get("guest_code", "embed") != "embed":
            raise InputError("SR_PATCH_LITERAL_IMAGE: literal patches need guest_code embed")
        descriptor_address = images_address + 72 * index
        descriptor = linked.read(descriptor_address, 72)
        if (int.from_bytes(linked.read(table_address, 4), "little") != SR_RUNTIME_ABI_VERSION
                or int.from_bytes(linked.read(table_address + 72, 4), "little") != len(table["images"])
                or linked.local_pointer(table_address + 80) != images_address
                or linked.local_pointer(table_address + 16) != build_address
                or linked.read(build_address, len(build_id.encode()) + 1) != build_id.encode() + b"\0"
                or linked.local_pointer(descriptor_address) != name_address
                or linked.local_pointer(descriptor_address + 8) != self.address
                or linked.read(name_address, len(library.encode()) + 1) != library.encode() + b"\0"
                or int.from_bytes(descriptor[16:20], "little") != self.byte_count
                or int.from_bytes(descriptor[20:24], "little") != guest_base
                or int.from_bytes(descriptor[24:28], "little") != len(self.data)):
            raise InputError("SR_PATCH_LITERAL_BUILD: linked runtime image descriptor differs")
        # The whole copied prefix is compared, not only a convenient word match.
        if linked.read(self.address, self.byte_count) != self.data[:self.byte_count]:
            raise InputError("SR_PATCH_LITERAL_IMAGE: linked image bytes differ from C2")
        if any(int(segment["p_flags"]) & 3 for segment in linked.loads
               if int(segment["p_vaddr"]) <= self.address < int(segment["p_vaddr"]) + int(segment["p_filesz"])):
            raise InputError("SR_PATCH_LITERAL_IMAGE: embedded image storage must be read-only data")
        ownership = read_json(binding.ownership)
        require_identity(ownership, "ledger_id", "data ownership")
        if census.get("inputs", {}).get("executable_ownership", {}).get("sha256") != sha256_file(binding.ownership):
            raise InputError("SR_PATCH_DATA_OWNERSHIP: ownership differs from the source census")
        self.ownership = DataOwnershipIndex(source, ownership, instruction_ranges)
        self.kit_identity = manifest["artifact_identity"]
        self.kit_manifest = manifest
        self.binding = binding

    def edit(self, *, rva: int, before: bytes, after: bytes, source, linked) -> dict:
        if not before or len(before) != len(after):
            raise InputError("SR_PATCH_DATA_SPAN: literal replacements preserve their byte span")
        size = len(before)
        self.ownership.prove_bytes(rva, size)
        if rva + size > self.byte_count:
            raise InputError("SR_PATCH_LITERAL_REBUILD_REQUIRED: span extends beyond the copied image prefix")
        if source.read(rva, size) != before or self.data[rva:rva + size] != before:
            raise InputError("SR_PATCH_PREIMAGE: literal source or prelinked span differs")
        address = self.address + rva
        return {"kind": "literal", "rva": rva, "function": None, "arm64_offset": address,
                "file_offset": linked.offset(address, size), "expected": before.hex(), "replacement": after.hex()}

    def unchanged(self) -> bool:
        from .io import tree_identity
        return (read_json(self.binding.link_kit / "manifest.json") == self.kit_manifest
                and self.kit_identity == tree_identity(self.binding.link_kit, exclude=("manifest.json",)))
