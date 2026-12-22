"""Immutable SR-M2 mod construction and C7 publication, without execution.

Inline mods freeze the supplied C5 placement. Rebuilt mods use ordinary C2/C5
construction and require new source admission first. Neither path borrows a
baseline D/A ledger or claims that construction is behavioral equivalence.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path

from .errors import InputError
from .io import read_json, sha256_file, stable_digest, write_json
from .sr_contract import SR_CONTRACT_ID
from .sr_image import SrGuestImageSpec, build_guest_images, load_boundary_ledger
from .sr_ledger import emitted_bundle_identity, validate_census_source
from .io import require_identity
from .sr_module import (
    ProductModuleInputs, SR_RUNTIME_ABI_VERSION, tree_identity, build_product_link_kit,
)
from .sr_patch import SCHEMA as PLAN_SCHEMA, _Elf, _bytes, _uint
from .sr_patch_data import LiteralBinding, LiteralImage
from .sr_symbolizer import (
    instruction_label, load_symbolizer_artifact,
    write_symbolizer_artifact,
)


_SAFE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")


def _safe(value, label):
    if not isinstance(value, str) or not _SAFE.fullmatch(value):
        raise InputError(f"SR_MOD_INPUT: invalid {label}")
    return value


def _write_edits(data: bytes, edits) -> bytearray:
    """Validate every preimage and overlap before applying any byte mutation."""
    ordered = sorted(edits, key=lambda item: item[0])
    end = 0
    for offset, before, after in ordered:
        if (type(offset) is not int or offset < end or not before or len(before) != len(after)
                or offset + len(before) > len(data) or data[offset:offset + len(before)] != before):
            raise InputError("SR_MOD_PREIMAGE: overlapping, resized or changed edit")
        end = offset + len(before)
    result = bytearray(data)
    for offset, before, after in ordered:
        result[offset:offset + len(before)] = after
    return result


def _refresh_gnu_build_id(data: bytearray, elf: _Elf) -> None:
    """Refresh an existing GNU note at the final native artifact boundary.

    Keep note size and ELF layout intact. Unknown/truncated or multiple build-ID
    notes reject; absent notes remain absent. The digest is never diagnostic text.
    """
    notes = []
    for section in elf.elf.iter_sections():
        if section["sh_type"] != "SHT_NOTE":
            continue
        low, high = int(section["sh_offset"]), int(section["sh_offset"] + section["sh_size"])
        if low < 0 or high > len(data):
            raise InputError("SR_MOD_BUILD_ID: ELF note lies outside the file")
        while low < high:
            if low + 12 > high:
                raise InputError("SR_MOD_BUILD_ID: truncated ELF note")
            name_size = int.from_bytes(data[low:low + 4], "little")
            desc_size = int.from_bytes(data[low + 4:low + 8], "little")
            kind = int.from_bytes(data[low + 8:low + 12], "little")
            name = low + 12
            desc = name + ((name_size + 3) & ~3)
            next_note = desc + ((desc_size + 3) & ~3)
            if next_note > high or next_note <= low:
                raise InputError("SR_MOD_BUILD_ID: invalid ELF note layout")
            if kind == 3 and bytes(data[name:name + name_size]) == b"GNU\0":
                if desc_size not in {16, 20, 32}:
                    raise InputError("SR_MOD_BUILD_ID: unsupported GNU build-ID size")
                notes.append((desc, desc_size))
            low = next_note
    if len(notes) > 1:
        raise InputError("SR_MOD_BUILD_ID: ambiguous GNU build-ID note")
    if notes:
        offset, size = notes[0]
        data[offset:offset + size] = bytes(size)
        data[offset:offset + size] = hashlib.sha256(data).digest()[:size]


def update_mod_map(artifact: dict, plans: Mapping[str, dict], *, build_id: str) -> dict:
    """Keep function extents separate from islands; never envelope intervening code."""
    # Share untouched row records. A large C7 stream can have a million rows;
    # copy only the lists and instruction owners actually changed by the mod.
    result = {**artifact, "build_id": _safe(build_id, "build ID"), "libraries": []}
    seen = set()
    for original in artifact["libraries"]:
        library = original
        name = library["library"]
        if name in seen or library.get("address_basis") != "linked_elf_virtual_address":
            raise InputError("SR_MOD_MAP: unique linked library maps required")
        seen.add(name)
        plan = plans.get(name)
        if plan is None:
            result["libraries"].append(library)
            continue
        library = {**original, "instructions": list(original["instructions"]), "functions": list(original["functions"])}
        result["libraries"].append(library)
        index = {}
        positions = {}
        for position, row in enumerate(library["instructions"]):
            key = row["function"], row["guest_pc"]
            if key in index:
                raise InputError("SR_MOD_MAP: duplicate baseline instruction owner")
            index[key] = row
            positions[key] = position
        entries = {row["function"]: row for row in library["functions"]}
        changed = set()
        islands = []
        for update in plan["instruction_map_updates"]:
            key = update["function"], update["guest_pc"]
            row = index.get(key)
            if (key in changed or row is None or update["function"] not in entries
                    or any(row.get(field) != update.get(field) for field in ("host_start", "host_end", "isa", "size"))):
                raise InputError("SR_MOD_MAP: update differs from baseline owner")
            changed.add(key)
            row = dict(row)
            library["instructions"][positions[key]] = row
            row["encoding"] = update["replacement_encoding"]
            row["instruction"] = instruction_label(row["isa"], bytes.fromhex(row["encoding"]), row["guest_pc"])
            row["it_cond"] = update["it_cond"]
            low, high = update.get("island_start"), update.get("island_end")
            if (low is None) != (high is None):
                raise InputError("SR_MOD_MAP: incomplete island extent")
            if low is not None:
                _uint(low, "island start")
                _uint(high, "island end")
                if low % 4 or high % 4 or high <= low:
                    raise InputError("SR_MOD_MAP: invalid island extent")
                island_row = {**row, "host_start": low, "host_end": high, "patch_island": True}
                islands.append(island_row)
                library["functions"].append({**entries[update["function"]], "host_start": low,
                                             "host_end": high, "patch_island": True})
        library["instructions"].extend(islands)
        for field in ("instructions", "functions"):
            library[field].sort(key=lambda row: (row["host_start"], row["host_end"], row.get("guest_pc", row.get("guest_entry"))))
            if any(right["host_start"] < left["host_end"] for left, right in zip(library[field], library[field][1:])):
                raise InputError("SR_MOD_MAP: overlapping mod attribution")
    if not set(plans) <= seen:
        raise InputError("SR_MOD_MAP: patched library absent from C7")
    return result


def _runtime_build_id(elf: _Elf, old: str, new: str) -> tuple[int, bytes, bytes]:
    root = elf.symbols.get("sr_library_tables")
    label = elf.symbols.get("sr_library_tables_build_id")
    if (root is None or label is None
            or int.from_bytes(elf.read(root[0], 4), "little") != SR_RUNTIME_ABI_VERSION
            or elf.local_pointer(root[0] + 16) != label[0]
            or len(new.encode()) != len(old.encode())):
        raise InputError("SR_MOD_BUILD_ID: runtime build-ID storage requires fresh C5 linkage")
    before = old.encode() + b"\0"
    if elf.read(label[0], len(before)) != before:
        raise InputError("SR_MOD_BUILD_ID: linked runtime build differs")
    return elf.offset(label[0], len(before)), before, new.encode() + b"\0"


def _validate_plan_owners(plan: dict, view: dict) -> dict:
    _uint(plan.get("guest_base"), "guest base", 32)
    declarations = plan.get("source_patches")
    if not isinstance(declarations, list) or not declarations:
        raise InputError("SR_MOD_INPUT: source declarations missing; regenerate the conversion plan")
    patches = {}
    for row in declarations:
        rva = _uint(row.get("rva"), "source RVA", 32)
        expected, replacement = _bytes(row.get("expected"), "source preimage"), _bytes(row.get("replacement"), "source replacement")
        if (rva in patches or row.get("kind") not in {"instruction", "literal"}
                or len(expected) != len(replacement)):
            raise InputError("SR_MOD_INPUT: invalid source declarations")
        patches[rva] = row
    owners = {(row["function"], row["guest_pc"]): row for row in view["instructions"]}
    if len(owners) != len(view["instructions"]):
        raise InputError("SR_MOD_MAP: duplicate baseline owner")
    requested = {rva for rva, row in patches.items() if row["kind"] == "instruction"}
    expected_owners = {key for key, row in owners.items() if row["guest_pc"] - plan["guest_base"] in requested}
    seen = set()
    spans = {}
    for update in plan["instruction_map_updates"]:
        key = update["function"], update["guest_pc"]
        source = patches.get(update["rva"])
        row = owners.get(key)
        if (key in seen or key not in expected_owners or source is None or row is None
                or update["guest_pc"] != plan["guest_base"] + update["rva"]
                or row["encoding"] != source["expected"] or update["replacement_encoding"] != source["replacement"]):
            raise InputError("SR_MOD_MAP: source declaration and every owner must agree")
        seen.add(key)
        spans[key] = {(update["host_start"], update["host_end"])}
        if update.get("island_start") is not None:
            spans[key].add((update["island_start"], update["island_end"]))
    if seen != expected_owners or requested != {update["rva"] for update in plan["instruction_map_updates"]}:
        raise InputError("SR_MOD_MAP: conversion omitted source owner copies")
    actual = {key: set() for key in seen}
    literals = set()
    for edit in plan["edits"]:
        before, after = _bytes(edit["expected"], "native preimage"), _bytes(edit["replacement"], "native replacement")
        if len(before) != len(after):
            raise InputError("SR_MOD_INPUT: native edit changes layout")
        if edit["kind"] == "instruction":
            key = edit["function"], plan["guest_base"] + edit["rva"]
            span = edit["arm64_offset"], edit["arm64_offset"] + len(before)
            if key not in actual or span not in spans[key] or span in actual[key]:
                raise InputError("SR_MOD_MAP: edit does not belong to its converted owner")
            actual[key].add(span)
        elif edit["kind"] == "literal":
            row = patches.get(edit["rva"])
            if (edit["rva"] in literals or row is None or row["kind"] != "literal"
                    or edit["expected"] != row["expected"] or edit["replacement"] != row["replacement"]):
                raise InputError("SR_MOD_MAP: literal edit differs from its declaration")
            literals.add(edit["rva"])
        else:
            raise InputError("SR_MOD_INPUT: unknown native edit kind")
    if actual != spans or literals != {rva for rva, row in patches.items() if row["kind"] == "literal"}:
        raise InputError("SR_MOD_MAP: native edit set is incomplete")
    return patches


def _validate_linked_view(elf: _Elf, view: dict) -> None:
    if view.get("address_basis") != "linked_elf_virtual_address":
        raise InputError("SR_MOD_MAP: linked placement required")
    for row in view["instructions"]:
        symbol = elf.symbols.get(row.get("symbol"))
        if (symbol is None or not symbol[0] <= row["host_start"] < row["host_end"] <= symbol[0] + symbol[1]
                or row["host_start"] % 4 or row["host_end"] % 4):
            raise InputError("SR_MOD_MAP: instruction outside its actual linked function")
        elf.offset(row["host_start"], row["host_end"] - row["host_start"], execute=True)


def _replace_local_pointer(elf: _Elf, address: int, target: int):
    """Return edits to both raw pointer and its optional local RELA addend."""
    old = elf.local_pointer(address)  # Reject unsupported relocation shapes.
    edits = [(elf.offset(address, 8), elf.read(address, 8), target.to_bytes(8, "little"))]
    if address in elf.relocations:
        section, relocation = elf.relocations[address][0]
        records = list(section.iter_relocations())
        indexes = [index for index, item in enumerate(records) if item["r_offset"] == address]
        if len(indexes) != 1 or int(section["sh_entsize"]) != 24:
            raise InputError("SR_MOD_MAP: unsupported local pointer storage")
        offset = int(section["sh_offset"]) + 24 * indexes[0] + 16
        if int.from_bytes(elf.data[offset:offset + 8], "little", signed=True) != old:
            raise InputError("SR_MOD_MAP: local pointer addend differs")
        edits.append((offset, elf.data[offset:offset + 8], target.to_bytes(8, "little", signed=True)))
    return edits


def _runtime_island_table(elf: _Elf, baseline: dict, modified: dict, reservation: str | None):
    """Islands require explicit readonly storage for an expanded compact table."""
    if baseline["functions"] == modified["functions"]:
        return []
    root = elf.symbols["sr_library_tables"][0]
    anchor = elf.local_pointer(root + 168)
    text_low = anchor + int.from_bytes(elf.read(root + 156, 4), "little", signed=True)
    text_high = text_low + int.from_bytes(elf.read(root + 160, 4), "little")
    if any(not text_low <= row["host_start"] < row["host_end"] <= text_high
           for row in modified["functions"] if row.get("patch_island")):
        raise InputError("SR_MOD_MAP_REBUILD_REQUIRED: island lies outside the registered translated text")
    old_address = elf.local_pointer(root + 144)
    count = int.from_bytes(elf.read(root + 152, 4), "little")
    if count != len(baseline["functions"]):
        raise InputError("SR_MOD_MAP: runtime function table count differs")
    old_rows = []
    for index in range(count):
        raw = elf.read(old_address + 16 * index, 16)
        low = anchor + int.from_bytes(raw[:4], "little", signed=True)
        old_rows.append((low, low + int.from_bytes(raw[4:8], "little"), int.from_bytes(raw[8:12], "little")))
    if sorted(old_rows) != sorted((row["host_start"], row["host_end"], row["guest_entry"]) for row in baseline["functions"]):
        raise InputError("SR_MOD_MAP: runtime function table differs from C7")
    if (not reservation or not reservation.startswith("sr_patch_function_table_")
            or reservation not in elf.symbols or elf.symbol_types[reservation] != "STT_OBJECT"):
        raise InputError("SR_MOD_MAP_REBUILD_REQUIRED: islands need a reserved compact runtime table")
    address, capacity = elf.symbols[reservation]
    table = bytearray()
    for row in modified["functions"]:
        delta, size = row["host_start"] - anchor, row["host_end"] - row["host_start"]
        if not -(1 << 31) <= delta < 1 << 31 or not 0 < size < 1 << 32:
            raise InputError("SR_MOD_MAP_REBUILD_REQUIRED: compact map cannot represent island")
        table += delta.to_bytes(4, "little", signed=True) + size.to_bytes(4, "little")
        table += row["guest_entry"].to_bytes(4, "little") + bytes(4)
    if len(table) > capacity or address % 8:
        raise InputError("SR_MOD_MAP_REBUILD_REQUIRED: compact runtime table reservation is insufficient")
    if any(int(segment["p_flags"]) & 3 for segment in elf.loads
           if int(segment["p_vaddr"]) <= address < int(segment["p_vaddr"]) + int(segment["p_filesz"])):
        raise InputError("SR_MOD_MAP_REBUILD_REQUIRED: map reservation must be readonly data")
    before = elf.read(address, len(table))
    if before != bytes(len(table)):
        raise InputError("SR_MOD_MAP_REBUILD_REQUIRED: map reservation is not pristine")
    return [(elf.offset(address, len(table)), before, bytes(table)),
            (elf.offset(root + 152, 4), elf.read(root + 152, 4), len(modified["functions"]).to_bytes(4, "little")),
            *_replace_local_pointer(elf, root + 144, address)]


def apply_linked_mod(*, link_kit: Path, symbolizer: Path, linked: Mapping[str, Path],
                     plans: Mapping[str, Path], sources: Mapping[str, Path],
                     images: Mapping[str, LiteralImage], censuses: Mapping[str, Path],
                     output: Path, function_table_reservations: Mapping[str, str] | None = None) -> dict:
    """Apply to a NEW immutable linked mod bundle; the base C5 kit stays intact.

    Supply the complete product library set so dependency IDs stay consistent.
    The bundle is a post-link product, not a relinkable replacement C5 kit.
    Re-linking changes placement and requires conversion against that new build.
    """
    if output.exists():
        raise InputError("SR_MOD_OUTPUT: use a new mod namespace")
    manifest = read_json(link_kit / "manifest.json")
    if (manifest.get("schema") != "armport_sr_c5_link_kit_v1"
            or manifest.get("artifact_identity") != tree_identity(link_kit, exclude=("manifest.json",))):
        raise InputError("SR_MOD_INPUT: C5 kit differs")
    names = set(manifest["libraries"])
    if set(linked) != names or not plans or not set(plans) <= names:
        raise InputError("SR_MOD_INPUT: complete product libraries and declared plans required")
    for name in names:
        _safe(name, "library")
    reservations = dict(function_table_reservations or {})
    if not set(reservations) <= names:
        raise InputError("SR_MOD_INPUT: reservation names an unknown product library")
    for symbol in reservations.values():
        _safe(symbol, "function table reservation")
    artifact = load_symbolizer_artifact(symbolizer)
    baseline = {item["library"]: item for item in artifact["libraries"]}
    old_id = _safe(manifest["build_id"], "base build ID")
    if (artifact.get("build_id") != old_id or set(baseline) != names
            or len(baseline) != len(artifact["libraries"]) or not 8 <= len(old_id) <= 64):
        raise InputError("SR_MOD_BUILD_ID: matching complete C7 and room for a new ID required")
    reports = {name: read_json(path) for name, path in plans.items()}
    input_paths = {"symbolizer": symbolizer}
    input_paths.update({f"linked/{name}": path for name, path in linked.items()})
    for name, report in reports.items():
        require_identity(report, "artifact_identity", "patch plan")
        if (report.get("schema") != PLAN_SCHEMA or report.get("decision") != "CONVERTED"
                or report.get("sr_contract_id") != SR_CONTRACT_ID or report.get("library") != name
                or report.get("build_id") != old_id or report.get("accepted_exact_pcs") != 0
                or name not in sources or name not in images or name not in censuses
                or images[name].link_kit.resolve() != link_kit.resolve()):
            raise InputError("SR_MOD_INPUT: incomplete or mismatched converted plan")
        for key, path in (("source", sources[name]), ("linked", linked[name]), ("symbolizer", symbolizer), ("census", censuses[name])):
            if report["inputs"].get(key) != sha256_file(path):
                raise InputError("SR_MOD_INPUT: plan input differs")
        _validate_plan_owners(report, baseline[name])
        input_paths.update({f"plan/{name}": plans[name], f"source/{name}": sources[name],
                            f"census/{name}": censuses[name], f"ownership/{name}": images[name].ownership,
                            f"srimg/{name}": images[name].srimg,
                            f"srimg_manifest/{name}": images[name].srimg.with_name(images[name].srimg.name + ".json"),
                            f"census_summary/{name}": censuses[name].with_name("census-summary.json")})
    before = {key: sha256_file(path) for key, path in input_paths.items()}
    for name, report in reports.items():
        if any(report["inputs"][key] != before[f"{key}/{name}"] for key in ("source", "linked", "census")):
            raise InputError("SR_MOD_INPUT_CHANGED: plan input changed before snapshot")
        if report["inputs"]["symbolizer"] != before["symbolizer"]:
            raise InputError("SR_MOD_INPUT_CHANGED: C7 changed before snapshot")
        if report["inputs"].get("census_summary") != before[f"census_summary/{name}"]:
            raise InputError("SR_MOD_INPUT_CHANGED: census report changed after conversion")
    recipe = stable_digest({"schema": "armport_sr_mod_build_recipe_v1", "sr_contract_id": SR_CONTRACT_ID,
                            "base_link_kit": manifest["artifact_identity"], "inputs": before,
                            "function_table_reservations": dict(sorted(reservations.items()))})
    new_id = "m" + recipe[:len(old_id) - 1]
    if new_id == old_id:
        raise InputError("SR_MOD_BUILD_ID: mod ID collides with baseline")
    mapped = update_mod_map(artifact, reports, build_id=new_id)
    mod_views = {item["library"]: item for item in mapped["libraries"]}
    binaries, mod_sources = {}, {}
    bindings = []
    for name in sorted(names):
        elf = _Elf(linked[name], machine="EM_AARCH64", bits=64)
        _validate_linked_view(elf, baseline[name])
        edits = [_runtime_build_id(elf, old_id, new_id)]
        report = reports.get(name)
        if report is not None:
            source = _Elf(sources[name], machine="EM_ARM", bits=32)
            census = validate_census_source(censuses[name], library=name, source_sha256=before[f"source/{name}"])
            binding = LiteralBinding(images[name], source=source, linked=elf, library=name,
                                     guest_base=report["guest_base"], build_id=old_id,
                                     census=census,
                                     instruction_ranges=((row["guest_pc"] - report["guest_base"],
                                                          row["guest_pc"] - report["guest_base"] + row["size"])
                                                         for row in baseline[name]["instructions"]))
            bindings.append(binding)
            source_edits = []
            for row in report["source_patches"]:
                expected, replacement = _bytes(row["expected"], "source preimage"), _bytes(row["replacement"], "source replacement")
                rva = _uint(row["rva"], "source RVA", 32)
                if row["kind"] == "literal":
                    binding.ownership.prove_bytes(rva, len(expected))
                source_edits.append((source.offset(rva, len(expected), execute=row["kind"] == "instruction"), expected, replacement))
                if rva + len(expected) > binding.byte_count or binding.data[rva:rva + len(expected)] != expected:
                    raise InputError("SR_MOD_IMAGE_REBUILD_REQUIRED: source patch is outside the copied unrelocated prefix")
                # Literal edits already name this storage. Instruction edits also
                # update the guest's readable source image, including self-reads.
                if row["kind"] == "instruction":
                    edits.append((elf.offset(binding.address + rva, len(expected)), expected, replacement))
            mod_sources[name] = _write_edits(source.data, source_edits)
            for edit in report["edits"]:
                expected, replacement = _bytes(edit["expected"], "native preimage"), _bytes(edit["replacement"], "native replacement")
                offset = elf.offset(edit["arm64_offset"], len(expected), execute=edit["kind"] == "instruction")
                if offset != edit["file_offset"]:
                    raise InputError("SR_MOD_PREIMAGE: virtual and file coordinates differ")
                if edit["kind"] == "literal" and edit["arm64_offset"] != binding.address + edit["rva"]:
                    raise InputError("SR_MOD_PREIMAGE: literal edit names another image copy")
                edits.append((offset, expected, replacement))
            edits.extend(_runtime_island_table(elf, baseline[name], mod_views[name],
                                              reservations.get(name)))
        binaries[name] = _write_edits(elf.data, edits)
        _refresh_gnu_build_id(binaries[name], elf)
    if (before != {key: sha256_file(path) for key, path in input_paths.items()}
            or read_json(link_kit / "manifest.json") != manifest or any(not binding.unchanged() for binding in bindings)):
        raise InputError("SR_MOD_INPUT_CHANGED: baseline changed during application; STOP")
    output.mkdir(parents=True)
    for folder, values in (("libraries", binaries), ("sources", mod_sources)):
        (output / folder).mkdir()
        for name, data in sorted(values.items()):
            with (output / folder / name).open("xb") as handle:
                handle.write(data)
    maps = output / "maps"
    maps.mkdir()
    map_path = maps / f"sr-map-{new_id}.json.gz"
    with map_path.open("xb") as handle:
        with gzip.GzipFile(filename="", fileobj=handle, mode="wb", mtime=0) as stream:
            stream.write((json.dumps(mapped, sort_keys=True, separators=(",", ":")) + "\n").encode())
    write_json(maps / "sr-function-table.json", {"schema": "armport_sr_function_table_v1", "schema_version": 1,
               "build_id": new_id, "libraries": [{"library": item["library"], "functions": item["functions"]}
                                                 for item in mapped["libraries"]]})
    body = {"schema": "armport_sr_linked_mod_v1", "decision": "BUILT_AWAITING_VALIDATION", "build_id": new_id,
            "base_build_id": old_id, "sr_contract_id": SR_CONTRACT_ID, "build_recipe_identity": recipe,
            "inputs": before, "base_link_kit_identity": manifest["artifact_identity"],
            "outputs": {"libraries": {name: sha256_file(output / "libraries" / name) for name in sorted(names)},
                        "sources": {name: sha256_file(output / "sources" / name) for name in sorted(mod_sources)},
                        "symbolizer": {"path": map_path.relative_to(output).as_posix(), "sha256": sha256_file(map_path)}},
            "affected_functions": {name: reports[name]["affected_functions"] for name in sorted(reports)},
            "revalidation_scope": {name: reports[name].get("revalidation_scope", "affected_owner_functions")
                                   for name in sorted(reports)},
            "invalidated_evidence": ["baseline_F_S_D_A", "baseline_native_and_source_replay"],
            "required_gates": ["fresh_mod_source_admission", "patched_linked_mod_oracle_binding", "patched_source_native_differential",
                               "predeclared_affected_and_closure_forward_reverse_replay"],
            "accepted_exact_pcs": 0}
    result = {**body, "artifact_identity": stable_digest(body)}
    write_json(output / "mod-build.json", result)  # Publish last, after every library and map.
    return result


def build_rebuilt_mod(*, inputs: ProductModuleInputs, reemissions: Mapping[str, Path], output: Path) -> dict:
    """Rebuild all C2 images and a new C5 kit from source-bound re-emission.

    C5 performs ordinary construction/audits; Android final linkage remains its
    existing remote workflow. Publish C7 afterward with ``publish_rebuilt_maps``.
    """
    if output.exists() or not reemissions or not set(reemissions) <= set(inputs.images):
        raise InputError("SR_MOD_OUTPUT: new namespace and known rebuilt images required")
    receipts = {}
    for name, path in sorted(reemissions.items()):
        report = read_json(path)
        require_identity(report, "artifact_identity", "mod re-emission")
        image = inputs.images[name]
        if (report.get("schema") != "armport_sr_patch_reemission_v1" or report.get("decision") != "REEMITTED"
                or report.get("sr_contract_id") != SR_CONTRACT_ID or not report.get("base_build_id")
                or report.get("library") != name or report.get("accepted_exact_pcs") != 0
                or report.get("inputs", {}).get("source") != sha256_file(image["source"])
                or report.get("emitted_bundle") != emitted_bundle_identity(image["emit_dir"])):
            raise InputError("SR_MOD_REBUILD_INPUT: source or emitted objects differ from admitted mod")
        receipts[name] = report
    sources = {name: sha256_file(image["source"]) for name, image in sorted(inputs.images.items())}
    emissions = {name: emitted_bundle_identity(image["emit_dir"]) for name, image in sorted(inputs.images.items())}
    boundary = sha256_file(inputs.boundary_ledger)
    thunks = tree_identity(inputs.thunk_kit)
    recipe = stable_digest({"schema": "armport_sr_rebuilt_mod_recipe_v1", "sr_contract_id": SR_CONTRACT_ID,
                            "product": dict(inputs.product),
                            "reemissions": {name: report["artifact_identity"] for name, report in receipts.items()},
                            "sources": sources, "emissions": emissions, "boundary": boundary, "thunks": thunks})
    new_id = "sr-mod-" + recipe
    if new_id == inputs.build_id or any(new_id == report["base_build_id"] for report in receipts.values()):
        raise InputError("SR_MOD_BUILD_ID: rebuilt ID collides with baseline")
    bases = {row["name"]: row["guest_base"] for row in inputs.product["images"]}
    c2_dir = output / "prelinked"
    c2 = build_guest_images([SrGuestImageSpec(name, image["source"], bases[name])
                             for name, image in sorted(inputs.images.items())],
                            load_boundary_ledger(inputs.boundary_ledger), c2_dir)
    if c2.get("decision") != "PASS":
        raise InputError("SR_MOD_C2: prelink construction failed; STOP")
    mod_images = {name: {**image, "srimg": c2_dir / f"{name}.srimg"} for name, image in inputs.images.items()}
    mod_inputs = replace(inputs, images=mod_images, prelink_dir=c2_dir, build_id=new_id)
    c5 = build_product_link_kit(mod_inputs, output / "module")
    if c5.get("linux", {}).get("decision") != "PASS":
        raise InputError("SR_MOD_C5: module construction failed; STOP")
    if (sources != {name: sha256_file(image["source"]) for name, image in sorted(inputs.images.items())}
            or emissions != {name: emitted_bundle_identity(image["emit_dir"]) for name, image in sorted(inputs.images.items())}
            or boundary != sha256_file(inputs.boundary_ledger) or thunks != tree_identity(inputs.thunk_kit)
            or any(read_json(reemissions[name]) != report for name, report in receipts.items())):
        raise InputError("SR_MOD_INPUT_CHANGED: mod inputs changed during construction; STOP")
    body = {"schema": "armport_sr_rebuilt_mod_v1", "decision": "CONSTRUCTED_AWAITING_LINK", "build_id": new_id,
            "sr_contract_id": SR_CONTRACT_ID, "build_recipe_identity": recipe,
            "sources": sources, "emissions": emissions, "rebuild_images": sorted(receipts),
            "c2_identity": c2["artifact_identity"], "c5_identity": c5["artifact_identity"],
            "rebuilt_function_counts": {name: report["functions"] for name, report in receipts.items()},
            "revalidation_scope": {name: "whole_source_library" for name in receipts},
            "required_gates": ["remote_C5_link_and_audit", "C7_actual_placement", "patched_source_native_replay"],
            "accepted_exact_pcs": 0}
    result = {**body, "artifact_identity": stable_digest(body)}
    write_json(output / "mod-build.json", result)
    return result


def publish_rebuilt_maps(*, mod: Path, emitted: Mapping[str, Path], linked: Mapping[str, Path], output: Path) -> dict:
    """Use actual linked symbols only, after the ordinary complete C5 ELF audit."""
    from .sr_module import audit_product_link

    if output.exists():
        raise InputError("SR_MOD_OUTPUT: new map namespace required")
    report = read_json(mod / "mod-build.json")
    require_identity(report, "artifact_identity", "rebuilt mod")
    kit = mod / "module/link-kit"
    manifest = read_json(kit / "manifest.json")
    names = set(manifest["libraries"])
    if (report.get("schema") != "armport_sr_rebuilt_mod_v1" or report.get("decision") != "CONSTRUCTED_AWAITING_LINK"
            or report.get("sr_contract_id") != SR_CONTRACT_ID or report.get("accepted_exact_pcs") != 0
            or manifest.get("build_id") != report["build_id"] or manifest.get("artifact_identity") != report["c5_identity"]
            or manifest["artifact_identity"] != tree_identity(kit, exclude=("manifest.json",))
            or set(linked) != names or set(emitted) != set(report["emissions"])):
        raise InputError("SR_MOD_MAP: complete matching mod kit and emission set required")
    if any(emitted_bundle_identity(path) != report["emissions"][name] for name, path in emitted.items()):
        raise InputError("SR_MOD_MAP: rebuilt emission differs")
    # Existing audit consumes a single directory and the full product set.
    parents = {path.resolve().parent for path in linked.values()}
    if len(parents) != 1 or any(path.name != name for name, path in linked.items()):
        raise InputError("SR_MOD_MAP: linked product must use its canonical library names")
    before = {name: sha256_file(path) for name, path in sorted(linked.items())}
    for name, path in linked.items():
        elf = _Elf(path, machine="EM_AARCH64", bits=64)
        # The C5 ELF audit does not by itself attest this embedded runtime ID.
        _runtime_build_id(elf, report["build_id"], report["build_id"])
    audit = audit_product_link(next(iter(parents)), kit / "manifest.json", output / "audit")
    if audit.get("decision") != "PASS":
        raise InputError("SR_MOD_LINK: complete mod ELF audit failed; STOP")
    # C5 product owners may contain multiple guest images. Merge their emitter
    # maps under the owning DSO before the normal C7 rebasing.
    from .io import read_jsonl, write_gzip_jsonl, write_jsonl

    owners = {name: [] for name in names}
    for row in manifest["product"]["images"]:
        owners[row["owner"]].append(row["name"])
    grouped = {}
    for name, images in sorted(owners.items()):
        directory = output / "emitter-views" / name
        write_gzip_jsonl(directory / "sr-map.jsonl.gz", (row for image in sorted(images)
                          for row in read_jsonl(emitted[image] / "sr-map.jsonl.gz")))
        write_jsonl(directory / "entries.jsonl", (row for image in sorted(images)
                    for row in read_jsonl(emitted[image] / "entries.jsonl")))
        grouped[name] = directory
    c7 = write_symbolizer_artifact(grouped, output / "maps", build_id=report["build_id"], linked_images=linked)
    if (before != {name: sha256_file(path) for name, path in sorted(linked.items())}
            or any(emitted_bundle_identity(path) != report["emissions"][name] for name, path in emitted.items())
            or read_json(mod / "mod-build.json") != report or read_json(kit / "manifest.json") != manifest
            or manifest["artifact_identity"] != tree_identity(kit, exclude=("manifest.json",))):
        raise InputError("SR_MOD_INPUT_CHANGED: link or emission changed during map publication; STOP")
    body = {"schema": "armport_sr_mod_maps_v1", "decision": "MAPPED_AWAITING_REPLAY", "build_id": report["build_id"],
            "mod_identity": report["artifact_identity"], "linked": before,
            "symbolizer": {"path": Path(c7["artifact"]).relative_to(output).as_posix(), "sha256": sha256_file(Path(c7["artifact"]))},
            "libraries": c7["libraries"], "instructions": c7["instructions"], "accepted_exact_pcs": 0}
    result = {**body, "artifact_identity": stable_digest(body)}
    write_json(output / "mod-maps.json", result)
    return result
