"""SR-M2 fallback: stage an immutable mod source and re-emit whole functions.

Re-extraction, a source-bound census and a new A9 publication are required
between preparation and emission. Old CFG/IT metadata and accepted ledgers
cannot be carried across that boundary. Neither stage executes guest code.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
import re

from .sr_range_optimizer import legacy_optimizer_keywords
from .errors import InputError
from .io import read_json, read_jsonl, sha256_file, stable_digest, write_json
from .sr_contract import SR_CONTRACT_ID
from .sr_function import emit_library
from .sr_program import EmitLibrary, load_library_functions
from .sr_ledger import (
    emitted_bundle_identity, exact_key, load_a9_publication, validate_census_source,
    validate_emission_summary,
)
from .io import require_identity
from .sr_patch import _Elf, _bytes, _uint
from .sr_patch_data import DataOwnershipIndex, _Intervals
from .sr_verify_struct import verify_structural_library


REQUEST_SCHEMA = "armport_sr_patch_rebuild_request_v1"


def prepare_patch_rebuild(*, library: EmitLibrary, emitted: Path, build_id: str,
                         patches, output: Path) -> dict:
    """Prepare all declarations atomically, including every merged/shared owner.

    Replacement spans preserve file layout. Instruction-width, IT and control
    changes inside a span are handled by subsequent fresh extraction, never by
    editing old packet claims. A complete library rebuild is conservative about
    new continuations, helper dependencies and caller/callee entry changes.
    """
    if output.exists():
        raise InputError("SR_PATCH_OUTPUT: use a new rebuild namespace")
    if not patches or not build_id or library.executable_ownership is None:
        raise InputError("SR_PATCH_REBUILD_INPUT: declarations, build and ownership are required")
    if not re.fullmatch(r"[A-Za-z0-9_.+-]+", library.name) or library.name in {".", ".."}:
        raise InputError("SR_PATCH_REBUILD_INPUT: a safe library name is required")
    _uint(library.image_base, "guest base", 32)
    paths = {"source": library.source, "packets": library.packets, "census": library.census,
             "census_summary": library.census.with_name("census-summary.json"),
             "ownership": library.executable_ownership}
    before = {key: sha256_file(path) for key, path in paths.items()}
    before["emitted_bundle"] = emitted_bundle_identity(emitted)
    validate_emission_summary(emitted, library=library.name, image_base=library.image_base)
    census = validate_census_source(library.census, library=library.name, source_sha256=before["source"])
    if any(census.get("inputs", {}).get(producer, {}).get("sha256") != before[key]
           for producer, key in (("packets", "packets"), ("executable_ownership", "ownership"))):
        raise InputError("SR_PATCH_SOURCE_BINDING_REQUIRED: rebuild inputs differ from the source census")
    source = _Elf(library.source, machine="EM_ARM", bits=32)
    functions, _, _ = load_library_functions(library)
    packet_pcs = {}
    function_ids = set()
    for function in functions:
        if function.function_id in function_ids:
            raise InputError("SR_PATCH_MAP: duplicate packet function owner")
        function_ids.add(function.function_id)
        for pc in function.pcs:
            key = function.function_id, pc.rva
            if key in packet_pcs:
                raise InputError("SR_PATCH_MAP: duplicate packet instruction owner")
            packet_pcs[key] = pc
    owners = defaultdict(set)
    instructions = {}
    seen_owners = set()
    for row in read_jsonl(emitted / "sr-map.jsonl.gz"):
        rva, _, size = exact_key(row)
        owner = row["function"], rva
        pc = packet_pcs.get(owner)
        if (owner in seen_owners or row.get("library", library.name) != library.name
                or row.get("guest_pc") != library.image_base + rva
                or pc is None or pc.encoding.hex() != row.get("encoding")
                or pc.isa != row.get("isa") or pc.size != size):
            raise InputError("SR_PATCH_MAP: source, packets and rebuild owner map disagree")
        seen_owners.add(owner)
        key = row["isa"], size, row["encoding"]
        if instructions.setdefault(rva, key) != key:
            raise InputError("SR_PATCH_MAP: shared source owners disagree")
        owners[rva].add(row["function"])
    if seen_owners != set(packet_pcs):
        raise InputError("SR_PATCH_MAP: rebuild map is missing source instruction owners")
    ordered = sorted((rva, rva + item[1]) for rva, item in instructions.items())
    if any(right[0] < left[1] for left, right in zip(ordered, ordered[1:])):
        raise InputError("SR_PATCH_MAP: source instruction boundaries overlap")
    ownership = read_json(library.executable_ownership)
    require_identity(ownership, "ledger_id", "rebuild ownership")
    data = DataOwnershipIndex(source, ownership, ordered)
    declarations = []
    writes = []
    affected = set()
    for patch in patches:
        kind = patch.get("kind", "instruction")
        if patch.get("library", library.name) != library.name or kind not in {"instruction", "literal"}:
            raise InputError("SR_PATCH_INPUT: unknown kind or a different library")
        rva = _uint(patch.get("rva"), "ARM32 offset", 32)
        expected = _bytes(patch.get("expected"), "expected ARM32 bytes")
        replacement = _bytes(patch.get("replacement"), "replacement ARM32 bytes")
        if len(expected) != len(replacement):
            raise InputError("SR_PATCH_REBUILD_LAYOUT: replacements must preserve their source byte span")
        if kind == "instruction":
            end, cursor = rva + len(expected), rva
            while cursor < end:
                original = instructions.get(cursor)
                if original is None or cursor + original[1] > end:
                    raise InputError("SR_PATCH_UNOWNED: declaration is not a complete contiguous instruction span")
                relative = cursor - rva
                if bytes.fromhex(original[2]) != expected[relative:relative + original[1]]:
                    raise InputError("SR_PATCH_PREIMAGE: instruction span differs from source owners")
                affected.update(owners[cursor])
                cursor += original[1]
        else:
            data.prove_bytes(rva, len(expected))
            affected.update(function.function_id for function in functions)
        offset = source.offset(rva, len(expected), execute=kind == "instruction")
        if source.data[offset:offset + len(expected)] != expected:
            raise InputError("SR_PATCH_PREIMAGE: rebuild source bytes differ")
        writes.append((offset, expected, replacement))
        declarations.append({"kind": kind, "rva": rva, "expected": expected.hex(),
                             "replacement": replacement.hex(), "owners": sorted(owners.get(rva, ()))})
    writes.sort()
    if any(right[0] < left[0] + len(left[1]) for left, right in zip(writes, writes[1:])):
        raise InputError("SR_PATCH_OVERLAP: rebuild declarations overlap")
    modified = bytearray(source.data)
    for offset, expected, replacement in writes:
        modified[offset:offset + len(expected)] = replacement
    after = {key: sha256_file(path) for key, path in paths.items()}
    after["emitted_bundle"] = emitted_bundle_identity(emitted)
    if before != after:
        raise InputError("SR_PATCH_INPUT_CHANGED: source build changed during preparation")
    # This is a new mod input, never a replacement of the original source ELF.
    output.mkdir(parents=True)
    mod_source = output / "mod-source.so"
    with mod_source.open("xb") as handle:
        handle.write(modified)
    body = {"schema": REQUEST_SCHEMA, "decision": "REBUILD_REQUIRED", "library": library.name,
            "base_build_id": build_id, "guest_base": library.image_base, "sr_contract_id": SR_CONTRACT_ID,
            "inputs": before, "mod_source": mod_source.name, "mod_source_sha256": sha256_file(mod_source),
            "patches": sorted(declarations, key=lambda row: row["rva"]),
            "affected_owner_functions": sorted(affected), "reemit_scope": "whole_source_library",
            "invalidated_artifacts": ["source_packets_and_census", "source_bound_F_S_D_A_ledgers",
                                      "prelinked_guest_image", "linked_build_and_C7_maps"],
            "required_stages": ["fresh_source_extraction_and_ownership", "fresh_census",
                                "qualify_new_instances_and_publish_source_bound_A9", "reemit_and_B2",
                                "rebuild_C2_C5_with_new_build_id", "patched_source_native_differential_and_replay"],
            "accepted_exact_pcs": 0}
    report = {**body, "artifact_identity": stable_digest(body)}
    write_json(output / "rebuild-request.json", report)
    return report


@legacy_optimizer_keywords
def reemit_patch_rebuild(*, request: Path, library: EmitLibrary, structural: Path, a9: Path, output: Path,
                        assembler: str = "aarch64-linux-gnu-as", workers: int | None = None,
                        range_optimizer: str | None = None) -> dict:
    """Re-emit the complete mod library after its fresh source admission.

    B2 is mandatory and stops on its first failure. This constructs objects;
    no guest-PC execution, D/A publication, native link or installation occurs.
    """
    if output.exists():
        raise InputError("SR_PATCH_OUTPUT: use a new re-emission namespace")
    report = read_json(request)
    require_identity(report, "artifact_identity", "patch rebuild request")
    source = (request.parent / report.get("mod_source", "")).resolve()
    spec = library
    if not re.fullmatch(r"[A-Za-z0-9_.+-]+", spec.name) or spec.name in {".", ".."}:
        raise InputError("SR_PATCH_REBUILD_INPUT: a safe library name is required")
    if (report.get("schema") != REQUEST_SCHEMA or report.get("decision") != "REBUILD_REQUIRED"
            or report.get("sr_contract_id") != SR_CONTRACT_ID or report.get("reemit_scope") != "whole_source_library"
            or not source.is_relative_to(request.parent.resolve()) or spec.source.resolve() != source
            or report.get("library") != spec.name or report.get("guest_base") != spec.image_base
            or report.get("mod_source_sha256") != sha256_file(source)):
        raise InputError("SR_PATCH_REBUILD_INPUT: request and mod source binding differ")
    paths = {"source": source, "packets": spec.packets, "census": spec.census,
             "census_summary": spec.census.with_name("census-summary.json"), "structural": structural}
    if spec.executable_ownership is None:
        raise InputError("SR_PATCH_REBUILD_INPUT: fresh executable ownership is required")
    paths["ownership"] = spec.executable_ownership
    before = {key: sha256_file(path) for key, path in paths.items()}
    census = validate_census_source(spec.census, library=spec.name, source_sha256=before["source"])
    for producer, key in (("packets", "packets"), ("executable_ownership", "ownership"),
                          ("structural_scope", "structural")):
        if census.get("inputs", {}).get(producer, {}).get("sha256") != before[key]:
            raise InputError("SR_PATCH_REBUILD_INPUT: fresh extraction/census scope binding differs")
    a9_report, _ = load_a9_publication(a9)
    # Admission checks exact instances, not only form names or old PC counts.
    functions, _, _ = load_library_functions(spec)
    wanted = {(pc.rva, pc.isa, pc.size, pc.encoding.hex(), pc.it_cond)
              for function in functions for pc in function.pcs}
    changed_spans = _Intervals((row["rva"], row["rva"] + len(bytes.fromhex(row["replacement"])))
                              for row in report["patches"] if row["kind"] == "instruction")
    changed = {key for key in wanted if changed_spans.overlaps(key[0], key[0] + key[2])}
    qualified = set()
    published = set()
    for row in read_jsonl(a9 / "sr-f-tier-exact-pcs.jsonl.gz"):
        if row.get("library") == spec.name:
            instance = row.get("instance", {})
            key = row.get("rva"), instance.get("isa"), row.get("size"), instance.get("encoding"), instance.get("it_cond")
            if key in published:
                raise InputError("SR_PATCH_REBUILD_QUALIFICATION: duplicate exact PC")
            if row.get("tier") == "F" and row.get("status") in {"qualified", "waived"}:
                qualified.add(key)
                published.add(key)
            elif row.get("tier") is None and row.get("status") == "trap":
                published.add(key)  # Preserve explicit unchanged A9 trap holdouts.
            else:
                raise InputError("SR_PATCH_REBUILD_QUALIFICATION: unknown A9 disposition")
    if not wanted or not wanted <= published or not changed <= qualified:
        raise InputError("SR_PATCH_REBUILD_QUALIFICATION_REQUIRED: qualify the complete rebuilt source cohort before emission")
    output.mkdir(parents=True)
    emission = emit_library(spec, output / "emitted", assemble=True, workers=workers,
                            assembler=assembler, range_optimizer_version=range_optimizer)
    if emission.get("decision") != "PASS":
        raise InputError("SR_PATCH_REBUILD_EMISSION: whole-library construction failed; STOP")
    b2 = verify_structural_library(spec, output / "emitted" / spec.name, output / "structural-revalidation",
                                  f_tier=a9 / "sr-f-tier-exact-pcs.jsonl.gz")
    if b2.get("decision") != "PASS" or b2.get("s_tier_published") is not True:
        raise InputError("SR_PATCH_REBUILD_B2: structural revalidation failed; STOP")
    if (before != {key: sha256_file(path) for key, path in paths.items()}
            or load_a9_publication(a9)[0]["report_id"] != a9_report["report_id"]
            or read_json(request) != report):
        raise InputError("SR_PATCH_INPUT_CHANGED: rebuild inputs changed during re-emission")
    body = {"schema": "armport_sr_patch_reemission_v1", "decision": "REEMITTED", "library": spec.name,
            "sr_contract_id": SR_CONTRACT_ID, "base_build_id": report["base_build_id"],
            "request_identity": report["artifact_identity"], "inputs": before,
            "a9_report_id": a9_report["report_id"], "reemit_scope": "whole_source_library",
            "functions": emission["functions"], "structural_exact_pcs": b2["promotion"]["exact_pcs"],
            "emitted_bundle": emitted_bundle_identity(output / "emitted" / spec.name),
            "follow_up": ["rebuild_C2_C5_with_new_build_id", "regenerate_C7_maps",
                          "patched_source_native_differential_and_replay"], "accepted_exact_pcs": 0}
    result = {**body, "artifact_identity": stable_digest(body)}
    write_json(output / "re-emission.json", result)
    return result
