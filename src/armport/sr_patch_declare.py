"""Source-bound semantic patch declarations, before qualification/conversion."""

from pathlib import Path

from .errors import InputError
from .io import read_json, sha256_file, stable_digest
from .sr_contract import SR_CONTRACT_ID
from .sr_decode import UnsupportedEncoding, decode
from .sr_patch import _Elf, _bytes, _uint, require_same_instruction_boundary
from .sr_ledger import require_identity


def declare_instruction_patches(*, source: Path, library: str, guest_base: int, declarations) -> dict:
    """Capture real preimages only if the declared original semantics match.

    Product offsets belong in data supplied by the mod, never in a translation
    rule. Unknown/control near-misses fail before any plan or mod is published.
    This does not qualify, assemble, convert or execute the replacement.
    """
    _uint(guest_base, "guest base", 32)
    if not isinstance(library, str) or not library or not declarations:
        raise InputError("SR_PATCH_DECLARATION: library and declarations required")
    before = sha256_file(source)
    elf = _Elf(source, machine="EM_ARM", bits=32)
    patches, spans = [], []
    for row in declarations:
        rva = _uint(row.get("rva"), "source RVA", 32)
        isa = row.get("isa")
        size = {"A32": 4, "T16": 2, "T32": 4}.get(isa)
        if size is None or rva % (4 if isa == "A32" else 2) or guest_base + rva + size > 1 << 32:
            raise InputError("SR_PATCH_DECLARATION: invalid instruction boundary")
        original = elf.read(rva, size, execute=True)
        replacement = _bytes(row.get("replacement"), "replacement")
        require_same_instruction_boundary(isa, original, replacement)
        try:
            instruction = decode(isa, original, guest_base + rva)
        except UnsupportedEncoding as error:
            raise InputError("SR_PATCH_DECLARATION: unsupported original instruction") from error
        expected = row.get("original")
        # IT-bearing Thumb originals require the source packet route; this
        # adapter deliberately limits semantic capture to standalone A32.
        if isa != "A32" or not isinstance(expected, dict) or set(expected) != {"control", "condition", "link", "target_isa"}:
            raise InputError("SR_PATCH_DECLARATION: standalone A32 control semantics required")
        control = instruction.control
        if (control is None or instruction.unpredictable is not None
                or control.kind != expected["control"] or instruction.cond != expected["condition"]
                or type(expected["link"]) is not bool or control.link != expected["link"]
                or control.target is None or control.target.isa != expected["target_isa"]):
            raise InputError("SR_PATCH_DECLARATION: original instruction semantics differ")
        if "expected" in row and _bytes(row["expected"], "declared preimage") != original:
            raise InputError("SR_PATCH_PREIMAGE: explicit source preimage differs")
        patches.append({"kind": "instruction", "rva": rva, "expected": original.hex(), "replacement": replacement.hex()})
        spans.append((rva, rva + size))
    spans.sort()
    if any(right[0] < left[1] for left, right in zip(spans, spans[1:])):
        raise InputError("SR_PATCH_OVERLAP: declarations overlap")
    if before != sha256_file(source):
        raise InputError("SR_PATCH_INPUT_CHANGED: source changed during declaration")
    body = {"schema": "armport_sr_patch_declarations_v1", "decision": "DECLARED_AWAITING_QUALIFICATION",
            "sr_contract_id": SR_CONTRACT_ID, "library": library, "guest_base": guest_base,
            "source_sha256": before, "patches": sorted(patches, key=lambda item: item["rva"]), "accepted_exact_pcs": 0}
    return {**body, "artifact_identity": stable_digest(body)}


def load_patch_declarations(path: Path, *, source: Path, library: str, guest_base: int):
    report = read_json(path)
    require_identity(report, "artifact_identity", "patch declarations")
    if (report.get("schema") != "armport_sr_patch_declarations_v1"
            or report.get("decision") != "DECLARED_AWAITING_QUALIFICATION"
            or report.get("sr_contract_id") != SR_CONTRACT_ID or report.get("accepted_exact_pcs") != 0
            or report.get("library") != library or report.get("guest_base") != guest_base
            or report.get("source_sha256") != sha256_file(source)):
        raise InputError("SR_PATCH_DECLARATION: declaration source or contract differs")
    return report["patches"]
