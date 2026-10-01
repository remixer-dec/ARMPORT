"""Census-wide decode consensus gate (FASTPATH reliability frame).

The gate runs before any device time and proves three things over every
census instance:

1. The SR decoder agrees with GNU objdump (an independent implementation)
   on the rendered instruction, or explicitly rejects the encoding.
2. Every Capstone field that A5-A7 templates consume agrees with the SR
   decoder, or the disagreement is proven irrelevant by counterfactual
   template emission (the template output is byte-identical when the field is
   corrected).
3. No accepted (non-fallback) PC depends on an unsupported encoding.

Fallback-lookup words are reported but never gate: they are held out of the
accepted denominator until A-tier evidence promotes them.
"""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final

from .errors import InputError
from .io import read_jsonl, stable_digest, write_gzip_jsonl, write_json
from .sr_decode import SR_DECODE_SCHEMA_VERSION
from .sr_decode_consensus import consensus_for_instance, template_depends_on_disagreement
from .sr_decode_gnu import compare_with_gnu
from .sr_template_core import TemplateContext, TemplateInstance, TemplateRegistry


SR_DECODE_GATE_SCHEMA_VERSION: Final = 1
_SOURCES: Final = ("sr_decode.py", "sr_decode_simd.py", "sr_decode_gnu.py",
                   "sr_decode_consensus.py", "sr_decode_gate.py")


def decoder_identity() -> dict[str, Any]:
    root = Path(__file__).resolve().parent
    digests = {
        name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in _SOURCES
    }
    return {
        "schema_version": SR_DECODE_SCHEMA_VERSION,
        "sources": digests,
        "decoder_id": stable_digest(digests),
    }


def legacy_template_registry() -> TemplateRegistry:
    """The Capstone-backed A5-A7 generators whose inputs the gate audits."""

    from .sr_templates_fp import register_fp_generators
    from .sr_templates_int import register_integer_generators
    from .sr_templates_mem import register_memory_generators

    registry = TemplateRegistry()
    register_integer_generators(registry)
    register_memory_generators(registry)
    register_fp_generators(registry)
    return registry


def _legacy_families() -> frozenset[str]:
    from .sr_templates_fp import FP_MNEMONICS
    from .sr_templates_int import INTEGER_MNEMONICS
    from .sr_templates_mem import MEMORY_MNEMONICS

    return frozenset(INTEGER_MNEMONICS) | frozenset(MEMORY_MNEMONICS) | frozenset(FP_MNEMONICS)


def run_decode_gate(censuses: Sequence[Path], output_dir: Path) -> dict[str, Any]:
    output_dir = output_dir.resolve()
    if output_dir.exists() and any(output_dir.iterdir()):
        raise InputError(f"SR_DECODE_GATE: output namespace is not empty: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, Any]] = []
    for path in censuses:
        if not path.is_file():
            raise InputError(f"SR_DECODE_GATE: census is missing: {path}")
        records.extend(read_jsonl(path))
    if not records:
        raise InputError("SR_DECODE_GATE: census is empty")

    gnu = {
        (item.isa, item.encoding): item
        for item in compare_with_gnu(
            (record["instance_key"]["isa"], bytes.fromhex(record["instance_key"]["encoding"]))
            for record in records
        )
    }
    registry = legacy_template_registry()
    legacy = _legacy_families()
    rows: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    pcs: Counter[str] = Counter()
    by_field: dict[tuple[str, str, str], list[int]] = defaultdict(lambda: [0, 0, 0])
    failures: list[dict[str, Any]] = []

    for ordinal, record in enumerate(records, 1):
        key = record["instance_key"]
        isa = str(key["isa"])
        encoding = bytes.fromhex(str(key["encoding"]))
        family = str(record["form_key"]["base_mnemonic"]).lower()
        library = str(record.get("library", ""))
        pc_count = int(record["pc_count"])
        fallback = int(record.get("ownership_pc_counts", {}).get("fallback_lookup_qualified", 0))
        accepted = pc_count - fallback
        address = int(record["exemplar_pcs"][0])
        comparison = gnu[(isa, encoding)]
        consensus = consensus_for_instance(isa, encoding, address)
        dependence: bool | None = None
        if consensus.status == "disagree" and family in legacy:
            instance = TemplateInstance.from_census_record(record)
            context = TemplateContext.create(ordinal, guest_pc=address)
            dependence = template_depends_on_disagreement(
                registry, instance, context, consensus.disagreements)
        status = _instance_status(comparison.status, consensus.status, family in legacy,
                                  dependence)
        counts[status] += 1
        pcs[f"{status}:accepted"] += accepted
        pcs[f"{status}:fallback"] += fallback
        for item in consensus.disagreements:
            field_key = (isa, family, item.field.split(":")[0])
            by_field[field_key][0] += 1
            by_field[field_key][1] += accepted
            by_field[field_key][2] += fallback
        if status != "agree":
            row = {
                "library": library,
                "isa": isa,
                "encoding": key["encoding"],
                "family": family,
                "exemplar_pc": address,
                "accepted_pc_count": accepted,
                "fallback_pc_count": fallback,
                "status": status,
                "gnu": {"status": comparison.status, "text": comparison.gnu,
                        "sr": comparison.sr, "reason": comparison.reason},
                "capstone": {
                    "status": consensus.status,
                    "detail": consensus.detail,
                    "fields": [
                        {"field": item.field, "sr": repr(item.sr), "capstone": repr(item.capstone)}
                        for item in consensus.disagreements
                    ],
                    "template_depends": dependence,
                },
            }
            rows.append(row)
            if accepted and status in _GATING_FAILURES:
                failures.append(row)

    rows.sort(key=lambda row: (row["library"], row["isa"], row["encoding"]))
    write_gzip_jsonl(output_dir / "decode-consensus.jsonl.gz", rows)
    summary = {
        "schema_version": SR_DECODE_GATE_SCHEMA_VERSION,
        "decoder": decoder_identity(),
        "censuses": [str(path) for path in censuses],
        "instances": len(records),
        "distinct_encodings": len(gnu),
        "status_counts": dict(sorted(counts.items())),
        "status_pcs": dict(sorted(pcs.items())),
        "capstone_field_disagreements": [
            {"isa": isa, "family": family, "field": field, "instances": values[0],
             "accepted_pcs": values[1], "fallback_pcs": values[2]}
            for (isa, family, field), values in sorted(by_field.items())
        ],
        "gating_failures": len(failures),
        "decision": "PASS" if not failures else "FAIL",
    }
    write_json(output_dir / "decode-consensus-summary.json", summary)
    return summary


_GATING_FAILURES: Final = frozenset({
    "gnu_mismatch", "sr_unsupported", "capstone_dependency", "capstone_unmodeled",
    "capstone_unmapped",
})


def _instance_status(
    gnu_status: str, capstone_status: str, legacy_family: bool, dependence: bool | None
) -> str:
    if gnu_status == "sr_unsupported" or capstone_status == "sr_unsupported":
        return "sr_unsupported"
    if gnu_status != "match":
        return "gnu_mismatch"
    if capstone_status == "agree":
        return "agree"
    if capstone_status == "capstone_unmapped":
        return "capstone_unmapped" if legacy_family else "capstone_unmapped_unused"
    if not legacy_family:
        return "capstone_disagree_unused"
    if dependence is None:
        return "capstone_unmodeled"
    if dependence:
        return "capstone_dependency"
    return "capstone_disagree_proven_independent"
