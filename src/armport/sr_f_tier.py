"""SR-A9 campaign aggregation and exact-PC F-tier publication.

SR-A5 through SR-A8 deliberately publish one ledger per instruction family.
This module is the only place that turns those family ledgers into the
backend-wide F-tier ledger.  It replays planning (but not device execution),
checks that the current generators still have the exact qualified template
identities, accounts for the two declared HLE SVC sites and the listed A8
traps, and expands the result over the canonical exact-PC scopes.

The exact-PC artifact is keyed by ``(library, rva, isa, size)``.  An instance
key is not sufficient: the same encoding can occur at PCs whose product
control-transfer bindings have different shapes.
"""

from __future__ import annotations

import gc
import json
import multiprocessing
import os
import re
import shutil
import tempfile
import time
from collections import Counter, OrderedDict, defaultdict, deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from concurrent.futures import Future, ProcessPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final

from elftools.elf.elffile import ELFFile

from .sr_compact_index import read_published_jsonl
from .errors import InputError
from .io import (
    read_json,
    sha256_file,
    stable_digest,
    write_gzip_jsonl,
    write_json,
)
from .sr_contract import get_sr_contract
from .sr_decode import UnsupportedEncoding
from .sr_function import product_registry
from .sr_program import EmitLibrary, load_library_functions
from .sr_emitter import template_identity_hash
from .sr_memory_alignment import SR_MEMORY_ALIGNMENT_BRK
from .sr_templates_ctl import SR_GUEST_UNDEFINED_BRK
from .sr_range_optimizer import legacy_optimizer_keywords
from .sr_range_optimizer import RangeOptimizerTemplateRegistry, require_range_optimizer_version
from .sr_qualify import _template_hash
from .sr_qualify_ctl import build_control_qualification_plan
from .sr_qualify_fp import build_fp_qualification_plan
from .sr_qualify_int import build_integer_qualification_plan
from .sr_qualify_mem import build_memory_qualification_plan
from .sr_template_core import (
    TemplateContext,
    TemplateInstance,
    TemplateRegistry,
    TemplateResult,
    emit_unsupported_trap,
)
from .sr_target_exec import (
    SrLandingPad,
    assemble_template,
    assemble_template_group,
    assemble_template_identity,
)
from .sr_templates_ctl import (
    ControlUnsupported,
    bind_control,
    control_harness_registry,
    control_template,
    decode_instance,
    harness_binding,
)
from .sr_templates_fp import fp_template_registry
from .sr_templates_int import integer_template_registry
from .sr_templates_mem import memory_template_registry
from .worker_process import exit_with_parent


SR_F_TIER_SCHEMA_VERSION: Final = 1
_MIN_INSTANCE_VECTORS: Final = 64
_MIN_FORM_VECTORS: Final = 4_096
_EXPECTED_FAMILIES: Final = ("a5", "a6", "a7", "a8")
_EXPECTED_GATES: Final = {
    "a5": "sr-a5-integer-campaign",
    "a6": "sr-a6-memory-campaign",
    "a7": "sr-a7-fp-campaign",
    "a8": "sr-a8-control-campaign",
}
_IDENTITY_EXTERNAL_CALLS: Final = {
    "svc": frozenset({"sr_svc"}),
}
_EXACT_PC_BATCH_SIZE: Final = 2_048
_MAX_EXACT_PC_WORKERS: Final = 64
_MAX_ENCODING_CACHE_ENTRIES: Final = 2_048
_ENCODING_GROUP_SIZE: Final = 64
_ASM_SYMBOL = re.compile(r"(?<![A-Za-z0-9_.$])[A-Za-z_.$][A-Za-z0-9_.$]*(?![A-Za-z0-9_.$])")
_ASM_LABEL = re.compile(r"^\s*([A-Za-z_.$][A-Za-z0-9_.$]*):\s*$")


class _EncodingCache(OrderedDict):
    """Bounded O(1) worker-local reuse; never changes emitted bytes or identities.

    PC-bearing fault records and control bindings generate unique keys across
    a large exact-PC scope. Retaining every such key has no reuse benefit and
    can exhaust the process pool's memory even though its job queue is bounded.
    """

    def __init__(self, limit: int = _MAX_ENCODING_CACHE_ENTRIES):
        if type(limit) is not int or limit <= 0:
            raise ValueError("encoding-cache limit must be positive")
        super().__init__()
        self.limit = limit

    def get(self, key, default=None):
        if key not in self:
            return default
        self.move_to_end(key)
        return self[key]

    def __setitem__(self, key, value):
        super().__setitem__(key, value)
        self.move_to_end(key)
        while len(self) > self.limit:
            self.popitem(last=False)


@dataclass(frozen=True, slots=True)
class FQualificationEvidence:
    family: str
    library: str
    form_key: Mapping[str, Any]
    instance: TemplateInstance
    status: str
    reason: str | None
    vector_count: int
    accepted_pc_count: int
    fallback_pc_count: int
    qualification_template_hash: str
    instance_id: int | None
    source_record: Mapping[str, Any] | None = None

    @property
    def key(self) -> tuple[str, str, str, str | None]:
        return (
            self.library,
            self.instance.isa,
            self.instance.encoding.hex(),
            self.instance.it_cond,
        )


@dataclass(frozen=True, slots=True)
class _CampaignResult:
    family: str
    ledger: Mapping[str, Any]
    evidence: tuple[FQualificationEvidence, ...]
    mismatch_instances: tuple[dict[str, Any], ...]
    summary: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class _ExactPcWork:
    library: str
    rva: int
    isa: str
    size: int
    guest_pc: int
    evidence_index: int


@dataclass(frozen=True, slots=True)
class _ExactPcEvidence:
    family: str
    instance: TemplateInstance
    status: str
    reason: str | None
    qualification_template_hash: str
    vector_count: int


_EXACT_PC_WORKER_REGISTRY: Any = None
_EXACT_PC_WORKER_EVIDENCE: tuple[_ExactPcEvidence, ...] = ()
_EXACT_PC_WORKER_ENCODING_CACHE: dict[
    tuple[object, ...], tuple[bytes, bytes, bytes, bytes]
] = {}


def _report(
    callback: Callable[[Mapping[str, Any]], object] | None,
    *,
    started: float,
    phase: str,
    progress: float,
    completed: int = 0,
    total: int = 0,
    cpus_active: int = 1,
) -> None:
    if callback is None:
        return
    elapsed = time.monotonic() - started
    eta = elapsed * (100.0 - progress) / progress if progress > 0 else 0.0
    try:
        callback({
            "stage": "sr-a9-f-tier-publication",
            "phase": phase,
            "progress": progress,
            "total_progress_all_tasks": progress,
            "uptime": elapsed,
            "eta": max(0.0, eta),
            "items_completed": completed,
            "items_total": total,
            "cpus_active": cpus_active,
            "cpus_total": cpus_active,
        })
    except Exception:
        pass


def _canonical_censuses(
    censuses: Sequence[Path], expected_libraries: set[str],
) -> tuple[Path, ...]:
    by_library: dict[str, Path] = {}
    for path in censuses:
        if not path.is_file():
            raise InputError(f"SR_A9_INPUT: census is missing: {path}")
        first = next(read_published_jsonl(path), None)
        library = first.get("library") if isinstance(first, Mapping) else None
        if not isinstance(library, str) or not library:
            raise InputError("SR_A9_INPUT: census has no library binding")
        if library in by_library:
            raise InputError("SR_A9_INPUT: duplicate library census")
        by_library[library] = path
    if not expected_libraries or set(by_library) != expected_libraries:
        raise InputError("SR_A9_INPUT: censuses must exactly bind the requested libraries")
    return tuple(by_library[name] for name in sorted(by_library))


def _instance_record(instance: TemplateInstance) -> dict[str, Any]:
    return {
        "isa": instance.isa,
        "encoding": instance.encoding.hex(),
        "it_cond": instance.it_cond,
    }


def _instance_key(value: Mapping[str, Any]) -> tuple[str, str, str | None]:
    isa = value.get("isa")
    encoding = value.get("encoding")
    condition = value.get("it_cond")
    if (
        isa not in {"A32", "T16", "T32"}
        or not isinstance(encoding, str)
        or condition is not None and not isinstance(condition, str)
    ):
        raise InputError("SR_A9_LEDGER: malformed instance key")
    return str(isa), encoding, condition


def _status(value: object) -> tuple[str, str | None]:
    text = str(value)
    if text == "qualified":
        return text, None
    if text.startswith("waived:") and len(text) > len("waived:"):
        return "waived", text.split(":", 1)[1]
    if text == "trap":
        return text, None
    raise InputError(f"SR_A9_LEDGER: disallowed qualification status {text!r}")


def _validate_ledger_identity(ledger: Mapping[str, Any]) -> None:
    identity = ledger.get("form_ledger_id")
    body = {key: value for key, value in ledger.items() if key != "form_ledger_id"}
    if not isinstance(identity, str) or identity != stable_digest(body):
        raise InputError("SR_A9_LEDGER: form ledger content identity is invalid")


def _flatten_records(ledger: Mapping[str, Any]) -> dict[int, tuple[Mapping[str, Any], Mapping[str, Any]]]:
    records: dict[int, tuple[Mapping[str, Any], Mapping[str, Any]]] = {}
    forms = ledger.get("forms")
    if not isinstance(forms, list):
        raise InputError("SR_A9_LEDGER: forms are missing")
    for form in forms:
        if not isinstance(form, Mapping) or not isinstance(form.get("form_key"), Mapping):
            raise InputError("SR_A9_LEDGER: form entry is malformed")
        instances = form.get("instances")
        if not isinstance(instances, list) or not instances:
            raise InputError("SR_A9_LEDGER: form has no instances")
        representative = 0
        for record in instances:
            if not isinstance(record, Mapping) or type(record.get("instance_id")) is not int:
                raise InputError("SR_A9_LEDGER: instance record is malformed")
            instance_id = int(record["instance_id"])
            if instance_id in records:
                raise InputError("SR_A9_LEDGER: duplicate campaign instance ID")
            vector_count = record.get("vector_count")
            if type(vector_count) is not int or vector_count < 0:
                raise InputError("SR_A9_LEDGER: vector count is malformed")
            representative = max(representative, vector_count)
            records[instance_id] = (form, record)
        if form.get("status") != "qualified" or representative < _MIN_FORM_VECTORS:
            raise InputError("SR_A9_FORM_GATE: form lacks a 4,096-vector representative")
    return records


def _campaign_mismatches(
    path: Path,
    records: Mapping[int, tuple[Mapping[str, Any], Mapping[str, Any]]],
) -> tuple[dict[str, Any], ...]:
    grouped: dict[int, Counter[str]] = defaultdict(Counter)
    totals: Counter[int] = Counter()
    mismatch_path = path / "mismatches.jsonl"
    if not mismatch_path.is_file():
        raise InputError("SR_A9_INPUT: campaign mismatch stream is missing")
    for mismatch in read_published_jsonl(mismatch_path):
        instance_id = mismatch.get("instance_id")
        fields = mismatch.get("fields")
        if type(instance_id) is not int or not isinstance(fields, list):
            raise InputError("SR_A9_MISMATCH: malformed mismatch record")
        if instance_id not in records:
            raise InputError("SR_A9_MISMATCH: mismatch names an unknown instance")
        totals[instance_id] += 1
        grouped[instance_id].update(str(field) for field in fields)
    result = []
    for instance_id in sorted(totals):
        _, record = records[instance_id]
        status, reason = _status(record.get("status"))
        if status != "waived":
            raise InputError("SR_A9_MISMATCH: an unwaived host/device mismatch remains")
        result.append({
            "instance_id": instance_id,
            "mismatch_vectors": totals[instance_id],
            "field_counts": dict(sorted(grouped[instance_id].items())),
            "waiver": reason,
        })
    return tuple(result)


# Device results do not depend on the range optimizer: cached or device fallback.
_RANGE_EVIDENCE_POLICIES = ("cache-only", "reuse")


@legacy_optimizer_keywords
def _validate_campaign(
    family: str,
    path: Path,
    cases: Sequence[Any],
    registry: TemplateRegistry,
    *,
    range_optimizer_version: str | None = None,
) -> _CampaignResult:
    if not path.is_dir():
        raise InputError(f"SR_A9_INPUT: {family.upper()} campaign is missing")
    summary = read_json(path / "qualification-summary.json")
    plan = read_json(path / "qualification-plan.json")
    ledger = read_json(path / "form-ledger.json")
    _validate_ledger_identity(ledger)
    if summary.get("decision") != "PASS" or summary.get("gate") != _EXPECTED_GATES[family]:
        raise InputError(f"SR_A9_CAMPAIGN: {family.upper()} is not an accepted full campaign")
    if plan.get("phase") != "campaign":
        raise InputError(f"SR_A9_CAMPAIGN: {family.upper()} is not a campaign plan")
    if range_optimizer_version is not None and (
        summary.get("range_optimizer", summary.get("peephole", {})).get("version") != range_optimizer_version
        or plan.get("range_optimizer", plan.get("peephole", {})).get("version") != range_optimizer_version
        or summary.get("range_optimizer", summary.get("peephole", {})).get("evidence_policy") not in _RANGE_EVIDENCE_POLICIES
        or plan.get("range_optimizer", plan.get("peephole", {})).get("evidence_policy") not in _RANGE_EVIDENCE_POLICIES
    ):
        raise InputError(f"SR_A9_CAMPAIGN: {family.upper()} range optimizer version differs")
    records = _flatten_records(ledger)
    by_id = {int(case.instance_id): case for case in cases}
    if set(records) != set(by_id):
        raise InputError(f"SR_A9_CAMPAIGN: {family.upper()} instance accounting differs")
    evidence: list[FQualificationEvidence] = []
    status_counts: Counter[str] = Counter()
    for instance_id in sorted(by_id):
        case = by_id[instance_id]
        form, record = records[instance_id]
        instance_value = record.get("instance")
        if not isinstance(instance_value, Mapping) or _instance_key(instance_value) != (
            case.template_instance.isa,
            case.template_instance.encoding.hex(),
            case.template_instance.it_cond,
        ):
            raise InputError(f"SR_A9_CAMPAIGN: {family.upper()} instance binding differs")
        if dict(form["form_key"]) != dict(case.form_key):
            raise InputError(f"SR_A9_CAMPAIGN: {family.upper()} form binding differs")
        status, reason = _status(record.get("status"))
        if status not in {"qualified", "waived"}:
            raise InputError(f"SR_A9_CAMPAIGN: {family.upper()} has a non-promotable result")
        vector_count = record.get("vector_count")
        if type(vector_count) is not int or (
            status == "qualified" and vector_count < _MIN_INSTANCE_VECTORS
        ):
            raise InputError(f"SR_A9_INSTANCE_GATE: {family.upper()} has insufficient vectors")
        context = TemplateContext.create(instance_id, guest_pc=case.guest_pc)
        current = registry.emit(case.template_instance, context)
        current_hash = _template_hash(current)
        if record.get("template_hash") != current_hash:
            raise InputError(f"SR_A9_TEMPLATE_CHANGE: {family.upper()} requires requalification")
        if int(record.get("accepted_pc_count", -1)) != case.accepted_pc_count:
            raise InputError(f"SR_A9_CAMPAIGN: {family.upper()} exact-PC weight differs")
        if int(record.get("fallback_pc_count", -1)) != case.fallback_pc_count:
            raise InputError(f"SR_A9_CAMPAIGN: {family.upper()} fallback weight differs")
        status_counts[status] += 1
        evidence.append(FQualificationEvidence(
            family=family,
            library=case.template_instance.library,
            form_key=dict(case.form_key),
            instance=case.template_instance,
            status=status,
            reason=reason,
            vector_count=vector_count,
            accepted_pc_count=case.accepted_pc_count,
            fallback_pc_count=case.fallback_pc_count,
            qualification_template_hash=current_hash,
            instance_id=instance_id,
            source_record=record,
        ))
    expected_exact = sum(case.accepted_pc_count for case in cases)
    if (
        summary.get("planned_instances") != len(cases)
        or summary.get("instances") != len(cases)
        or summary.get("planned_exact_pc") != expected_exact
        or summary.get("exact_pc", {}).get("accepted_numerator") != expected_exact
        or summary.get("exact_pc", {}).get("accepted_denominator") != expected_exact
        or summary.get("status_counts") != dict(sorted(status_counts.items()))
    ):
        raise InputError(f"SR_A9_CAMPAIGN: {family.upper()} summary is inconsistent")
    mismatches = _campaign_mismatches(path, records)
    return _CampaignResult(family, ledger, tuple(evidence), mismatches, summary)


def _census_records(censuses: Sequence[Path]) -> tuple[dict[str, Any], ...]:
    result = []
    seen: set[tuple[str, str, str, str | None]] = set()
    for path in censuses:
        for record in read_published_jsonl(path):
            instance = TemplateInstance.from_census_record(record)
            key = (record["library"], instance.isa, instance.encoding.hex(), instance.it_cond)
            if key in seen:
                raise InputError("SR_A9_CENSUS: duplicate library instance key")
            seen.add(key)
            result.append(record)
    return tuple(result)


def _accepted_counts(record: Mapping[str, Any]) -> tuple[int, int]:
    count = record.get("pc_count")
    ownership = record.get("ownership_pc_counts")
    if type(count) is not int or not isinstance(ownership, Mapping):
        raise InputError("SR_A9_CENSUS: malformed exact-PC counts")
    fallback = ownership.get("fallback_lookup_qualified", 0)
    if type(fallback) is not int or not 0 <= fallback <= count:
        raise InputError("SR_A9_CENSUS: malformed fallback count")
    return count - fallback, fallback


def _add_nonexecuted_instances(
    records: Sequence[Mapping[str, Any]],
    evidence: dict[tuple[str, str, str, str | None], FQualificationEvidence],
    control_plan: Any,
    registry: TemplateRegistry | None = None,
) -> None:
    traps = {
        (str(item["library"]), str(item["isa"]), str(item["encoding"])): item
        for item in control_plan.trap_instances
    }
    statics = {
        (str(item["library"]), str(item["isa"]), str(item["encoding"])): item
        for item in getattr(control_plan, "static_instances", ())
    }
    if registry is None:
        registry = product_registry()
    contract = get_sr_contract()
    for record in records:
        instance = TemplateInstance.from_census_record(record)
        key = (instance.library, instance.isa, instance.encoding.hex(), instance.it_cond)
        if key in evidence:
            continue
        accepted, fallback = _accepted_counts(record)
        exemplars = record.get("exemplar_pcs")
        if not isinstance(exemplars, list) or not exemplars or type(exemplars[0]) is not int:
            raise InputError("SR_A9_CENSUS: instance exemplar is malformed")
        context = TemplateContext.create(0, guest_pc=int(exemplars[0]), contract=contract)
        family_name = str(record["form_key"].get("base_mnemonic", "")).lower()
        if accepted == 0:
            # Fallback lookup PCs are outside the executable qualification
            # scope.  In particular, a supported template is not evidence
            # that an all-fallback instance ran on the device.  Keep these
            # instances held out rather than mislabelling them as qualified
            # or requiring them to be unsupported traps.
            continue
        if family_name == "svc" and accepted:
            result = registry.emit(instance, context)
            evidence[key] = FQualificationEvidence(
                family="a6",
                library=instance.library,
                form_key=dict(record["form_key"]),
                instance=instance,
                status="waived",
                reason="hle_native",
                vector_count=0,
                accepted_pc_count=accepted,
                fallback_pc_count=fallback,
                qualification_template_hash=_template_hash(result),
                instance_id=None,
            )
            continue
        static = statics.get((instance.library, instance.isa, instance.encoding.hex()))
        if static is not None:  # A8 self-loop: no observable exit; counted as waived.
            result = registry.emit(instance, context)
            evidence[key] = FQualificationEvidence(
                family="a8",
                library=instance.library,
                form_key=dict(record["form_key"]),
                instance=instance,
                status="waived",
                reason=str(static["reason"]),
                vector_count=0,
                accepted_pc_count=accepted,
                fallback_pc_count=fallback,
                qualification_template_hash=_template_hash(result),
                instance_id=None,
            )
            continue
        trap = traps.get((instance.library, instance.isa, instance.encoding.hex()))
        result = registry.emit(instance, context)
        if trap is None or result.trap_code != trap.get("reason"):
            raise InputError("SR_A9_TRAP_GATE: accepted unqualified instance is not listed")
        reason = str(trap["reason"])
        evidence[key] = FQualificationEvidence(
            family="a8",
            library=instance.library,
            form_key=dict(record["form_key"]),
            instance=instance,
            status="trap",
            reason=reason,
            vector_count=0,
            accepted_pc_count=accepted,
            fallback_pc_count=fallback,
            qualification_template_hash=_template_hash(result),
            instance_id=None,
        )


def _trap_gate(
    evidence: Iterable[FQualificationEvidence],
    *,
    mbexp_pc_denominator: int,
) -> dict[str, Any]:
    trap_pcs = Counter()
    trap_instances = Counter()
    mbexp_traps = 0
    total_traps = 0
    for item in evidence:
        if item.status != "trap":
            continue
        family = str(item.form_key.get("base_mnemonic", "")).lower()
        trap_instances[family] += 1
        trap_pcs[family] += item.accepted_pc_count
        total_traps += item.accepted_pc_count
        if item.library == "libMBExpMobile.so":
            mbexp_traps += item.accepted_pc_count
    threshold = mbexp_pc_denominator // 1000
    oversized = {name: count for name, count in trap_pcs.items() if count > 100}
    if mbexp_traps > threshold or oversized:
        raise InputError("SR_A9_TRAP_GATE: listed traps exceed the configured limit")
    return {
        "instances": sum(trap_instances.values()),
        "exact_pcs": total_traps,
        "mbexp_exact_pcs": mbexp_traps,
        "mbexp_limit": threshold,
        "family_exact_pcs": dict(sorted(trap_pcs.items())),
    }


def _build_form_ledger(
    evidence: Sequence[FQualificationEvidence],
    campaigns: Sequence[_CampaignResult],
    trap_gate: Mapping[str, Any],
    *,
    fallback_only_instances: int,
    fallback_held_out: int,
) -> dict[str, Any]:
    groups: dict[str, list[FQualificationEvidence]] = defaultdict(list)
    forms: dict[str, Mapping[str, Any]] = {}
    for item in evidence:
        text = json.dumps(item.form_key, sort_keys=True, separators=(",", ":"))
        groups[text].append(item)
        forms[text] = item.form_key
    form_records = []
    for text in sorted(groups):
        values = sorted(groups[text], key=lambda item: item.key)
        statuses = Counter(item.status for item in values)
        if set(statuses) <= {"qualified", "waived"}:
            form_status = "qualified"
        elif set(statuses) == {"trap"}:
            form_status = "trap"
        else:
            form_status = "mixed"
        instances = []
        for item in values:
            record = {
                "library": item.library,
                "qualification_family": item.family,
                "instance": _instance_record(item.instance),
                "instance_id": item.instance_id,
                "template_hash": item.qualification_template_hash,
                "vector_count": item.vector_count,
                "accepted_pc_count": item.accepted_pc_count,
                "fallback_pc_count": item.fallback_pc_count,
                "status": item.status,
                "reason": item.reason,
            }
            instances.append(record)
        form_records.append({
            "form_key": dict(forms[text]),
            "template_set_hash": stable_digest(sorted({
                item.qualification_template_hash for item in values
            })),
            "status": form_status,
            "instances": instances,
        })
    status_counts = Counter(item.status for item in evidence)
    exact_counts = Counter()
    for item in evidence:
        exact_counts[item.status] += item.accepted_pc_count
    first = campaigns[0].ledger
    body = {
        "schema_version": SR_F_TIER_SCHEMA_VERSION,
        "sr_contract_id": first.get("sr_contract_id"),
        "vector_generator_version": first.get("vector_generator_version"),
        "execution_semantics_version": first.get("execution_semantics_version"),
        "source_campaigns": [
            {
                "family": item.family,
                "gate": item.summary["gate"],
                "form_ledger_id": item.ledger["form_ledger_id"],
                "instances": item.summary["instances"],
                "exact_pcs": item.summary["exact_pc"]["accepted_numerator"],
            }
            for item in campaigns
        ],
        "forms": form_records,
        "summary": {
            "forms": len(form_records),
            "instances": len(evidence),
            "fallback_only_instances": fallback_only_instances,
            "status_counts": dict(sorted(status_counts.items())),
            "exact_pc": {
                "qualified": exact_counts["qualified"],
                "waived": exact_counts["waived"],
                "trap": exact_counts["trap"],
                "denominator": sum(exact_counts.values()),
                "f_tier": exact_counts["qualified"] + exact_counts["waived"],
                "fallback_held_out": fallback_held_out,
            },
            "trap_gate": dict(trap_gate),
        },
    }
    return {**body, "form_ledger_id": stable_digest(body)}


def _merge_pc_metadata(
    previous: tuple[str, str | None],
    current: tuple[str, str | None],
) -> tuple[str, str | None]:
    """Apply the census ownership precedence to one proved shared-tail PC."""

    if previous[1] != current[1]:
        raise InputError("SR_A9_SCOPE: shared-tail IT metadata differs")
    ownership = {previous[0], current[0]}
    if not ownership <= {"owned_packet", "fallback_lookup_qualified"}:
        raise InputError("SR_A9_SCOPE: shared-tail ownership is invalid")
    canonical = (
        "owned_packet" if "owned_packet" in ownership else "fallback_lookup_qualified"
    )
    return canonical, previous[1]


def _pc_metadata(library: EmitLibrary) -> dict[tuple[int, str, int], tuple[str, str | None]]:
    result: dict[tuple[int, str, int], tuple[str, str | None]] = {}
    functions, _, shared_tails = load_library_functions(library)
    shared_ranges = tuple(shared_tails.values())
    shared_pages: dict[int, list[tuple[int, int]]] = defaultdict(list)
    for start, end in shared_ranges:
        if start >= end:
            raise InputError("SR_A9_SCOPE: shared-tail range is invalid")
        for page in range(start >> 12, ((end - 1) >> 12) + 1):
            shared_pages[page].append((start, end))
    for function in functions:
        for pc in function.pcs:
            key = (pc.rva, pc.isa, pc.size)
            value = (pc.ownership, pc.it_cond)
            previous = result.get(key)
            if previous is None:
                result[key] = value
                continue
            if not any(
                start <= pc.rva and pc.rva + pc.size <= end
                for start, end in shared_pages.get(pc.rva >> 12, ())
            ):
                raise InputError("SR_A9_SCOPE: duplicate PC is not a proved shared tail")
            result[key] = _merge_pc_metadata(previous, value)
    return result


class _SourceSections:
    def __init__(self, path: Path):
        if not path.is_file():
            raise InputError(f"SR_A9_INPUT: source ELF is missing: {path}")
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            self._sections = {
                index: section.data() for index, section in enumerate(elf.iter_sections())
            }

    def close(self) -> None:
        pass

    def instruction(self, record: Mapping[str, Any]) -> bytes:
        section = record.get("section_index")
        offset = record.get("section_offset")
        size = record.get("size")
        if type(section) is not int or type(offset) is not int or size not in {2, 4}:
            raise InputError("SR_A9_SCOPE: exact-PC source location is malformed")
        data = self._sections.get(section)
        if data is None or not 0 <= offset <= len(data) - size:
            raise InputError("SR_A9_SCOPE: exact-PC source location is out of range")
        return bytes(data[offset:offset + size])


def _product_emission(
    instance: TemplateInstance,
    guest_pc: int,
    registry: TemplateRegistry,
) -> tuple[Any, tuple[SrLandingPad, ...]]:
    context = TemplateContext.create(guest_pc, guest_pc=guest_pc)
    try:
        decoded = decode_instance(instance, guest_pc)
    except UnsupportedEncoding:
        decoded = None
    if decoded is not None and decoded.control is not None:
        try:
            template = control_template(instance, context)
            identity, pads = harness_binding(template, guest_pc)
        except ControlUnsupported:
            identity = emit_unsupported_trap(instance, context)
            pads = ()
    else:
        identity = registry.emit(instance, context)
        pads = ()
    return identity, pads


def _product_identity(
    instance: TemplateInstance,
    guest_pc: int,
    registry: TemplateRegistry,
) -> str:
    identity, _ = _product_emission(instance, guest_pc, registry)
    return template_identity_hash(identity, guest_pc)


def _branch_mask(code: bytes) -> bytes:
    """Mask only AArch64 PC-relative branch displacement fields."""

    if len(code) % 4:
        raise InputError("SR_A9_BYTES: qualified template is not instruction aligned")
    result = bytearray()
    fault_pc_word = False
    fault_markers = (0xD4200000 | (SR_MEMORY_ALIGNMENT_BRK << 5),
                     0xD4200000 | (SR_GUEST_UNDEFINED_BRK << 5))
    for offset in range(0, len(code), 4):
        word = int.from_bytes(code[offset:offset + 4], "little")
        mask = 0xFFFF_FFFF
        if fault_pc_word:
            # The marker's following word is data, including guest PCs in the
            # fmodex window that happen to resemble an A64 branch opcode.
            fault_pc_word = False
        elif word & 0x7C00_0000 == 0x1400_0000:       # B / BL imm26
            mask = 0xFC00_0000
        elif word & 0xFF00_0010 == 0x5400_0000:     # B.cond imm19
            mask = 0xFF00_001F
        elif word & 0x7E00_0000 == 0x3400_0000:     # CBZ / CBNZ imm19
            mask = 0xFF00_001F
        elif word & 0x7E00_0000 == 0x3600_0000:     # TBZ / TBNZ imm14
            mask = 0xFFF8_001F
        result.extend(mask.to_bytes(4, "little"))
        if word in fault_markers:
            fault_pc_word = True
    if fault_pc_word:
        raise InputError("SR_A9_BYTES: architectural fault marker has no fault-PC data")
    return bytes(result)


def _qualified_encoding(
    instance: TemplateInstance,
    guest_pc: int,
    registry: TemplateRegistry,
    cache: dict[tuple[object, ...], tuple[bytes, bytes, bytes, bytes]],
) -> tuple[bytes, bytes, bytes, bytes]:
    result, pads = _product_emission(instance, guest_pc, registry)
    return _encode_product_emission(instance, guest_pc, result, pads, cache)


def _encode_product_emission(
    instance: TemplateInstance,
    guest_pc: int,
    result: Any,
    pads: tuple[SrLandingPad, ...],
    cache: dict[tuple[object, ...], tuple[bytes, bytes, bytes, bytes]],
) -> tuple[bytes, bytes, bytes, bytes]:
    """Assemble an already-emitted product template with per-worker reuse."""

    key = _encoding_key(result, pads)
    encoded = cache.get(key)
    if encoded is None:
        external_calls = _IDENTITY_EXTERNAL_CALLS.get(
            str(instance.form_key.get("base_mnemonic", ""))
        )
        if external_calls is None:
            assembled = assemble_template(result, landing_pads=pads)
        else:
            assembled = assemble_template_identity(
                result,
                landing_pads=pads,
                allowed_external_calls=external_calls,
            )
        code = assembled.code[:assembled.template_size]
        prefix_result = _binding_prefix(instance, guest_pc)
        prefix = code if prefix_result is None else b""
        if isinstance(prefix_result, TemplateResult):
            prefix_assembled = assemble_template(prefix_result)
            prefix = prefix_assembled.code[:prefix_assembled.template_size]
        encoded = (code, _branch_mask(code), prefix, _branch_mask(prefix))
        cache[key] = encoded
    return encoded


def _encoding_key(result: TemplateResult, pads: Sequence[SrLandingPad]) -> tuple[object, ...]:
    return (tuple(result.lines), tuple(
        (pad.symbol, pad.outcome, pad.guest_target, pad.control_aux, pad.dynamic)
        for pad in pads
    ))


def _binding_prefix(instance: TemplateInstance, guest_pc: int) -> TemplateResult | bytes | None:
    try:
        decoded = decode_instance(instance, guest_pc)
    except UnsupportedEncoding:
        return None
    if decoded.control is None:
        return None
    try:
        template = control_template(instance, TemplateContext.create(guest_pc, guest_pc=guest_pc))
    except ControlUnsupported:
        return None
    if template.elided and not template.links:
        # B to the next guest PC has no value effects. The harness NOP is
        # only a placeholder; an owner boundary needs a separately proved
        # product transfer. BL still has its conditional link-register value.
        return b""
    return bind_control(template, (), skip_label=f".Lsr_cond_skip_{guest_pc:08x}") if template.value else b""


def _isolated_group_template(
    result: TemplateResult, index: int, pads: Sequence[SrLandingPad] = (),
) -> TemplateResult | None:
    """Namespace local labels; keep layout-sensitive assembly standalone.

    Only instructions, named labels and literal .word data are grouped. Numeric
    labels, alignment/section directives, location expressions and literal pools
    need standalone layout; never let another template satisfy their references.
    """
    renamed: dict[str, str] = {}
    pad_names = {pad.symbol for pad in pads}
    for source in result.lines:
        line = source.split("//", 1)[0].strip()
        if not line:
            continue
        label = _ASM_LABEL.fullmatch(line)
        if label:
            name = label.group(1)
            if name in pad_names or name.startswith(("sr_template_", "sr_a9_local_")) or name == ".":
                return None
            if name in renamed:
                raise InputError("SR_A9_BYTES: duplicate template label")
            renamed[name] = f"sr_a9_local_{index:08x}_{len(renamed):08x}"
            continue
        if ":" in line or re.search(
            r"\b\d+[fb]\b|(?<![\w.$])\.(?![\w.$])|\bsr_(?:template_|a9_local_)", line,
        ):
            return None
        if line.startswith(".") and not re.fullmatch(r"\.word\s+(?:0[xX][0-9a-fA-F]+|[+-]?\d+)", line):
            return None
    return replace(result, lines=tuple(
        _ASM_SYMBOL.sub(lambda m: renamed.get(m.group(0), m.group(0)), line)
        for line in result.lines
    ))


def _assemble_encoding_jobs(
    jobs: Sequence[tuple[TemplateResult, tuple[SrLandingPad, ...], frozenset[str]]],
) -> list[bytes]:
    """Bounded batched assembly, retaining the standalone relocation policy."""
    output: list[bytes] = []
    for start in range(0, len(jobs), _ENCODING_GROUP_SIZE):
        chunk = jobs[start:start + _ENCODING_GROUP_SIZE]
        values: list[bytes | None] = [None] * len(chunk)
        grouped = []
        for index, (result, pads, external) in enumerate(chunk):
            isolated = None if external else _isolated_group_template(result, index, pads)
            if isolated is None:
                assembled = (
                    assemble_template_identity(result, landing_pads=pads,
                                               allowed_external_calls=external)
                    if external else assemble_template(result, landing_pads=pads)
                )
                values[index] = assembled.code[:assembled.template_size]
            else:
                grouped.append((index, isolated, pads))
        if grouped:
            assembled_group = assemble_template_group(
                tuple(item[1] for item in grouped),
                landing_pads=tuple(item[2] for item in grouped),
            )
            for (index, _, _), assembled in zip(grouped, assembled_group, strict=True):
                values[index] = assembled.code[:assembled.template_size]
        if any(value is None for value in values):
            raise RuntimeError("exact-PC assembly group is incomplete")
        output.extend(values)
    return output


def _render_exact_pc_work(
    work: _ExactPcWork,
    registry: Any,
    evidence: Sequence[_ExactPcEvidence],
    encoding_cache: dict[tuple[object, ...], tuple[bytes, bytes, bytes, bytes]],
) -> dict[str, Any]:
    item = evidence[work.evidence_index]
    result, pads = _product_emission(item.instance, work.guest_pc, registry)
    qualified_bytes, byte_mask, binding_prefix, binding_prefix_mask = (
        _encode_product_emission(
            item.instance, work.guest_pc, result, pads, encoding_cache,
        )
    )
    return _exact_pc_record(work, item, result, (
        qualified_bytes, byte_mask, binding_prefix, binding_prefix_mask,
    ))


def _exact_pc_record(
    work: _ExactPcWork, item: _ExactPcEvidence, result: TemplateResult,
    encoded: tuple[bytes, bytes, bytes, bytes],
) -> dict[str, Any]:
    qualified_bytes, byte_mask, binding_prefix, binding_prefix_mask = encoded
    return {
        "schema_version": SR_F_TIER_SCHEMA_VERSION,
        "tier": "F" if item.status in {"qualified", "waived"} else None,
        "status": item.status,
        "reason": item.reason,
        "library": work.library,
        "rva": work.rva,
        "isa": work.isa,
        "size": work.size,
        "instance": _instance_record(item.instance),
        "qualification_family": item.family,
        "qualification_template_hash": item.qualification_template_hash,
        "template_hash": template_identity_hash(result, work.guest_pc),
        "qualified_bytes": qualified_bytes.hex(),
        "byte_mask": byte_mask.hex(),
        "binding_prefix_bytes": binding_prefix.hex(),
        "binding_prefix_mask": binding_prefix_mask.hex(),
        "vector_count": item.vector_count,
    }


def _render_exact_pc_batch(
    work: Sequence[_ExactPcWork],
    registry: Any,
    evidence: Sequence[_ExactPcEvidence],
    encoding_cache: dict[tuple[object, ...], tuple[bytes, bytes, bytes, bytes]],
) -> tuple[dict[str, Any], ...]:
    records = []
    for start in range(0, len(work), _ENCODING_GROUP_SIZE):
        prepared = []
        encodings = {}
        pending = {}
        for unit in work[start:start + _ENCODING_GROUP_SIZE]:
            item = evidence[unit.evidence_index]
            result, pads = _product_emission(item.instance, unit.guest_pc, registry)
            key = _encoding_key(result, pads)
            prepared.append((unit, item, result, key))
            if key in encodings or key in pending:
                continue
            encoded = encoding_cache.get(key)
            if encoded is None:
                pending[key] = (item.instance, unit.guest_pc, result, pads)
            else:
                encodings[key] = encoded
        jobs = []
        slots = {}
        for key, (instance, pc, result, pads) in pending.items():
            full = len(jobs)
            jobs.append((result, pads, _IDENTITY_EXTERNAL_CALLS.get(
                str(instance.form_key.get("base_mnemonic", "")), frozenset(),
            )))
            prefix = _binding_prefix(instance, pc)
            slot = len(jobs) if isinstance(prefix, TemplateResult) else None
            if slot is not None:
                jobs.append((prefix, (), frozenset()))
            slots[key] = (full, slot, prefix is None)
        assembled = _assemble_encoding_jobs(jobs)
        for key, (full, slot, same_prefix) in slots.items():
            code = assembled[full]
            prefix = code if same_prefix else (assembled[slot] if slot is not None else b"")
            encodings[key] = (code, _branch_mask(code), prefix, _branch_mask(prefix))
        for unit, item, result, key in prepared:
            encoded = encodings[key]
            encoding_cache[key] = encoded
            records.append(_exact_pc_record(unit, item, result, encoded))
    return tuple(records)


def _initialize_exact_pc_worker(
    registry: Any,
    evidence: tuple[_ExactPcEvidence, ...],
) -> None:
    global _EXACT_PC_WORKER_REGISTRY
    global _EXACT_PC_WORKER_EVIDENCE
    global _EXACT_PC_WORKER_ENCODING_CACHE
    exit_with_parent()
    _EXACT_PC_WORKER_REGISTRY = registry
    _EXACT_PC_WORKER_EVIDENCE = evidence
    _EXACT_PC_WORKER_ENCODING_CACHE = _EncodingCache()
    # Freeze the inherited immutable planning graph once, then collect newly
    # allocated ELF/decoder cycles. Disabling GC for an entire million-PC
    # publication lets assembly/parser cycles grow without a bound.
    gc.freeze()
    gc.enable()


def _render_exact_pc_worker_batch(
    work: tuple[_ExactPcWork, ...],
) -> tuple[dict[str, Any], ...]:
    if _EXACT_PC_WORKER_REGISTRY is None or not _EXACT_PC_WORKER_EVIDENCE:
        raise RuntimeError("exact-PC worker was not initialized")
    return _render_exact_pc_batch(
        work,
        _EXACT_PC_WORKER_REGISTRY,
        _EXACT_PC_WORKER_EVIDENCE,
        _EXACT_PC_WORKER_ENCODING_CACHE,
    )


def _exact_pc_worker_count(workers: int | None) -> int:
    if workers is None:
        return min(4, os.cpu_count() or 1)
    if type(workers) is not int or not 1 <= workers <= _MAX_EXACT_PC_WORKERS:
        raise InputError(
            f"SR_A9_WORKERS: workers must be between 1 and {_MAX_EXACT_PC_WORKERS}"
        )
    return workers


def _exact_pc_disposition(
    evidence: Mapping[tuple[str, str, str, str | None], FQualificationEvidence],
    key: tuple[str, str, str, str | None],
    ownership: str,
) -> FQualificationEvidence | None:
    """Resolve executable evidence after excluding the held-out fallback scope."""

    if ownership == "fallback_lookup_qualified":
        return None
    item = evidence.get(key)
    if item is None:
        raise InputError("SR_A9_SCOPE: exact PC has no instance disposition")
    return item


def _exact_pc_records(
    *,
    exact_scopes: Mapping[str, Path],
    libraries: Mapping[str, EmitLibrary],
    evidence: Mapping[tuple[str, str, str, str | None], FQualificationEvidence],
    registry: TemplateRegistry,
    progress: Callable[[int, int], None] | None = None,
    workers: int | None = 1,
    scope_totals: Mapping[str, int] | None = None,
) -> tuple[Iterable[dict[str, Any]], Callable[[], Mapping[str, Any]]]:
    worker_count = _exact_pc_worker_count(workers)
    metadata = {name: _pc_metadata(library) for name, library in libraries.items()}
    sources = {name: _SourceSections(library.source) for name, library in libraries.items()}
    if scope_totals is None:
        totals = {
            name: sum(1 for _ in read_published_jsonl(exact_scopes[name]))
            for name in sorted(exact_scopes)
        }
    else:
        totals = dict(scope_totals)
        if set(totals) != set(exact_scopes) or any(
            type(value) is not int or value < 0 for value in totals.values()
        ):
            raise InputError("SR_A9_SCOPE: supplied scope totals are invalid")
    total_scope = sum(totals.values())
    evidence_pairs = tuple(sorted(evidence.items()))
    evidence_items = tuple(
        _ExactPcEvidence(
            family=item.family,
            instance=item.instance,
            status=item.status,
            reason=item.reason,
            qualification_template_hash=item.qualification_template_hash,
            vector_count=item.vector_count,
        )
        for _, item in evidence_pairs
    )
    evidence_indices = {
        key: index for index, (key, _) in enumerate(evidence_pairs)
    }
    observed: Counter[tuple[str, str, str, str | None]] = Counter()
    scope_counts: Counter[str] = Counter()
    status_pcs: Counter[str] = Counter()
    completed = 0
    last_progress = 0
    closed = False

    def prepared_batches() -> Iterable[tuple[
        tuple[_ExactPcWork, ...],
        Counter[tuple[str, str, str, str | None]],
        Counter[str],
        Counter[str],
        int,
    ]]:
        batch: list[_ExactPcWork] = []
        batch_observed: Counter[tuple[str, str, str, str | None]] = Counter()
        batch_scope: Counter[str] = Counter()
        batch_status: Counter[str] = Counter()
        batch_size = 0
        for library_name in sorted(exact_scopes):
            library = libraries[library_name]
            for value in read_published_jsonl(exact_scopes[library_name]):
                rva = value.get("rva")
                mode = value.get("mode")
                size = value.get("size")
                if type(rva) is not int or mode not in {"arm", "thumb"} or size not in {2, 4}:
                    raise InputError("SR_A9_SCOPE: exact-PC key is malformed")
                isa = "A32" if mode == "arm" else ("T16" if size == 2 else "T32")
                pc_data = metadata[library_name].get((rva, isa, size))
                ownership, it_cond = (
                    pc_data if pc_data is not None else ("owned_packet", None)
                )
                batch_scope[ownership] += 1
                batch_size += 1
                instruction = sources[library_name].instruction(value)
                if ownership != "fallback_lookup_qualified":
                    encoding = instruction.hex()
                    key = (library_name, isa, encoding, it_cond)
                    item = _exact_pc_disposition(evidence, key, ownership)
                    batch_observed[key] += 1
                    batch_status[item.status] += 1
                    batch.append(_ExactPcWork(
                        library=library_name,
                        rva=rva,
                        isa=isa,
                        size=size,
                        guest_pc=(library.image_base + rva) & 0xFFFF_FFFF,
                        evidence_index=evidence_indices[key],
                    ))
                if batch_size == _EXACT_PC_BATCH_SIZE:
                    yield (
                        tuple(batch), batch_observed, batch_scope, batch_status,
                        batch_size,
                    )
                    batch = []
                    batch_observed = Counter()
                    batch_scope = Counter()
                    batch_status = Counter()
                    batch_size = 0
        if batch_size:
            yield tuple(batch), batch_observed, batch_scope, batch_status, batch_size

    Accounting = tuple[
        Counter[tuple[str, str, str, str | None]], Counter[str], Counter[str], int,
    ]

    def emit_batch(
        rendered: Sequence[dict[str, Any]], accounting: Accounting,
    ) -> Iterable[dict[str, Any]]:
        nonlocal completed, last_progress
        batch_observed, batch_scope, batch_status, batch_size = accounting
        observed.update(batch_observed)
        scope_counts.update(batch_scope)
        status_pcs.update(batch_status)
        completed += batch_size
        if progress is not None and (
            completed == total_scope or completed - last_progress >= 20_000
        ):
            progress(completed, total_scope)
            last_progress = completed
        yield from rendered

    def records() -> Iterable[dict[str, Any]]:
        nonlocal closed
        try:
            if worker_count == 1:
                encoding_cache: dict[
                    tuple[object, ...], tuple[bytes, bytes, bytes, bytes]
                ] = _EncodingCache()
                for work, batch_observed, batch_scope, batch_status, batch_size in (
                    prepared_batches()
                ):
                    rendered = _render_exact_pc_batch(
                        work, registry, evidence_items, encoding_cache,
                    )
                    yield from emit_batch(
                        rendered,
                        (batch_observed, batch_scope, batch_status, batch_size),
                    )
            else:
                context = multiprocessing.get_context("fork")
                executor = ProcessPoolExecutor(
                    max_workers=worker_count,
                    mp_context=context,
                    initializer=_initialize_exact_pc_worker,
                    initargs=(registry, evidence_items),
                )
                pending: deque[tuple[
                    Future[tuple[dict[str, Any], ...]], Accounting,
                ]] = deque()
                try:
                    for work, batch_observed, batch_scope, batch_status, batch_size in (
                        prepared_batches()
                    ):
                        pending.append((
                            executor.submit(_render_exact_pc_worker_batch, work),
                            (batch_observed, batch_scope, batch_status, batch_size),
                        ))
                        if len(pending) >= worker_count * 2:
                            future, accounting = pending.popleft()
                            yield from emit_batch(future.result(), accounting)
                    while pending:
                        future, accounting = pending.popleft()
                        yield from emit_batch(future.result(), accounting)
                finally:
                    for future, _ in pending:
                        future.cancel()
                    executor.shutdown(wait=True, cancel_futures=True)
        finally:
            for source in sources.values():
                source.close()
            closed = True

    def summary() -> Mapping[str, Any]:
        if not closed:
            raise RuntimeError("exact-PC records have not been fully consumed")
        if completed != total_scope:
            raise InputError("SR_A9_SCOPE: exact scope count differs from census")
        for key, item in evidence.items():
            if observed[key] != item.accepted_pc_count:
                raise InputError("SR_A9_SCOPE: exact-PC expansion differs from census weights")
        return {
            "scope_pcs": total_scope,
            "published_pcs": sum(status_pcs.values()),
            "ownership_counts": dict(sorted(scope_counts.items())),
            "status_counts": dict(sorted(status_pcs.items())),
        }

    return records(), summary


def _p3_index(
    paths: Sequence[Path],
    wanted: set[tuple[str, str, str | None]],
) -> dict[tuple[str, str, str | None], Mapping[str, Any]]:
    if not wanted:
        return {}
    result = {}
    for path in paths:
        if not path.is_file():
            raise InputError("SR_A9_INPUT: P3 IR census is missing")
        for record in read_published_jsonl(path):
            mode = record.get("mode")
            size = record.get("size")
            encoding = record.get("encoding")
            if mode not in {"arm", "thumb"} or size not in {2, 4} or not isinstance(encoding, str):
                raise InputError("SR_A9_P3: malformed IR census record")
            isa = "A32" if mode == "arm" else ("T16" if size == 2 else "T32")
            condition = None if int(record.get("it_state", 0)) == 0 else record.get("expected_condition")
            key = (isa, encoding, condition)
            if key in wanted and key not in result:
                result[key] = record
                if len(result) == len(wanted):
                    return result
    return result


def _triage_records(
    campaigns: Sequence[_CampaignResult],
    evidence: Mapping[tuple[str, str, str, str | None], FQualificationEvidence],
    p3_ir: Sequence[Path],
) -> tuple[dict[str, Any], ...]:
    by_family_id = {
        (item.family, item.instance_id): item
        for item in evidence.values()
        if item.instance_id is not None
    }
    mismatch_items = tuple(
        (campaign, mismatch, by_family_id[(campaign.family, int(mismatch["instance_id"]))])
        for campaign in campaigns
        for mismatch in campaign.mismatch_instances
    )
    wanted = {
        (item.instance.isa, item.instance.encoding.hex(), item.instance.it_cond)
        for _, _, item in mismatch_items
    }
    hints = _p3_index(p3_ir, wanted)
    result = []
    for campaign, mismatch, item in mismatch_items:
        key = (item.instance.isa, item.instance.encoding.hex(), item.instance.it_cond)
        hint = hints.get(key)
        result.append({
            "schema_version": SR_F_TIER_SCHEMA_VERSION,
            "qualification_family": campaign.family,
            "library": item.library,
            "instance": _instance_record(item.instance),
            **mismatch,
            "p3_hint_status": "attached" if hint is not None else "outside_available_scope",
            "p3_hint": None if hint is None else {
                key: hint.get(key) for key in (
                    "pc", "mode", "size", "mnemonic", "status", "reason_code", "block"
                ) if key in hint
            },
        })
    return tuple(result)


def _require_complete_p3_triage(records: Sequence[Mapping[str, Any]]) -> None:
    missing = sum(item.get("p3_hint_status") != "attached" for item in records)
    if missing:
        raise InputError(f"SR_A9_P3: {missing} mismatch instances lack a P3 IR hint")


def build_publication_plans(
    censuses, *, baseline_censuses=None, control_baseline_censuses=None,
    independent_control_baseline=False, link_address_bias=None, after_family=None,
):
    """Build the exact input binding for every campaign before publication."""
    control_baseline = control_baseline_censuses
    if control_baseline is None and not independent_control_baseline:
        control_baseline = baseline_censuses
    plans = []
    for build, baseline in (
        (build_integer_qualification_plan, baseline_censuses),
        (build_memory_qualification_plan, baseline_censuses),
        (build_fp_qualification_plan, baseline_censuses),
        (build_control_qualification_plan, control_baseline),
    ):
        plans.append(build(censuses, baseline_censuses=baseline, link_address_bias=link_address_bias))
        if after_family:
            after_family(len(plans))
    return tuple(plans)


@legacy_optimizer_keywords
def publish_f_tier(
    *,
    censuses: Sequence[Path],
    campaigns: Mapping[str, Path],
    libraries: Mapping[str, EmitLibrary],
    exact_scopes: Mapping[str, Path],
    output_dir: Path,
    p3_ir: Sequence[Path] = (),
    range_optimizer_version: str | None = None,
    progress_callback: Callable[[Mapping[str, Any]], object] | None = None,
    workers: int | None = None,
    baseline_censuses: Sequence[Path] | None = None,
    control_baseline_censuses: Sequence[Path] | None = None,
    independent_control_baseline: bool = False,
    link_address_bias: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    """Validate A5-A8 and atomically publish the canonical SR-A9 artifacts.

    ``link_address_bias`` must match the ``--link-base`` values the A5-A8
    campaigns ran with; PC-relative templates hash the relocated guest PC.
    ``control_baseline_censuses`` matches an independently extended A8 campaign
    without changing A5-A7 ordering. Omit it to use the common baseline.
    """

    started = time.monotonic()
    expected_libraries = set(libraries)
    canonical = _canonical_censuses(censuses, expected_libraries)
    if set(campaigns) != set(_EXPECTED_FAMILIES):
        raise InputError("SR_A9_INPUT: A5 through A8 campaign directories are required")
    if not expected_libraries or set(exact_scopes) != expected_libraries:
        raise InputError("SR_A9_INPUT: exact scopes must match the requested libraries")
    if output_dir.exists():
        raise InputError("SR_A9_OUTPUT: output namespace already exists")
    worker_count = _exact_pc_worker_count(workers)
    if range_optimizer_version is not None:
        require_range_optimizer_version(range_optimizer_version)
    _report(progress_callback, started=started, phase="campaign validation", progress=0.0, completed=0, total=4)

    integer, memory, fp, control = build_publication_plans(
        canonical, baseline_censuses=baseline_censuses,
        control_baseline_censuses=control_baseline_censuses,
        independent_control_baseline=independent_control_baseline,
        link_address_bias=link_address_bias,
        after_family=lambda count: _report(
            progress_callback, started=started, phase="campaign validation",
            progress=7.0 * count, completed=count, total=4),
    )

    integer_registry = integer_template_registry()
    memory_registry = memory_template_registry()
    fp_registry = fp_template_registry()
    product = product_registry()
    if range_optimizer_version is not None:
        integer_registry = RangeOptimizerTemplateRegistry(integer_registry, range_optimizer_version)
        memory_registry = RangeOptimizerTemplateRegistry(memory_registry, range_optimizer_version)
        fp_registry = RangeOptimizerTemplateRegistry(fp_registry, range_optimizer_version)
        product = RangeOptimizerTemplateRegistry(product, range_optimizer_version)
    campaign_results = (
        _validate_campaign(
            "a5", campaigns["a5"], integer.cases, integer_registry,
            range_optimizer_version=range_optimizer_version,
        ),
        _validate_campaign(
            "a6", campaigns["a6"], memory.cases, memory_registry,
            range_optimizer_version=range_optimizer_version,
        ),
        _validate_campaign(
            "a7", campaigns["a7"], fp.cases, fp_registry,
            range_optimizer_version=range_optimizer_version,
        ),
        _validate_campaign("a8", campaigns["a8"], control.cases, control_harness_registry()),
    )
    _report(progress_callback, started=started, phase="instance closure", progress=40.0, completed=4, total=4)

    all_evidence = [item for campaign in campaign_results for item in campaign.evidence]
    evidence_by_key: dict[tuple[str, str, str, str | None], FQualificationEvidence] = {}
    for item in all_evidence:
        if item.key in evidence_by_key:
            raise InputError("SR_A9_INSTANCE_GATE: instance was qualified by multiple families")
        evidence_by_key[item.key] = item
    census_records = _census_records(canonical)
    _add_nonexecuted_instances(census_records, evidence_by_key, control, product)
    scope_counts = Counter()
    scope_totals: Counter[str] = Counter()
    fallback_held_out = 0
    for record in census_records:
        accepted, fallback = _accepted_counts(record)
        library_name = record.get("library")
        if library_name not in expected_libraries:
            raise InputError("SR_A9_CENSUS: instance library is not admitted")
        scope_counts["executable" if accepted else "fallback_only"] += 1
        scope_totals[str(library_name)] += accepted + fallback
        fallback_held_out += fallback
    if len(evidence_by_key) != scope_counts["executable"]:
        raise InputError("SR_A9_INSTANCE_GATE: executable instance accounting is incomplete")
    all_evidence = sorted(evidence_by_key.values(), key=lambda item: item.key)

    mbexp_denominator = sum(
        int(record["pc_count"]) for record in census_records
        if record["library"] == "libMBExpMobile.so"
    )
    trap_gate = _trap_gate(all_evidence, mbexp_pc_denominator=mbexp_denominator)
    form_ledger = _build_form_ledger(
        all_evidence,
        campaign_results,
        trap_gate,
        fallback_only_instances=scope_counts["fallback_only"],
        fallback_held_out=fallback_held_out,
    )
    triage = _triage_records(campaign_results, evidence_by_key, p3_ir)
    _require_complete_p3_triage(triage)
    instance_count = len(all_evidence)
    structural_count = len(census_records)
    status_counts = Counter(item.status for item in all_evidence)
    triage_counts = Counter(item["p3_hint_status"] for item in triage)
    triage_instances = len(triage)
    form_ledger_id = form_ledger["form_ledger_id"]
    expected_exact = form_ledger["summary"]["exact_pc"]["denominator"]
    f_tier_exact_pcs = form_ledger["summary"]["exact_pc"]["f_tier"]
    evidence_by_key = {
        key: replace(item, source_record=None)
        for key, item in evidence_by_key.items()
    }

    # Keep the exact-PC worker fork small.  The validated plan objects and
    # source ledgers are no longer needed after the canonical publication
    # records above have been materialized.
    del (
        integer, memory, fp, control, integer_registry, memory_registry,
        fp_registry, campaign_results, all_evidence, census_records,
    )
    gc.collect()

    output_dir.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix=f".{output_dir.name}.", dir=output_dir.parent))
    try:
        write_json(temporary / "form-ledger.json", form_ledger)
        write_gzip_jsonl(temporary / "mismatch-triage.jsonl.gz", triage)
        del form_ledger, triage
        gc.collect()
        records, exact_summary = _exact_pc_records(
            exact_scopes=exact_scopes,
            libraries=libraries,
            evidence=evidence_by_key,
            registry=product,
            progress=lambda completed, total: _report(
                progress_callback,
                started=started,
                phase="exact-PC publication",
                progress=45.0 + 50.0 * completed / total,
                completed=completed,
                total=total,
                cpus_active=worker_count,
            ),
            workers=worker_count,
            scope_totals=scope_totals,
        )
        exact_path = temporary / "sr-f-tier-exact-pcs.jsonl.gz"
        write_gzip_jsonl(exact_path, records)
        exact = dict(exact_summary())
        if exact["published_pcs"] != expected_exact:
            raise InputError("SR_A9_EXACT_PC_GATE: published denominator differs")
        report_body = {
            "schema_version": SR_F_TIER_SCHEMA_VERSION,
            "gate": "sr-a9-f-tier-publication",
            "decision": "PASS",
            "instances": instance_count,
            "instance_scope": {
                "structural": structural_count,
                "executable": scope_counts["executable"],
                "fallback_only_held_out": scope_counts["fallback_only"],
            },
            "status_counts": dict(sorted(status_counts.items())),
            "exact_pc": exact,
            "f_tier_exact_pcs": f_tier_exact_pcs,
            "qualified_exact_pcs": exact["status_counts"].get("qualified", 0),
            "waived_exact_pcs": exact["status_counts"].get("waived", 0),
            "trap_gate": trap_gate,
            "mismatch_triage": {
                "instances": triage_instances,
                "status_counts": dict(sorted(triage_counts.items())),
            },
            "artifacts": {
                "form_ledger_id": form_ledger_id,
                "exact_pc_sha256": sha256_file(exact_path),
                "census_sha256": {
                    name: sha256_file(path) for name, path in zip(sorted(expected_libraries), canonical)
                },
            },
            "wall_seconds": time.monotonic() - started,
        }
        if range_optimizer_version is not None:
            report_body["range_optimizer_version"] = range_optimizer_version
        report = {**report_body, "report_id": stable_digest(report_body)}
        write_json(temporary / "sr-a9-summary.json", report)
        os.replace(temporary, output_dir)
    except BaseException:
        shutil.rmtree(temporary, ignore_errors=True)
        raise
    _report(progress_callback, started=started, phase="complete", progress=100.0, completed=1, total=1)
    return report
