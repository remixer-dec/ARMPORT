"""SR instance comparison and deterministic qualification orchestration."""

from __future__ import annotations

import hashlib
import json
import os
import struct
import tempfile
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from .errors import InputError
from .io import read_jsonl, stable_digest, write_json, write_jsonl
from .sr_contract import SR_CONTRACT_ID
from .sr_device_oracle import (
    SR_ORACLE_OK,
    SR_ORACLE_PAGE_EXECUTE,
    SR_ORACLE_PAGE_READ,
    SR_ORACLE_PAGE_WRITE,
    SrOracleBatchResult,
    SrOracleInstance,
    SrOracleLanding,
    SrOraclePage,
    encode_oracle_batch,
    parse_oracle_output,
)
from .sr_target_exec import (
    AssembledTemplate,
    NativeTargetExecutor,
    SrLandingPad,
    SrMappedPage,
    SrObservation,
    assemble_template,
    build_native_executor,
)
from .sr_template_core import (
    TemplateContext,
    TemplateInstance,
    TemplateRegistry,
    TemplateResult,
)
from .sr_vectors import (
    NativeVectorGenerator,
    SR_VECTOR_GENERATOR_VERSION,
    SrControlVectorProfile,
    SrMemoryVectorProfile,
    SrVectorInstance,
    build_native_vector_generator,
)


SR_QUALIFICATION_SCHEMA_VERSION: Final = 1
SR_ORACLE_EXECUTION_SEMANTICS_VERSION: Final = 11
SR_ORACLE_ADDRESS_RESERVATION_ATTEMPTS: Final = 3
SR_ORACLE_TRANSPORT_RECOVERY_SECONDS: Final = 180.0
SR_ORACLE_HTTP_RESPONSE_BYTES: Final = 8 * 1024 * 1024
# Oracle results are returned as hexadecimal JSON text.  Leave a bounded
# envelope allowance so the encoded response cannot exceed the worker's HTTP
# response limit even when the native child fills its declared output extent.
SR_ORACLE_FULL_OUTPUT_BYTES: Final = (SR_ORACLE_HTTP_RESPONSE_BYTES - 16 * 1024) // 2
SR_OUTCOME_SIGNAL: Final = 3
PAGE_SIZE: Final = 4096
PILOT_CENSUS_IDENTITY: Final = "sr-0.4-census-fmodex-v2-accepted"
PILOT_ACCEPTED_PC_COUNT: Final = 98_016
_CACHE_IDENTITY_CONCURRENCY: Final = 2
_CACHE_IDENTITY_PRODUCT_BINDINGS: Final = (
    {
        "census_identity": "sr-0.4-census-fmodex-v2-accepted",
        "library": "libfmodex.so",
        "qualification_class": "accepted",
        "accepted_pc_count": 98_016,
        "fallback_pc_count": 0,
    },
    {
        "census_identity": "sr-0.4-census-mbexp-v4-canonical-structural",
        "library": "libMBExpMobile.so",
        "qualification_class": "accepted",
        "accepted_pc_count": 840_289,
        "fallback_pc_count": 0,
    },
)

SAFE_PILOT_MNEMONICS: Final = frozenset({
    "adc", "add", "and", "asr", "bic", "clz", "cmn", "cmp", "eor",
    "lsl", "lsr", "mov", "movt", "movw", "mvn", "nop", "orr", "rsc",
    "rsb", "ror", "sbc", "sub", "teq", "tst", "ubfx", "uxtb", "uxth",
})
ALLOWED_WAIVERS: Final = frozenset({
    "folded_address_wrap",
    "fpscr_cumulative_bits",
    "misaligned_multi_register",
    "unpredictable_encoding",
})


class _SrOracleTransportError(InputError):
    """A retryable connection failure at the authenticated oracle boundary."""


def _cache_compatible_capability_identity(capabilities: Mapping[str, Any]) -> str:
    """Recover the established product-only cache boundary, fail closed.

    Older installed workers included every independently admitted census in
    their published identity. Those additions do not change execution of the
    two product censuses, but the published identity must still authenticate
    either that complete legacy body or the repaired product-only body before
    cache-only replay can reuse the established identity.
    """

    published = capabilities.get("capability_identity")
    if not isinstance(published, str) or not published:
        raise InputError("SR_ORACLE_CLIENT: capability identity is invalid")
    advertised = capabilities.get("census_bindings")
    if advertised is None:
        return published
    if not isinstance(advertised, list) or not all(
        isinstance(item, dict) for item in advertised
    ):
        raise InputError("SR_ORACLE_CLIENT: census capability identity is invalid")
    product_libraries = {
        str(item["library"]) for item in _CACHE_IDENTITY_PRODUCT_BINDINGS
    }
    selected = tuple(
        item for item in advertised if item.get("library") in product_libraries
    )
    if selected != _CACHE_IDENTITY_PRODUCT_BINDINGS:
        raise InputError("SR_ORACLE_CLIENT: product census identity boundary differs")

    body = {
        key: value for key, value in capabilities.items()
        if key not in {"capability_identity", "worker_session_generation"}
    }
    limits = body.get("limits")
    if not isinstance(limits, dict):
        raise InputError("SR_ORACLE_CLIENT: capability identity limits are invalid")
    identity_limits = dict(limits)
    identity_limits["max_concurrency"] = _CACHE_IDENTITY_CONCURRENCY
    legacy_body = {**body, "limits": identity_limits}
    product_body = {**legacy_body, "census_bindings": list(selected)}
    legacy_identity = stable_digest(legacy_body)
    product_identity = stable_digest(product_body)
    if published not in {legacy_identity, product_identity}:
        raise InputError("SR_ORACLE_CLIENT: capability identity body differs")
    return product_identity


@dataclass(frozen=True, slots=True)
class SrOracleCensusBinding:
    """One device-admitted census class carried on every oracle request."""

    census_identity: str
    library: str
    accepted_pc_count: int
    fallback_pc_count: int = 0
    qualification_class: str = "accepted"
    # Host-side relocation from the source ELF's link address to the fixed
    # guest window. It is deliberately absent from the worker binding record:
    # the encoded batch already commits every relocated PC and mapped page.
    link_address_bias: int = 0

    def __post_init__(self) -> None:
        if (
            not self.census_identity
            or not self.library
            or self.qualification_class != "accepted"
            or self.accepted_pc_count <= 0
            or self.fallback_pc_count != 0
            or not 0 <= self.link_address_bias <= 0xFFFF_FFFF
        ):
            raise InputError("SR_ORACLE_BINDING: census binding is invalid")

    def guest_pc(self, link_pc: int) -> int:
        if type(link_pc) is not int or not 0 <= link_pc <= 0xFFFF_FFFF:
            raise InputError("SR_ORACLE_BINDING: census PC is invalid")
        value = link_pc + self.link_address_bias
        if value > 0xFFFF_FFFF:
            raise InputError("SR_ORACLE_BINDING: relocated census PC overflows")
        return value

    def to_record(self) -> dict[str, object]:
        return {
            "census_identity": self.census_identity,
            "library": self.library,
            "qualification_class": self.qualification_class,
            "accepted_pc_count": self.accepted_pc_count,
            "fallback_pc_count": self.fallback_pc_count,
        }


def canonical_census_bindings(
    censuses: Sequence[Path],
    bindings: Mapping[str, SrOracleCensusBinding],
    *,
    reason_prefix: str,
) -> tuple[tuple[str, Path], ...]:
    """Bind an explicit non-empty census cohort to admitted worker classes.

    Campaign scope is the supplied cohort, so admitting a new image cannot
    silently enlarge an already accepted campaign. Unknown, duplicate, empty,
    and mixed-library census inputs still fail closed.
    """

    by_library: dict[str, Path] = {}
    for path in censuses:
        if not path.is_file():
            raise InputError(f"{reason_prefix}: census is missing: {path}")
        first = next(read_jsonl(path), None)
        library = first.get("library") if isinstance(first, Mapping) else None
        if library not in bindings:
            raise InputError(f"{reason_prefix}: census has no canonical library binding")
        name = str(library)
        if name in by_library:
            raise InputError(f"{reason_prefix}: duplicate canonical library census")
        by_library[name] = path
    if not by_library:
        raise InputError(f"{reason_prefix}: at least one canonical census is required")
    return tuple((name, by_library[name]) for name in sorted(by_library))


def census_binding_from_summary(
    census: Path, *, link_address_bias: int = 0,
) -> SrOracleCensusBinding:
    summary_path = census.parent / "census-summary.json"
    if not summary_path.is_file():
        raise InputError(f"SR_CENSUS_BINDING: census summary is missing: {summary_path}")
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    gate = summary.get("gate")
    counts = summary.get("counts")
    library = summary.get("library")
    census_id = summary.get("census_id")
    accepted = counts.get("accepted_exact_pcs") if isinstance(counts, Mapping) else None
    if (
        summary.get("schema_version") != 1
        or summary.get("status") != "passed"
        or not isinstance(gate, Mapping)
        or gate.get("decision") != "PASS"
        or gate.get("failed") != []
        or not isinstance(library, str)
        or not library.endswith(".so")
        or not isinstance(census_id, str)
        or len(census_id) != 64
        or type(accepted) is not int
    ):
        raise InputError("SR_CENSUS_BINDING: census summary is not an accepted census")
    stem = library.removeprefix("lib").removesuffix(".so")
    return SrOracleCensusBinding(
        f"sr-0.4-census-{stem}-{census_id[:16]}-accepted", library, accepted,
        link_address_bias=link_address_bias,
    )


# A fixed binding names one historical census. Libraries rebuilt per product
# (the guest support image) use it only for that census; others derive theirs.
_FIXED_BINDING_CENSUS_IDS: Final = {
    "libsr_guest_support.so": frozenset({
        "161f10b43b72c1d400ea984994c0c3d52a2b8a6afeea5b926fe9ff5ce874a21f",
    }),
}


def _fixed_binding_applies(library: str, census: Path) -> bool:
    allowed = _FIXED_BINDING_CENSUS_IDS.get(library)
    if allowed is None:
        return True
    summary_path = census.parent / "census-summary.json"
    if not summary_path.is_file():
        return True  # Legacy census layouts carry no summary; keep their binding.
    return json.loads(summary_path.read_text(encoding="utf-8")).get("census_id") in allowed


def census_bindings_for(
    censuses: Sequence[Path],
    fixed: Mapping[str, SrOracleCensusBinding],
    *,
    link_address_bias: Mapping[str, int] | None = None,
) -> dict[str, SrOracleCensusBinding]:
    bindings = dict(fixed)
    biases = link_address_bias or {}
    for census in censuses:
        if not census.is_file():
            continue
        first = next(read_jsonl(census), None)
        library = first.get("library") if isinstance(first, Mapping) else None
        if isinstance(library, str) and (
                library not in fixed or not _fixed_binding_applies(library, census)):
            # Census admission changes after rebuilding an image; its host
            # relocation contract still applies to that library. Dropping it
            # would map small link addresses into the device's forbidden low
            # pages. Explicit per-run relocation remains authoritative.
            previous = fixed.get(library)
            bindings[library] = census_binding_from_summary(
                census, link_address_bias=biases.get(
                    library, previous.link_address_bias if previous is not None else 0),
            )
    return bindings


PILOT_CENSUS_BINDING: Final = SrOracleCensusBinding(
    PILOT_CENSUS_IDENTITY,
    "libfmodex.so",
    PILOT_ACCEPTED_PC_COUNT,
)


def qualification_census_records(
    censuses: Sequence[Path], bindings: Mapping[str, SrOracleCensusBinding], *,
    reason_prefix: str, baseline_censuses: Sequence[Path] | None = None,
):
    """Preserve a frozen baseline's order and append new source instances.

    Legacy planning remains streaming and unchanged. Explicit extension plans
    retain the old ordinal-derived IDs, seeds, landing contracts and form
    representatives. Removed or reclassified baseline instances fail closed.
    Counts and exemplars come from the current census, never the baseline.
    """
    selected = canonical_census_bindings(censuses, bindings, reason_prefix=reason_prefix)
    if baseline_censuses is None:
        for library, path in selected:
            for record in read_jsonl(path):
                yield library, record
        return

    def key(library, record):
        instance = TemplateInstance.from_census_record(record)
        if instance.library != library:
            raise InputError(f"{reason_prefix}: census mixes admitted libraries")
        return json.dumps([library, instance.isa, instance.encoding.hex(), instance.it_cond,
                           dict(instance.form_key)], sort_keys=True, separators=(",", ":"))

    current = {}
    for library, path in selected:
        for record in read_jsonl(path):
            identity = key(library, record)
            if identity in current:
                raise InputError(f"{reason_prefix}: duplicate current source instance")
            current[identity] = (library, record)
    baseline = canonical_census_bindings(baseline_censuses, bindings, reason_prefix=reason_prefix)
    if not {library for library, _ in baseline} <= {library for library, _ in selected}:
        raise InputError(f"{reason_prefix}: baseline library is outside current cohort")
    seen = set()
    # Validate the entire baseline before yielding an extension plan.
    order = []
    for library, path in baseline:
        for record in read_jsonl(path):
            identity = key(library, record)
            if identity in seen or identity not in current:
                raise InputError(f"{reason_prefix}: missing, reclassified or repeated baseline instance")
            seen.add(identity)
            old_accepted = record['pc_count'] - record['ownership_pc_counts'].get('fallback_lookup_qualified', 0)
            new_record = current[identity][1]
            new_accepted = new_record['pc_count'] - new_record['ownership_pc_counts'].get('fallback_lookup_qualified', 0)
            if bool(old_accepted) != bool(new_accepted):
                raise InputError(f"{reason_prefix}: baseline executable admission changed")
            order.append(identity)
    for identity in order:
        yield current.pop(identity)
    # Insertion order is canonical library order followed by census order.
    yield from current.values()


@dataclass(frozen=True, slots=True)
class SrObservationDifference:
    field: str
    reference: object
    target: object


@dataclass(frozen=True, slots=True)
class SrQualificationCase:
    instance_id: int
    guest_pc: int
    vector_seed: int
    vector_count: int
    template_instance: TemplateInstance
    form_key: Mapping[str, Any]
    accepted_pc_count: int
    fallback_pc_count: int
    it_condition_code: int | None = None
    it_mask: int = 0
    oracle_landings: tuple[SrOracleLanding, ...] = ()
    host_landings: tuple[SrLandingPad, ...] = ()
    memory_vector_profile: SrMemoryVectorProfile | None = None
    seed_device_exclusive_monitor: bool = False
    control_vector_profile: SrControlVectorProfile | None = None

    def oracle_instance(self) -> SrOracleInstance:
        isa = {"A32": 1, "T16": 2, "T32": 3}[self.template_instance.isa]
        profile = self.memory_vector_profile
        control = self.control_vector_profile
        return SrOracleInstance(
            instance_id=self.instance_id,
            guest_pc=self.guest_pc,
            isa=isa,
            encoding=self.template_instance.encoding,
            vector_seed=self.vector_seed,
            vector_count=self.vector_count,
            it_condition=self.it_condition_code,
            it_mask=self.it_mask,
            memory_profile_kind=0 if profile is None else profile.profile_kind,
            memory_base_register=(
                0 if profile is None else
                0xFF if profile.base_register is None else profile.base_register
            ),
            memory_index_register=None if profile is None else profile.index_register,
            memory_index_value=0 if profile is None else profile.index_value,
            memory_minimum_alignment=1 if profile is None else profile.minimum_alignment,
            seed_exclusive_monitor=self.seed_device_exclusive_monitor,
            control_profile_kind=0 if control is None else control.profile_kind,
            control_register_a=0 if control is None else control.register_a,
            control_register_b=None if control is None else control.register_b,
            control_isa_policy=0 if control is None else control.isa_policy_code,
        )

    def vector_instance(self) -> SrVectorInstance:
        oracle = self.oracle_instance()
        return SrVectorInstance(oracle.isa, oracle.encoding, oracle.it_condition)


@dataclass(frozen=True, slots=True)
class SrQualificationRun:
    ledger: dict[str, Any]
    mismatches: tuple[dict[str, Any], ...]
    status_counts: Mapping[str, int]
    host_seconds: float


@dataclass(frozen=True, slots=True)
class SrQualificationExecution:
    run: SrQualificationRun
    cache_hits: int
    cache_misses: int
    oracle_seconds: float


def compare_observations(
    reference: SrObservation,
    target: SrObservation,
) -> tuple[SrObservationDifference, ...]:
    """Compare the complete architectural observation required by SR-A4."""

    fields: list[tuple[str, object, object]] = [
        ("r0-r15", reference.core, target.core),
        ("nzcv", reference.nzcv, target.nzcv),
        ("q", reference.q_flag, target.q_flag),
        ("ge", reference.ge_bits, target.ge_bits),
        ("q0-q15", reference.vectors, target.vectors),
        ("fpscr", reference.fpscr, target.fpscr),
        ("memory_delta", reference.memory_delta, target.memory_delta),
        ("control_outcome", reference.outcome, target.outcome),
        ("control_target", reference.control_target, target.control_target),
        ("control_aux", reference.control_aux, target.control_aux),
        ("guest_pc", reference.guest_pc, target.guest_pc),
    ]
    if reference.outcome == SR_OUTCOME_SIGNAL or target.outcome == SR_OUTCOME_SIGNAL:
        fields.extend((
            ("fault_kind", reference.signal_number, target.signal_number),
            ("fault_address", reference.fault_guest_address, target.fault_guest_address),
        ))
    return tuple(
        SrObservationDifference(name, expected, actual)
        for name, expected, actual in fields
        if expected != actual
    )


def observation_digest(instance_id: int, observations: Sequence[SrObservation]) -> bytes:
    """Reproduce the device child's per-instance semantic digest."""

    if not 0 < instance_id <= 0xFFFF_FFFF:
        raise InputError("SR_QUALIFY_DIGEST: instance ID must be a nonzero uint32")
    digest = hashlib.sha256()
    for vector_index, observation in enumerate(observations):
        digest.update(struct.pack("<II", instance_id, vector_index))
        digest.update(observation.to_bytes())
    return digest.digest()


def qualify_oracle_result(
    cases: Sequence[SrQualificationCase],
    oracle: SrOracleBatchResult,
    *,
    registry: TemplateRegistry,
    vector_generator: NativeVectorGenerator,
    target_executor: NativeTargetExecutor,
    pages: Sequence[SrOraclePage],
    waivers: Mapping[int, str] | None = None,
    assembled_templates: Mapping[int, AssembledTemplate] | None = None,
    host_pages: Sequence[SrMappedPage] | None = None,
    host_pages_for_case: Callable[[SrQualificationCase], Sequence[SrMappedPage]] | None = None,
) -> SrQualificationRun:
    """Run host templates and compare them with an identity-validated result."""

    _validate_oracle_binding(
        cases, oracle, require_full=False, allow_partial_observations=True
    )
    waiver_map = dict(waivers or {})
    unknown_waivers = set(waiver_map.values()) - ALLOWED_WAIVERS
    if unknown_waivers:
        raise InputError("SR_QUALIFY_WAIVER: waiver class is not allowed by the SR contract")
    case_ids = {case.instance_id for case in cases}
    if set(waiver_map) - case_ids:
        raise InputError("SR_QUALIFY_WAIVER: waiver names an instance outside the cohort")

    device_results = {item.instance_id: item for item in oracle.instances}
    device_observations: dict[int, dict[int, SrObservation]] = defaultdict(dict)
    for item in oracle.observations:
        device_observations[item.instance_id][item.vector_index] = item.observation
    target_pages = tuple(host_pages) if host_pages is not None else tuple(
        SrMappedPage(
            page.guest_address,
            page.contents,
            readable=bool(page.permissions & SR_ORACLE_PAGE_READ),
            writable=bool(page.permissions & SR_ORACLE_PAGE_WRITE),
        )
        for page in pages
    )
    records: list[dict[str, Any]] = []
    mismatches: list[dict[str, Any]] = []
    host_seconds = 0.0

    for case in cases:
        context = TemplateContext.create(case.instance_id, guest_pc=case.guest_pc)
        emitted = registry.emit(case.template_instance, context)
        template_hash = _template_hash(emitted)
        device = device_results[case.instance_id]
        base_record: dict[str, Any] = {
            "instance": {
                "isa": case.template_instance.isa,
                "encoding": case.template_instance.encoding.hex(),
                "it_cond": case.template_instance.it_cond,
            },
            "instance_id": case.instance_id,
            "template_hash": template_hash,
            "vector_count": case.vector_count,
            "accepted_pc_count": case.accepted_pc_count,
            "fallback_pc_count": case.fallback_pc_count,
            "device_result_digest": device.observation_digest.hex(),
        }
        if emitted.control_kind == "trap":
            records.append({
                **base_record,
                "status": "trap",
                "reason": emitted.trap_code,
                "host_result_digest": None,
            })
            continue

        started = time.monotonic()
        states = vector_generator.generate(
            case.vector_instance(), case.vector_seed, 0, case.vector_count,
            memory_profile=case.memory_vector_profile,
            control_profile=case.control_vector_profile,
        )
        assembled = (
            assembled_templates.get(case.instance_id)
            if assembled_templates is not None
            else None
        )
        if assembled is None:
            assembled = assemble_template(emitted, landing_pads=case.host_landings)
        host = target_executor.execute(
            assembled,
            states,
            guest_pc=case.guest_pc,
            guest_instruction_size=len(case.template_instance.encoding),
            pages=(
                tuple(host_pages_for_case(case))
                if host_pages_for_case is not None
                else target_pages
            ),
        )
        host_seconds += time.monotonic() - started
        host_digest = observation_digest(case.instance_id, host)
        status = "qualified" if host_digest == device.observation_digest else "mismatch"
        reason: str | None = None
        if status == "mismatch":
            by_index = device_observations.get(case.instance_id, {})
            if len(by_index) != case.vector_count:
                records.append({
                    **base_record,
                    "status": "needs_full_observations",
                    "reason": None,
                    "host_result_digest": host_digest.hex(),
                })
                continue
            instance_differences: list[SrObservationDifference] = []
            instance_mismatches: list[dict[str, Any]] = []
            for vector_index, target in enumerate(host):
                differences = compare_observations(by_index[vector_index], target)
                if differences:
                    instance_differences.extend(differences)
                    record = _mismatch_record(
                        case, vector_index, differences, by_index[vector_index], target
                    )
                    instance_mismatches.append(record)
                    mismatches.append(record)
            if not mismatches or not any(
                item["instance_id"] == case.instance_id for item in mismatches
            ):
                raise InputError("SR_QUALIFY_DIGEST: unequal digests have no semantic difference")
            if case.instance_id in waiver_map:
                reason = waiver_map[case.instance_id]
                if not _waiver_applies(
                    reason, case, instance_differences, instance_mismatches
                ):
                    raise InputError(
                        "SR_QUALIFY_WAIVER: mismatch fields do not match the named waiver"
                    )
                status = f"waived:{reason}"
        records.append({
            **base_record,
            "status": status,
            "reason": reason,
            "host_result_digest": host_digest.hex(),
        })

    ledger = _build_form_ledger(cases, records)
    counts = Counter(record["status"].split(":", 1)[0] for record in records)
    return SrQualificationRun(
        ledger=ledger,
        mismatches=tuple(mismatches),
        status_counts=dict(sorted(counts.items())),
        host_seconds=host_seconds,
    )


def qualify_with_oracle_client(
    client: "SrOracleHttpClient",
    cases: Sequence[SrQualificationCase],
    *,
    registry: TemplateRegistry,
    vector_generator: NativeVectorGenerator,
    target_executor: NativeTargetExecutor,
    pages: Sequence[SrOraclePage],
    run_label: str,
    waivers: Mapping[int, str] | None = None,
    assembled_templates: Mapping[int, AssembledTemplate] | None = None,
    host_pages: Sequence[SrMappedPage] | None = None,
    host_pages_for_case: Callable[[SrQualificationCase], Sequence[SrMappedPage]] | None = None,
    host_lock: Any | None = None,
) -> SrQualificationExecution:
    """Fetch digests first and request full records only for mismatches."""

    digest_result, digest_hit, digest_seconds = client.execute(
        cases, pages, full_observations=False, run_label=f"{run_label}-digest"
    )
    initial = _qualify_oracle_result_with_lock(
        host_lock, cases, digest_result, registry=registry,
        vector_generator=vector_generator, target_executor=target_executor,
        pages=pages, waivers=waivers, assembled_templates=assembled_templates,
        host_pages=host_pages, host_pages_for_case=host_pages_for_case,
    )
    needs_full = {
        item["instance_id"]
        for form in initial.ledger["forms"]
        for item in form["instances"]
        if item["status"] == "needs_full_observations"
    }
    if not needs_full:
        return SrQualificationExecution(
            initial, int(digest_hit), int(not digest_hit), digest_seconds
        )

    digest_by_id = {item.instance_id: item.observation_digest for item in digest_result.instances}
    observations: list[Any] = []
    cache_hits = int(digest_hit)
    cache_misses = int(not digest_hit)
    oracle_seconds = digest_seconds
    full_elapsed = 0
    for full_ordinal, case in enumerate(
        (case for case in cases if case.instance_id in needs_full), 1
    ):
        selected = (case,)
        full_result, full_hit, full_seconds = client.execute(
            selected, pages, full_observations=True,
            run_label=f"{run_label}-full-{full_ordinal:04d}",
        )
        cache_hits += int(full_hit)
        cache_misses += int(not full_hit)
        oracle_seconds += full_seconds
        full_elapsed += full_result.elapsed_nanoseconds
        if any(
            digest_by_id.get(item.instance_id) != item.observation_digest
            for item in full_result.instances
        ):
            raise InputError("SR_QUALIFY_EVIDENCE: digest and full oracle results disagree")
        observations.extend(full_result.observations)
        diagnostic = _qualify_oracle_result_with_lock(
            host_lock, selected, full_result, registry=registry,
            vector_generator=vector_generator, target_executor=target_executor,
            pages=pages,
            waivers=(
                {case.instance_id: waivers[case.instance_id]}
                if waivers is not None and case.instance_id in waivers
                else None
            ),
            assembled_templates=(
                {case.instance_id: assembled_templates[case.instance_id]}
                if assembled_templates is not None
                else None
            ),
            host_pages=host_pages,
            host_pages_for_case=host_pages_for_case,
        )
        if set(diagnostic.status_counts) - {"qualified", "waived", "trap"}:
            break
    merged = SrOracleBatchResult(
        status=digest_result.status,
        elapsed_nanoseconds=digest_result.elapsed_nanoseconds + full_elapsed,
        vector_runs=digest_result.vector_runs,
        failure_instance_id=0,
        instances=digest_result.instances,
        observations=tuple(observations),
    )
    final = _qualify_oracle_result_with_lock(
        host_lock, cases, merged, registry=registry,
        vector_generator=vector_generator, target_executor=target_executor,
        pages=pages, waivers=waivers, assembled_templates=assembled_templates,
        host_pages=host_pages, host_pages_for_case=host_pages_for_case,
    )
    return SrQualificationExecution(
        final, cache_hits, cache_misses, oracle_seconds,
    )


def _qualify_oracle_result_with_lock(
    host_lock: Any | None,
    cases: Sequence[SrQualificationCase],
    oracle: SrOracleBatchResult,
    **arguments: Any,
) -> SrQualificationRun:
    """Serialize native host replay while remote oracle jobs overlap."""

    if host_lock is None:
        return qualify_oracle_result(cases, oracle, **arguments)
    with host_lock:
        return qualify_oracle_result(cases, oracle, **arguments)


def select_a3_pilot_cases(
    census: Path,
    *,
    forms: int = 20,
    vectors: int = 1_000,
) -> tuple[SrQualificationCase, ...]:
    """Recreate the statically predeclared accepted-only SR-A3 pilot cohort."""

    if forms != 20 or vectors != 1_000:
        raise InputError("SR_A4_PILOT: cohort is fixed at 20 forms x 1,000 vectors")
    selected: list[SrQualificationCase] = []
    seen: set[str] = set()
    for record in read_jsonl(census):
        ownership = record.get("ownership_pc_counts", {})
        fallback = ownership.get("fallback_lookup_qualified", 0)
        accepted = record.get("pc_count", 0) - fallback
        form = record.get("form_key", {})
        form_text = json.dumps(form, sort_keys=True, separators=(",", ":"))
        if (
            record.get("library") != "libfmodex.so"
            or type(accepted) is not int
            or accepted <= 0
            or fallback != 0
            or form.get("base_mnemonic") not in SAFE_PILOT_MNEMONICS
            or form.get("pc_sp_roles")
            or form_text in seen
        ):
            continue
        pc = record.get("exemplar_pcs", [None])[0]
        if type(pc) is not int or pc % 4 or pc % PAGE_SIZE > PAGE_SIZE - 8:
            continue
        template = TemplateInstance.from_census_record(record)
        seen.add(form_text)
        ordinal = len(selected) + 1
        selected.append(SrQualificationCase(
            instance_id=ordinal,
            guest_pc=pc,
            vector_seed=0xA300_0000_0000_0000 + ordinal * 0x10001,
            vector_count=vectors,
            template_instance=template,
            form_key=dict(form),
            accepted_pc_count=accepted,
            fallback_pc_count=fallback,
        ))
        if len(selected) == forms:
            break
    if len(selected) != forms:
        raise InputError(f"SR_A4_PILOT: selected {len(selected)} forms, expected {forms}")
    return tuple(selected)


def pilot_pages(cases: Sequence[SrQualificationCase]) -> tuple[SrOraclePage, ...]:
    """Map pilot code plus the common deterministic A4 memory sandbox."""

    code_addresses = {case.guest_pc & ~(PAGE_SIZE - 1) for case in cases}
    data_addresses = {0x2800_1000, 0x2800_2000, 0x2800_3000}
    addresses = sorted(code_addresses | data_addresses)
    return tuple(
        SrOraclePage(
            address,
            (
                bytes(PAGE_SIZE)
                if address in code_addresses
                else bytes((offset * 37 + (address >> 12)) & 0xFF
                           for offset in range(PAGE_SIZE))
            ),
            SR_ORACLE_PAGE_READ | SR_ORACLE_PAGE_WRITE |
            (SR_ORACLE_PAGE_EXECUTE if address in code_addresses else 0),
        )
        for address in addresses
    )


class SrOracleHttpClient:
    """Authenticated bounded client with append-only recovery cache records."""

    def __init__(
        self,
        endpoint: str,
        token: str,
        cache_dir: Path,
        *,
        census_binding: SrOracleCensusBinding = PILOT_CENSUS_BINDING,
        cache_read_policy: str = "reuse",
    ):
        if not endpoint or not token:
            raise InputError("SR_ORACLE_CLIENT: endpoint and token are required")
        if cache_read_policy not in {"reuse", "fresh", "cache-only"}:
            raise InputError("SR_ORACLE_CLIENT: cache-read policy is invalid")
        from .sr_http_transport import worker_endpoint
        self.endpoint = worker_endpoint(endpoint)
        self.token = token
        self.cache_dir = cache_dir.resolve()
        self.census_binding = census_binding
        self.cache_read_policy = cache_read_policy
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.capabilities = self._request_idempotent("GET", "/v1/sr-oracle/capabilities")
        if (
            not self.capabilities.get("job_submission_available")
            and cache_read_policy != "cache-only"
        ):
            raise InputError("SR_ORACLE_CLIENT: device oracle is not ready")
        if self.capabilities.get("vector_generator_version") != SR_VECTOR_GENERATOR_VERSION:
            raise InputError("SR_ORACLE_CLIENT: vector-generator capability is stale")
        if (self.capabilities.get("execution_semantics_version") !=
                SR_ORACLE_EXECUTION_SEMANTICS_VERSION):
            raise InputError("SR_ORACLE_CLIENT: execution-semantics capability is stale")
        session_generation = self.capabilities.get("worker_session_generation")
        if type(session_generation) is not int or session_generation <= 0:
            raise InputError("SR_ORACLE_CLIENT: worker session binding is invalid")
        limits = self.capabilities.get("limits")
        if (
            not isinstance(limits, dict)
            or limits.get("max_address_reservation_attempts") !=
                SR_ORACLE_ADDRESS_RESERVATION_ATTEMPTS
        ):
            raise InputError("SR_ORACLE_CLIENT: address-reservation retry policy is stale")
        advertised = self.capabilities.get("census_bindings")
        if (advertised is not None and self.census_binding.to_record() not in advertised
                and cache_read_policy != "cache-only"):
            # Workers since 2026-11-02 admit new accepted censuses at runtime;
            # the cache-identity product censuses remain fixed by the APK.
            try:
                self._request_idempotent("POST", "/v1/sr-oracle/census-bindings", {
                    "schema_version": 1, "census_binding": self.census_binding.to_record()})
            except InputError as failure:
                raise InputError("SR_ORACLE_CLIENT: census binding is not admitted by the device"
                                 f" ({failure})") from failure
            self.capabilities = self._request_idempotent("GET", "/v1/sr-oracle/capabilities")
            advertised = self.capabilities.get("census_bindings")
        if advertised is not None and self.census_binding.to_record() not in advertised:
            raise InputError("SR_ORACLE_CLIENT: census binding is not admitted by the device")
        published_identity = self.capabilities.get("capability_identity")
        if cache_read_policy == "cache-only":
            compatible_identity = _cache_compatible_capability_identity(
                self.capabilities
            )
            # Fresh evidence is written under the authenticated identity
            # published by the live worker.  Older product evidence predates
            # independent census additions and uses the authenticated
            # product-only projection.  Cache-only replay may read either
            # immutable boundary, but never submits or rewrites a record.
            self.cache_capability_identity = compatible_identity
            self.cache_capability_identities = tuple(dict.fromkeys((
                published_identity,
                compatible_identity,
            )))
        elif cache_read_policy == "reuse":
            # Reuse reads the same immutable boundaries as cache-only before
            # falling back to the device; new records use the live identity.
            self.cache_capability_identity = published_identity
            try:
                compatible_identity = _cache_compatible_capability_identity(self.capabilities)
            except InputError:
                compatible_identity = published_identity
            self.cache_capability_identities = tuple(dict.fromkeys((
                published_identity,
                compatible_identity,
            )))
        else:
            self.cache_capability_identity = published_identity
            self.cache_capability_identities = (published_identity,)

    @property
    def max_concurrency(self) -> int:
        limits = self.capabilities.get("limits")
        value = limits.get("max_concurrency") if isinstance(limits, dict) else None
        if type(value) is not int or not 1 <= value <= 64:
            raise InputError("SR_ORACLE_CLIENT: advertised concurrency is invalid")
        return value

    def execute(
        self,
        cases: Sequence[SrQualificationCase],
        pages: Sequence[SrOraclePage],
        *,
        full_observations: bool,
        run_label: str,
    ) -> tuple[SrOracleBatchResult, bool, float]:
        landings = _shared_oracle_landings(cases)
        native_output_limit = (
            SR_ORACLE_FULL_OUTPUT_BYTES
            if full_observations
            else 64 * 1024 * 1024
        )
        advertised_limits = self.capabilities.get("limits")
        advertised_output_limit = (
            advertised_limits.get("max_output_bytes")
            if isinstance(advertised_limits, dict)
            else None
        )
        if type(advertised_output_limit) is int and advertised_output_limit >= 64:
            native_output_limit = min(native_output_limit, advertised_output_limit)
        batch = encode_oracle_batch(
            tuple(case.oracle_instance() for case in cases),
            tuple(pages),
            landings=landings,
            full_observations=full_observations,
            max_output_bytes=native_output_limit,
        )
        key_body = {
            "schema": "sr_oracle_result_cache_v1",
            "oracle_abi_version": self.capabilities.get("oracle_abi_version"),
            "vector_generator_version": SR_VECTOR_GENERATOR_VERSION,
            "execution_semantics_version": SR_ORACLE_EXECUTION_SEMANTICS_VERSION,
            "full_observations": full_observations,
            "instances": [
                {
                    "isa": case.template_instance.isa,
                    "encoding": case.template_instance.encoding.hex(),
                    "it_cond": case.template_instance.it_cond,
                    "guest_pc": case.guest_pc,
                    "seed": case.vector_seed,
                    "count": case.vector_count,
                    **(
                        {}
                        if case.memory_vector_profile is None
                        else {
                            "memory_vector_profile": {
                                "kind": case.memory_vector_profile.profile_kind,
                                "base_register": case.memory_vector_profile.base_register,
                                "index_register": case.memory_vector_profile.index_register,
                                "index_value": case.memory_vector_profile.index_value,
                                "minimum_alignment": case.memory_vector_profile.minimum_alignment,
                            }
                        }
                    ),
                    **(
                        {"seed_device_exclusive_monitor": True}
                        if case.seed_device_exclusive_monitor
                        else {}
                    ),
                    **(
                        {}
                        if case.control_vector_profile is None
                        else {
                            "control_vector_profile": {
                                "kind": case.control_vector_profile.kind,
                                "register_a": case.control_vector_profile.register_a,
                                "register_b": case.control_vector_profile.register_b,
                                "isa_policy": case.control_vector_profile.isa_policy,
                            }
                        }
                    ),
                }
                for case in cases
            ],
            "pages": [
                {
                    "guest_address": page.guest_address,
                    "permissions": page.permissions,
                    "contents_sha256": hashlib.sha256(page.contents).hexdigest(),
                }
                for page in pages
            ],
            "landings": [
                {
                    "guest_address": landing.guest_address,
                    "isa": landing.isa,
                    "outcome": landing.outcome,
                    "owner_instance_id": landing.owner_instance_id,
                }
                for landing in landings
            ],
        }
        # Retain the established digest-only and legacy full-result cache
        # identities.  The transport-bounded full record is a distinct
        # immutable artifact and therefore carries its output contract at the
        # cache boundary.
        if full_observations and native_output_limit != 64 * 1024 * 1024:
            key_body["max_output_bytes"] = native_output_limit
        identity_key_bodies = tuple({
            **key_body,
            "capability_identity": identity,
        } for identity in self.cache_capability_identities)
        cache_key = stable_digest(identity_key_bodies[0])
        if self.cache_read_policy in {"reuse", "cache-only"}:
            cache_keys = []
            for candidate_body in identity_key_bodies:
                candidate_key = stable_digest(candidate_body)
                cache_keys.append(candidate_key)
                if full_observations and native_output_limit != 64 * 1024 * 1024:
                    # The transport-bound full artifact was added after
                    # earlier full-result records were published. Preserve
                    # that legacy identity as a read-only fallback; binding
                    # validation still authenticates the requested batch.
                    legacy_body = dict(candidate_body)
                    legacy_body.pop("max_output_bytes", None)
                    legacy_key = stable_digest(legacy_body)
                    if legacy_key != candidate_key:
                        cache_keys.append(legacy_key)
            for candidate_key in cache_keys:
                cached = self._load_cache(candidate_key, cases, full_observations)
                if cached is not None:
                    return cached, True, 0.0
        if self.cache_read_policy == "cache-only":
            raise InputError(
                "SR_ORACLE_CACHE_ONLY: required device result is missing"
            )

        started = time.monotonic()
        raw = self._submit(
            batch, run_label, cache_key,
            max_output_bytes=native_output_limit,
        )
        elapsed = time.monotonic() - started
        parsed = parse_oracle_output(raw)
        try:
            _validate_oracle_binding(cases, parsed, require_full=full_observations)
        except InputError:
            self._append_cache(cache_key, raw, rejected=True)
            raise
        self._append_cache(cache_key, raw)
        return parsed, False, elapsed

    def _load_cache(
        self,
        cache_key: str,
        cases: Sequence[SrQualificationCase],
        full: bool,
    ) -> SrOracleBatchResult | None:
        candidates = sorted(self.cache_dir.glob(f"{cache_key}*.bin"))
        for path in reversed(candidates):
            try:
                parsed = parse_oracle_output(path.read_bytes())
                _validate_oracle_binding(cases, parsed, require_full=full)
            except (OSError, InputError):
                continue
            return parsed
        return None

    def _append_cache(self, cache_key: str, raw: bytes, *, rejected: bool = False) -> None:
        parent = self.cache_dir / "rejected" if rejected else self.cache_dir
        parent.mkdir(parents=True, exist_ok=True)
        base = parent / f"{cache_key}.bin"
        if not base.exists():
            target = base
        else:
            ordinal = 1
            while True:
                target = parent / f"{cache_key}.recovery-{ordinal:04d}.bin"
                if not target.exists():
                    break
                ordinal += 1
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
        )
        try:
            with os.fdopen(descriptor, "wb") as output:
                output.write(raw)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary_name, target)
        except BaseException:
            try:
                os.unlink(temporary_name)
            except FileNotFoundError:
                pass
            raise

    def _submit(
        self,
        batch: bytes,
        run_label: str,
        cache_key: str,
        *,
        max_output_bytes: int | None = None,
    ) -> bytes:
        if max_output_bytes is None:
            advertised_limits = self.capabilities.get("limits")
            advertised_output_limit = (
                advertised_limits.get("max_output_bytes")
                if isinstance(advertised_limits, dict)
                else None
            )
            max_output_bytes = 64 * 1024 * 1024
            if type(advertised_output_limit) is int and advertised_output_limit >= 64:
                max_output_bytes = min(max_output_bytes, advertised_output_limit)
        # The uploaded bytes are an immutable transport artifact.  Bind its
        # identity to the actual batch so a previously rejected upload with
        # the same semantic cache key cannot conflict after a limit change.
        artifact_identity = f"sr-a4-oracle-{hashlib.sha256(batch).hexdigest()}"
        artifact = {
            "reference": {
                "kind": "runtime_artifact",
                "identity": artifact_identity,
                "size_bytes": len(batch),
                "content_hex": None,
            },
            "content_hex": batch.hex(),
        }
        self._request_idempotent("POST", "/v1/artifacts", artifact)
        body: dict[str, Any] = {
            "schema_version": 1,
            "provider_profile": "a32_instance_batch_v1",
            "provider_identity": self.capabilities["provider_identity"],
            "capability_identity": self.capabilities["capability_identity"],
            "worker_session_generation": self.capabilities["worker_session_generation"],
            "batch_artifact": {
                "kind": "runtime_artifact",
                "identity": artifact_identity,
                "size_bytes": len(batch),
            },
            "census_binding": getattr(
                self, "census_binding", PILOT_CENSUS_BINDING
            ).to_record(),
            "limits": {
                "max_batch_bytes": len(batch),
                "max_output_bytes": max_output_bytes,
                "max_wall_time_ms": 300_000,
            },
            "run_label": run_label,
        }
        body["request_identity"] = stable_digest(body)
        submission = self._request_idempotent("POST", "/v1/sr-oracle/jobs", body)
        request_identity = body["request_identity"]
        job_id = submission.get("job_id")
        if (
            submission.get("request_identity") != request_identity
            or not isinstance(job_id, str)
            or not job_id
        ):
            raise InputError("SR_ORACLE_CLIENT: job submission binding is invalid")
        terminal = self._request_idempotent(
            "POST",
            f"/v1/sr-oracle/jobs/{job_id}/wait",
            {"timeout_ms": body["limits"]["max_wall_time_ms"] + 5000},
            timeout=(body["limits"]["max_wall_time_ms"] + 15_000) / 1000,
        )
        if (
            terminal.get("request_identity") != request_identity
            or terminal.get("job_id") != job_id
            or terminal.get("status") != "completed"
            or not isinstance(terminal.get("output_hex"), str)
        ):
            reason = terminal.get("reason_code", "ORACLE_JOB_FAILED")
            label = terminal.get("short_label")
            detail = f" ({label[:120]})" if isinstance(label, str) else ""
            raise InputError(f"SR_ORACLE_CLIENT: job did not complete: {reason}{detail}")
        try:
            raw = bytes.fromhex(terminal["output_hex"])
        except ValueError as failure:
            raise InputError("SR_ORACLE_CLIENT: result encoding is invalid") from failure
        if terminal.get("output_bytes") != len(raw):
            raise InputError("SR_ORACLE_CLIENT: result size binding is invalid")
        return raw

    def _request_idempotent(
        self,
        method: str,
        path: str,
        value: object | None = None,
        *,
        timeout: float = 20.0,
    ) -> dict[str, Any]:
        """Recover a lost response without changing or polling the request.

        These POSTs are immutable and request-identity bound by the worker.
        Repeating one after transport loss therefore recovers the retained
        response (or the same active job); protocol failures are deliberately
        not retried.
        """

        # A refused connection fails immediately. Counting a few such failures
        # exhausted recovery before the USB guard's next three-second check.
        # Give that guard time to restore the selected transport, replaying the
        # exact same request; session and response bindings still fail closed.
        deadline = None
        delay = 1.0
        while True:
            try:
                remaining = timeout if deadline is None else deadline - time.monotonic()
                return self._request(method, path, value, timeout=min(timeout, max(0.001, remaining)))
            except _SrOracleTransportError:
                now = time.monotonic()
                if deadline is None:
                    deadline = now + SR_ORACLE_TRANSPORT_RECOVERY_SECONDS
                    print("oracle_transport=RECOVERING method=" + method +
                          " path=" + path + " deadline_seconds=" +
                          str(int(SR_ORACLE_TRANSPORT_RECOVERY_SECONDS)), flush=True)
                if now >= deadline:
                    raise
                time.sleep(min(delay, deadline - now))
                delay = min(delay * 2, 5.0)

    def _request(
        self,
        method: str,
        path: str,
        value: object | None = None,
        *,
        timeout: float = 20.0,
    ) -> dict[str, Any]:
        body = b"" if value is None else json.dumps(
            value, ensure_ascii=True, sort_keys=True, separators=(",", ":")
        ).encode("ascii")
        request = urllib.request.Request(
            self.endpoint + path,
            data=body if method != "GET" else None,
            method=method,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
                "Content-Length": str(len(body)),
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                parsed = json.loads(response.read())
        except urllib.error.HTTPError as failure:
            label = failure.read().decode("utf-8", "replace")[:160]
            raise InputError(
                f"SR_ORACLE_CLIENT: {method} {path} failed with HTTP {failure.code}: {label}"
            ) from failure
        except OSError as failure:
            raise _SrOracleTransportError(
                f"SR_ORACLE_CLIENT: {method} {path} transport failed"
            ) from failure
        except json.JSONDecodeError as failure:
            raise InputError(f"SR_ORACLE_CLIENT: {method} {path} failed") from failure
        if not isinstance(parsed, dict):
            raise InputError("SR_ORACLE_CLIENT: response is not an object")
        return parsed


def require_same_oracle_worker_session(
    clients: Sequence[SrOracleHttpClient],
) -> tuple[str, object, object, int]:
    """Require all live clients to name one endpoint and restart generation."""

    bindings = {
        (
            client.endpoint,
            client.capabilities.get("provider_identity"),
            client.capabilities.get("capability_identity"),
            client.capabilities.get("worker_session_generation"),
        )
        for client in clients
    }
    if len(bindings) != 1:
        raise InputError("SR_ORACLE_CLIENT: clients are not bound to one worker session")
    endpoint, provider, capability, generation = next(iter(bindings))
    if (
        not endpoint
        or not isinstance(provider, str) or not provider
        or not isinstance(capability, str) or not capability
        or type(generation) is not int or generation <= 0
    ):
        raise InputError("SR_ORACLE_CLIENT: worker session binding is invalid")
    return endpoint, provider, capability, generation


def publish_qualification_run(
    output_dir: Path,
    run: SrQualificationRun,
    *,
    cache_hit: bool | None = None,
    cache_hits: int | None = None,
    cache_misses: int | None = None,
    oracle_seconds: float,
    gate_name: str = "sr-a4-pilot",
    precreated_output: bool = False,
) -> dict[str, Any]:
    if precreated_output:
        if not output_dir.is_dir():
            raise InputError("SR_QUALIFY_REPORT: precreated output directory is missing")
        for name in ("form-ledger.json", "mismatches.jsonl", "qualification-summary.json"):
            if (output_dir / name).exists():
                raise InputError("SR_QUALIFY_REPORT: precreated output is not empty")
    else:
        output_dir.mkdir(parents=True, exist_ok=False)
    write_json(output_dir / "form-ledger.json", run.ledger)
    write_jsonl(output_dir / "mismatches.jsonl", run.mismatches)
    summary = run.ledger["summary"]
    accounted = sum(run.status_counts.values()) == summary["instances"]
    disallowed = set(run.status_counts) - {"qualified", "waived", "trap"}
    decision = "PASS" if accounted and not disallowed else "STOP"
    if cache_hits is None or cache_misses is None:
        if cache_hit is None:
            raise InputError("SR_QUALIFY_REPORT: cache accounting is required")
        cache_hits = int(cache_hit)
        cache_misses = int(not cache_hit)
    report = {
        "schema": "sr_qualification_report_v1",
        "gate": gate_name,
        "decision": decision,
        "instances": summary["instances"],
        "forms": summary["forms"],
        "status_counts": dict(run.status_counts),
        "exact_pc": summary["exact_pc"],
        "cache": {"hits": cache_hits, "misses": cache_misses},
        "phase_seconds": {
            "oracle": oracle_seconds,
            "host": run.host_seconds,
        },
        "mismatch_records": len(run.mismatches),
    }
    write_json(output_dir / "qualification-summary.json", report)
    return report


def run_sr_a4_pilot(
    *,
    endpoint: str,
    token: str,
    census: Path,
    cache_dir: Path,
    output_dir: Path,
) -> dict[str, Any]:
    """Execute and replay the frozen SR-A3 cohort through the A4 orchestrator."""

    cases = select_a3_pilot_cases(census)
    pages = pilot_pages(cases)
    client = SrOracleHttpClient(endpoint, token, cache_dir)
    with tempfile.TemporaryDirectory(prefix="sr-a4-qualify-") as temporary:
        root = Path(temporary)
        vectors = NativeVectorGenerator(
            build_native_vector_generator(root / "libsr_vectors.so")
        )
        executor = NativeTargetExecutor(
            build_native_executor(root / "libsr_form_exec.so")
        )
        registry = TemplateRegistry()
        first = qualify_with_oracle_client(
            client,
            cases,
            registry=registry,
            vector_generator=vectors,
            target_executor=executor,
            pages=pages,
            run_label="sr-a4-pilot-v2",
        )
        replay = qualify_with_oracle_client(
            client,
            cases,
            registry=registry,
            vector_generator=vectors,
            target_executor=executor,
            pages=pages,
            run_label="sr-a4-pilot-v2-replay",
        )
    canonical = lambda value: (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")
    deterministic = canonical(first.run.ledger) == canonical(replay.run.ledger)
    report = publish_qualification_run(
        output_dir,
        first.run,
        cache_hits=first.cache_hits + replay.cache_hits,
        cache_misses=first.cache_misses + replay.cache_misses,
        oracle_seconds=first.oracle_seconds + replay.oracle_seconds,
    )
    report["deterministic_ledger_replay"] = deterministic
    if not deterministic:
        report["decision"] = "STOP"
    write_json(output_dir / "qualification-summary.json", report)
    return report


def _validate_oracle_binding(
    cases: Sequence[SrQualificationCase],
    result: SrOracleBatchResult,
    *,
    require_full: bool,
    allow_partial_observations: bool = False,
) -> None:
    if result.status != SR_ORACLE_OK:
        detail = f" instance={result.failure_instance_id}"
        if result.failure_vector_index is not None:
            detail += f" vector={result.failure_vector_index}"
        if result.failure_difference_categories:
            detail += " differences=" + ",".join(result.failure_difference_categories)
        raise InputError(
            f"SR_QUALIFY_EVIDENCE: oracle status is {result.status}{detail}"
        )
    expected = {case.instance_id: case.vector_count for case in cases}
    actual = {item.instance_id: item.observation_count for item in result.instances}
    if actual != expected:
        raise InputError("SR_QUALIFY_EVIDENCE: oracle instance binding is incomplete")
    expected_runs = sum(case.vector_count * 2 for case in cases)
    if result.vector_runs != expected_runs:
        raise InputError("SR_QUALIFY_EVIDENCE: oracle nondeterminism runs are incomplete")
    if result.observations:
        counts = Counter(item.instance_id for item in result.observations)
        if set(counts) - set(expected):
            raise InputError("SR_QUALIFY_EVIDENCE: full observations have an unknown owner")
        if any(count != expected[instance_id] for instance_id, count in counts.items()):
            raise InputError("SR_QUALIFY_EVIDENCE: an observation extent is incomplete")
        by_instance: dict[int, list[int]] = defaultdict(list)
        for item in result.observations:
            by_instance[item.instance_id].append(item.vector_index)
        if any(indices != list(range(expected[instance_id]))
               for instance_id, indices in by_instance.items()):
            raise InputError("SR_QUALIFY_EVIDENCE: vector indices are not canonical")
        if require_full and set(counts) != set(expected):
            raise InputError("SR_QUALIFY_EVIDENCE: full observations are incomplete")
        if not require_full and not allow_partial_observations:
            raise InputError("SR_QUALIFY_EVIDENCE: digest-only result contains full observations")
    elif require_full:
        raise InputError("SR_QUALIFY_EVIDENCE: full observations are missing")


def _template_hash(result: TemplateResult) -> str:
    text = "\n".join(result.lines) + "\n"
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _waiver_applies(
    reason: str,
    case: SrQualificationCase,
    differences: Sequence[SrObservationDifference],
    mismatch_records: Sequence[Mapping[str, Any]] = (),
) -> bool:
    fields = {item.field for item in differences}
    mnemonic = str(case.form_key.get("base_mnemonic", "")).lower()
    memory_forms = {
        "ldm", "ldmia", "ldmib", "ldmda", "ldmdb", "pop",
        "stm", "stmia", "stmib", "stmda", "stmdb", "push",
        "ldrd", "strd", "vldr", "vstr", "vld1", "vst1",
    }
    if reason == "fpscr_cumulative_bits":
        return bool(fields) and fields <= {"fpscr"}
    if reason == "misaligned_multi_register":
        allowed_fields = {
            "r0-r15", "memory_delta", "control_outcome", "guest_pc",
            "fault_kind", "fault_address",
        }
        return (
            mnemonic in memory_forms
            and bool(mismatch_records)
            and fields <= allowed_fields
            and all(
                isinstance(record.get("reference"), Mapping)
                and record["reference"].get("outcome") == SR_OUTCOME_SIGNAL
                and record["reference"].get("signal_number") == 7
                and type(record["reference"].get("fault_guest_address")) is int
                and record["reference"]["fault_guest_address"] % 4 != 0
                for record in mismatch_records
            )
        )
    if reason == "folded_address_wrap":
        width = case.form_key.get("width_signedness")
        is_memory = isinstance(width, Mapping) and width.get("memory") is not None
        return is_memory and fields <= {
            "r0-r15", "memory_delta", "control_outcome", "guest_pc",
            "fault_kind", "fault_address",
        }
    if reason == "unpredictable_encoding":
        return case.form_key.get("unpredictable") is True
    return False


def _build_form_ledger(
    cases: Sequence[SrQualificationCase],
    records: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    by_id = {case.instance_id: case for case in cases}
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    form_values: dict[str, Mapping[str, Any]] = {}
    for record in records:
        case = by_id[record["instance_id"]]
        form_text = json.dumps(case.form_key, sort_keys=True, separators=(",", ":"))
        groups[form_text].append(record)
        form_values[form_text] = case.form_key
    forms: list[dict[str, Any]] = []
    for form_text in sorted(groups):
        instances = sorted(
            groups[form_text],
            key=lambda item: (
                item["instance"]["isa"],
                item["instance"]["encoding"],
                item["instance"]["it_cond"] or "",
            ),
        )
        statuses = [item["status"] for item in instances]
        qualified = all(
            status == "qualified" or status.startswith("waived:")
            for status in statuses
        )
        form_status = "qualified" if qualified else (
            "trap" if all(status == "trap" for status in statuses) else "incomplete"
        )
        forms.append({
            "form_key": dict(form_values[form_text]),
            "template_set_hash": stable_digest(sorted({
                item["template_hash"] for item in instances
            })),
            "status": form_status,
            "instances": instances,
        })
    promoted_ids = {
        record["instance_id"]
        for record in records
        if record["status"] == "qualified" or record["status"].startswith("waived:")
    }
    accepted_denominator = sum(case.accepted_pc_count for case in cases)
    fallback = sum(case.fallback_pc_count for case in cases)
    body: dict[str, Any] = {
        "schema_version": SR_QUALIFICATION_SCHEMA_VERSION,
        "sr_contract_id": SR_CONTRACT_ID,
        "vector_generator_version": SR_VECTOR_GENERATOR_VERSION,
        "execution_semantics_version": SR_ORACLE_EXECUTION_SEMANTICS_VERSION,
        "forms": forms,
        "summary": {
            "forms": len(forms),
            "instances": len(records),
            "status_counts": dict(sorted(Counter(
                record["status"].split(":", 1)[0] for record in records
            ).items())),
            "exact_pc": {
                "accepted_numerator": sum(
                    case.accepted_pc_count for case in cases
                    if case.instance_id in promoted_ids
                ),
                "accepted_denominator": accepted_denominator,
                "fallback_held_out": fallback,
            },
        },
    }
    return {**body, "form_ledger_id": stable_digest(body)}


def build_form_ledger(
    cases: Sequence[SrQualificationCase],
    records: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    """Build the canonical ledger when a campaign was executed in shards."""

    return _build_form_ledger(cases, records)


def _mismatch_record(
    case: SrQualificationCase,
    vector_index: int,
    differences: Sequence[SrObservationDifference],
    reference: SrObservation,
    target: SrObservation,
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "instance_id": case.instance_id,
        "instance": {
            "isa": case.template_instance.isa,
            "encoding": case.template_instance.encoding.hex(),
            "it_cond": case.template_instance.it_cond,
        },
        "vector_index": vector_index,
        "fields": [item.field for item in differences],
        "reference": _observation_record(reference),
        "target": _observation_record(target),
    }


def _observation_record(value: SrObservation) -> dict[str, Any]:
    return {
        "core": list(value.core),
        "nzcv": value.nzcv,
        "q": value.q_flag,
        "ge": value.ge_bits,
        "vectors_hex": value.vectors.hex(),
        "fpscr": value.fpscr,
        "outcome": value.outcome,
        "signal_number": value.signal_number,
        "fault_guest_address": value.fault_guest_address,
        "guest_pc": value.guest_pc,
        "memory_delta": [list(item) for item in value.memory_delta],
        "control_target": value.control_target,
        "control_aux": value.control_aux,
    }


def _shared_oracle_landings(
    cases: Sequence[SrQualificationCase],
) -> tuple[SrOracleLanding, ...]:
    unique: dict[tuple[int, int, int, int], SrOracleLanding] = {}
    for case in cases:
        for landing in case.oracle_landings:
            key = (landing.guest_address, landing.isa, landing.outcome, landing.owner_instance_id)
            unique[key] = landing
    return tuple(unique[key] for key in sorted(unique))
