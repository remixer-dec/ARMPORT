"""SR-A5 integer census planning and device-backed qualification."""

from __future__ import annotations

import json
import tempfile
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final

from .errors import InputError
from .io import read_jsonl, write_json, write_jsonl
from .sr_device_oracle import SrOraclePage
from .sr_device_oracle import (
    SR_ORACLE_PAGE_EXECUTE,
    SR_ORACLE_PAGE_READ,
    SR_ORACLE_PAGE_WRITE,
)
from .sr_range_optimizer import legacy_optimizer_keywords
from .sr_range_optimizer import RangeOptimizerTemplateRegistry, qualification_summary
from .sr_qualify import (
    SrOracleCensusBinding,
    SrOracleHttpClient,
    SrQualificationCase,
    SrQualificationRun,
    build_form_ledger,
    canonical_census_bindings,
    census_bindings_for,
    qualification_census_records,
    publish_qualification_run,
    qualify_with_oracle_client,
)
from .sr_target_exec import (
    AssembledTemplate,
    NativeTargetExecutor,
    assemble_template_group,
    build_native_executor,
)
from .sr_product import bundled_product_libraries
from .sr_template_core import TemplateContext, TemplateInstance
from .sr_template_lint import lint_template_text
from .sr_templates_int import INTEGER_MNEMONICS, integer_template_registry
from .sr_vectors import NativeVectorGenerator, build_native_vector_generator


MBEXP_INTEGER_BINDING: Final = SrOracleCensusBinding(
    "sr-0.4-census-mbexp-v4-canonical-structural",
    "libMBExpMobile.so",
    840_289,
)
FMODEX_INTEGER_BINDING: Final = SrOracleCensusBinding(
    "sr-0.4-census-fmodex-v2-accepted",
    "libfmodex.so",
    98_016,
)
SUPPORT_INTEGER_BINDING: Final = SrOracleCensusBinding(
    "sr-0.4-census-support-v1-accepted",
    "libsr_guest_support.so",
    278,
    link_address_bias=0x1600_0000,
)
# SR-C4 synthetic EH fixture; it occupies the MBExp slot in its own test link.
C4_FIXTURE_INTEGER_BINDING: Final = SrOracleCensusBinding(
    "sr-0.4-census-c4-fixture-v1-accepted",
    "libsr_c4_eh_fixture.so",
    2_730,
    link_address_bias=0x1000_0000,
)
INTEGER_BINDINGS: Final = {
    binding.library: binding
    for binding in (
        MBEXP_INTEGER_BINDING, FMODEX_INTEGER_BINDING, SUPPORT_INTEGER_BINDING,
        C4_FIXTURE_INTEGER_BINDING,
    )
}
INSTANCE_VECTORS: Final = 64
FORM_REPRESENTATIVE_VECTORS: Final = 4_096
CANARY_VECTORS: Final = 4_096
MAX_SHARD_VECTORS: Final = 150_000
MAX_SHARD_INSTANCES: Final = 2_048
MAX_SHARD_PAGES: Final = 16


@dataclass(frozen=True, slots=True)
class IntegerQualificationPlan:
    cases: tuple[SrQualificationCase, ...]
    routed_a8_instances: int
    routed_a8_exact_pc: int
    held_out_fallback_pc: int

    @property
    def exact_pc(self) -> int:
        return sum(case.accepted_pc_count for case in self.cases)


def build_integer_qualification_plan(
    censuses: Sequence[Path],
    *,
    baseline_censuses: Sequence[Path] | None = None,
    link_address_bias: Mapping[str, int] | None = None,
) -> IntegerQualificationPlan:
    """Predeclare every accepted, non-PC-destination integer census instance."""
    bindings = census_bindings_for(
        [*censuses, *(baseline_censuses or ())],
        INTEGER_BINDINGS,
        link_address_bias=link_address_bias,
    )

    raw_cases: list[SrQualificationCase] = []
    routed_instances = 0
    routed_pc = 0
    fallback_pc = 0
    ordinal = 0
    registry = integer_template_registry()
    for expected_library, record in qualification_census_records(
        censuses, bindings, reason_prefix="SR_A5_PLAN", baseline_censuses=baseline_censuses,
    ):
        form = record.get("form_key")
        if not isinstance(form, dict):
            raise InputError("SR_A5_PLAN: census record has no form key")
        mnemonic = str(form.get("base_mnemonic", "")).lower()
        if mnemonic not in INTEGER_MNEMONICS:
            continue
        library = record.get("library")
        if library != expected_library:
            raise InputError("SR_A5_PLAN: census mixes admitted libraries")
        ownership = record.get("ownership_pc_counts")
        pc_count = record.get("pc_count")
        if not isinstance(ownership, dict) or type(pc_count) is not int:
            raise InputError("SR_A5_PLAN: integer ownership is malformed")
        fallback = ownership.get("fallback_lookup_qualified", 0)
        if type(fallback) is not int or fallback < 0 or fallback > pc_count:
            raise InputError("SR_A5_PLAN: fallback ownership is malformed")
        accepted = pc_count - fallback
        fallback_pc += fallback
        if _is_pc_destination(form):
            routed_instances += 1
            routed_pc += accepted
            continue
        if accepted == 0:
            continue
        exemplars = record.get("exemplar_pcs")
        if not isinstance(exemplars, list) or not exemplars or type(exemplars[0]) is not int:
            raise InputError("SR_A5_PLAN: integer exemplar is malformed")
        ordinal += 1
        guest_pc = bindings[expected_library].guest_pc(exemplars[0])
        instance = TemplateInstance.from_census_record(record)
        condition = _condition_code(instance.it_cond)
        case = SrQualificationCase(
            instance_id=ordinal,
            guest_pc=guest_pc,
            vector_seed=(0xA500_0000_0000_0000 + ordinal * 0x10001)
            & 0xFFFF_FFFF_FFFF_FFFF,
            vector_count=INSTANCE_VECTORS,
            template_instance=instance,
            form_key=dict(form),
            accepted_pc_count=accepted,
            fallback_pc_count=fallback,
            it_condition_code=condition,
            it_mask=8 if condition is not None else 0,
        )
        emitted = registry.emit(
            instance, TemplateContext.create(ordinal, guest_pc=guest_pc)
        )
        if emitted.trap_code is not None:
            raise InputError("SR_A5_PLAN: accepted integer instance emits a trap")
        issues = lint_template_text(emitted)
        if issues:
            raise InputError(f"SR_A5_PLAN: {issues[0].reason_code}")
        raw_cases.append(case)
    representative_forms: set[str] = set()
    cases: list[SrQualificationCase] = []
    for case in raw_cases:
        key = _form_text(case)
        count = INSTANCE_VECTORS
        if key not in representative_forms:
            representative_forms.add(key)
            count = FORM_REPRESENTATIVE_VECTORS
        cases.append(replace(case, vector_count=count))
    return IntegerQualificationPlan(
        tuple(cases), routed_instances, routed_pc, fallback_pc
    )


def select_integer_canary(
    plan: IntegerQualificationPlan,
    *,
    require_all_strata: bool = True,
) -> tuple[tuple[SrQualificationCase, ...], Mapping[str, int]]:
    """Select one deterministic case for every present semantic failure shape."""

    predicates: tuple[tuple[str, Callable[[SrQualificationCase], bool]], ...] = (
        ("arithmetic_flags", lambda c: _mnemonic(c) in {"cmp", "cmn"} or (
            _mnemonic(c) in {"add", "sub", "rsb"} and _s_bit(c))),
        ("arithmetic_preserve", lambda c: _mnemonic(c) in {"add", "sub", "rsb"} and not _s_bit(c)),
        ("carry_input", lambda c: _mnemonic(c) in {"adc", "sbc", "rsc"}),
        ("logical_flags", lambda c: _mnemonic(c) in {"tst", "teq"} or (
            _mnemonic(c) in {"and", "eor", "orr", "bic", "mov", "mvn"} and _s_bit(c))),
        ("immediate_operand", lambda c: _has_operand_kind(c, "immediate")),
        ("immediate_shift", lambda c: _has_shift(c, "immediate")),
        ("register_shift", lambda c: _has_shift(c, "register")),
        ("rrx", lambda c: _mnemonic(c) == "rrx" or _has_shift_kind(c, "rrx")),
        ("predicated", lambda c: c.form_key.get("condition_class") == "COND"),
        ("folded_pc_read", lambda c: any(
            isinstance(role, dict) and role.get("role") == "pc"
            for role in c.form_key.get("pc_sp_roles", ())
        )),
        ("mov_half", lambda c: _mnemonic(c) in {"movw", "movt"}),
        ("bitfield", lambda c: _mnemonic(c) in {"ubfx", "sbfx", "bfi", "bfc"}),
        ("extend", lambda c: _mnemonic(c).startswith(("uxt", "sxt"))),
        ("reverse", lambda c: _mnemonic(c) in {"clz", "rev", "rev16", "revsh", "rbit"}),
        ("multiply_short", lambda c: _mnemonic(c) in {"mul", "smulbb", "smulbt", "smultb", "smultt"}),
        ("multiply_accumulate", lambda c: _mnemonic(c) in {"mla", "mls", "smmla"}),
        ("multiply_long", lambda c: _mnemonic(c) in {"umull", "smull"}),
        ("multiply_long_accumulate", lambda c: _mnemonic(c) in {"umlal", "smlal"}),
        ("sticky_q", lambda c: _mnemonic(c).startswith("smla")),
        ("thumb", lambda c: c.template_instance.isa in {"T16", "T32"}),
        ("register_alias", _has_register_alias),
    )
    selected: dict[int, SrQualificationCase] = {}
    labels: dict[str, int] = {}
    for label, predicate in predicates:
        matches = [case for case in plan.cases if predicate(case)]
        if not matches:
            if require_all_strata:
                raise InputError(f"SR_A5_CANARY: required stratum is absent: {label}")
            continue
        case = matches[0]
        selected[case.instance_id] = replace(case, vector_count=CANARY_VECTORS)
        labels[label] = case.instance_id
    return tuple(selected[key] for key in sorted(selected)), dict(sorted(labels.items()))


def shard_integer_cases(
    cases: Sequence[SrQualificationCase],
) -> tuple[tuple[SrQualificationCase, ...], ...]:
    shards: list[tuple[SrQualificationCase, ...]] = []
    current: list[SrQualificationCase] = []
    vectors = 0
    current_library: str | None = None
    pages: set[int] = set()
    ordered_cases = sorted(
        cases,
        key=lambda case: (
            case.template_instance.library,
            min(_case_pages(case)),
            case.instance_id,
        ),
    )
    for case in ordered_cases:
        library = case.template_instance.library
        case_pages = _case_pages(case)
        if current and (
            library != current_library
            or len(current) >= MAX_SHARD_INSTANCES
            or vectors + case.vector_count > MAX_SHARD_VECTORS
            or len(pages | case_pages) > MAX_SHARD_PAGES
        ):
            shards.append(tuple(current))
            current = []
            vectors = 0
            pages = set()
        current_library = library
        current.append(case)
        vectors += case.vector_count
        pages.update(case_pages)
    if current:
        shards.append(tuple(current))
    if any(
        len(shard) > MAX_SHARD_INSTANCES
        or sum(case.vector_count for case in shard) > MAX_SHARD_VECTORS
        or len({case.template_instance.library for case in shard}) != 1
        or len(set().union(*(_case_pages(case) for case in shard))) > MAX_SHARD_PAGES
        for shard in shards
    ):
        raise InputError("SR_A5_SHARD: shard limits are invalid")
    return tuple(shards)


def select_complete_campaign_shards(
    campaign_shards: Sequence[Sequence[SrQualificationCase]],
    required_instance_ids: Sequence[int],
) -> tuple[tuple[tuple[SrQualificationCase, ...], ...], tuple[int, ...]]:
    """Expand static canary representatives to their immutable campaign shards.

    Device result-cache identities bind the complete ordered instance batch.
    A cache-only canary must therefore replay whole campaign shards instead of
    resharding its representative instances into a new batch identity.
    """

    required = set(required_instance_ids)
    if not required:
        raise InputError("SR_A5_CANARY: no campaign-shard representatives")
    selected: list[tuple[SrQualificationCase, ...]] = []
    ordinals: list[int] = []
    covered: set[int] = set()
    for ordinal, values in enumerate(campaign_shards, 1):
        shard = tuple(values)
        identities = {case.instance_id for case in shard}
        matches = identities & required
        if not matches:
            continue
        selected.append(shard)
        ordinals.append(ordinal)
        covered.update(matches)
    if covered != required:
        raise InputError("SR_A5_CANARY: representative is absent from campaign shards")
    return tuple(selected), tuple(ordinals)


@legacy_optimizer_keywords
def run_integer_qualification(
    *,
    endpoint: str,
    token: str,
    censuses: Sequence[Path],
    cache_dir: Path,
    output_dir: Path,
    phase: str,
    cache_read_policy: str = "reuse",
    range_optimizer_version: str | None = None,
    progress_callback: Callable[[Mapping[str, Any]], object] | None = None,
    link_address_bias: Mapping[str, int] | None = None,
    baseline_censuses: Sequence[Path] | None = None,
) -> dict[str, Any]:
    bindings = census_bindings_for(
        censuses, INTEGER_BINDINGS, link_address_bias=link_address_bias,
    )
    if phase not in {"canary", "campaign"}:
        raise InputError("SR_A5_RUN: phase must be canary or campaign")
    # The device runs the unchanged ARM32 instruction, so its result does not
    # depend on the range optimizer: cached results are read first and missing
    # ones fall back to the device ("reuse"). "fresh" would discard the cache.
    if range_optimizer_version is not None and cache_read_policy not in {"cache-only", "reuse"}:
        raise InputError("SR_B4_HOST_ONLY: range optimizer replay requires cached or reused evidence")
    selected = canonical_census_bindings(
        censuses, bindings, reason_prefix="SR_A5_RUN",
    )
    started = time.monotonic()
    _emit_integer_progress(
        progress_callback,
        stage=f"sr-a5-integer-{phase}",
        phase="planning",
        progress=0.0,
        uptime=0.0,
        eta=0.0,
        cache_hits=0,
        cache_misses=0,
    )
    plan = build_integer_qualification_plan(
        censuses, link_address_bias=link_address_bias, baseline_censuses=baseline_censuses,
    )
    campaign_shard_ordinals: tuple[int, ...] = ()
    if phase == "canary":
        representatives, strata = select_integer_canary(
            plan,
            require_all_strata=set(dict(selected)) == set(bundled_product_libraries()),
        )
        if range_optimizer_version is not None:
            shards, campaign_shard_ordinals = select_complete_campaign_shards(
                shard_integer_cases(plan.cases),
                tuple(case.instance_id for case in representatives),
            )
            cases = tuple(case for shard in shards for case in shard)
        else:
            cases = representatives
            shards = shard_integer_cases(cases)
    else:
        cases, strata = plan.cases, {}
        shards = shard_integer_cases(cases)
    # Validate the whole predeclared address cohort before spending time on
    # native builds or device jobs. A late library must not reveal an invalid
    # page only after every preceding shard has executed.
    for shard in shards:
        _integer_pages(shard)
    planned_vectors = sum(case.vector_count for case in cases)
    base_registry = integer_template_registry()
    range_optimizer = (
        qualification_summary(cases, base_registry, version=range_optimizer_version)
        if range_optimizer_version is not None else None
    )
    if range_optimizer is not None:
        range_optimizer["evidence_policy"] = cache_read_policy
    registry = (
        RangeOptimizerTemplateRegistry(base_registry, range_optimizer_version)
        if range_optimizer_version is not None else base_registry
    )
    output_dir.mkdir(parents=True, exist_ok=False)
    plan_record = {
        "schema": "sr_a5_integer_qualification_plan_v1",
        "phase": phase,
        "instances": len(cases),
        "vectors": planned_vectors,
        "exact_pc_denominator": sum(case.accepted_pc_count for case in cases),
        "shards": len(shards),
        "routed_a8_instances": plan.routed_a8_instances,
        "routed_a8_exact_pc": plan.routed_a8_exact_pc,
        "held_out_fallback_pc": plan.held_out_fallback_pc,
        "strata": strata,
        "libraries": [bindings[name].to_record() for name, _ in selected],
    }
    if range_optimizer is not None:
        plan_record["range_optimizer"] = range_optimizer
        if phase == "canary":
            plan_record["cache_identity_cohort"] = {
                "policy": "complete_campaign_shards_v1",
                "campaign_shard_ordinals": list(campaign_shard_ordinals),
                "representative_instances": sorted(strata.values()),
            }
    write_json(output_dir / "qualification-plan.json", plan_record)

    records: list[dict[str, Any]] = []
    mismatches: list[dict[str, Any]] = []
    status_counts: Counter[str] = Counter()
    cache_hits = cache_misses = 0
    oracle_seconds = host_seconds = 0.0
    clients: dict[str, SrOracleHttpClient] = {}
    stopped = False
    completed_vectors = 0
    completed_instances = 0
    _emit_integer_progress(
        progress_callback,
        stage=f"sr-a5-integer-{phase}",
        phase="execute",
        progress=0.0,
        uptime=time.monotonic() - started,
        eta=0.0,
        cache_hits=0,
        cache_misses=0,
    )
    try:
        with tempfile.TemporaryDirectory(prefix=f"sr-a5-{phase}-") as temporary:
            root = Path(temporary)
            vectors = NativeVectorGenerator(build_native_vector_generator(root / "libsr_vectors.so"))
            executor = NativeTargetExecutor(build_native_executor(root / "libsr_form_exec.so"))
            for shard_index, shard in enumerate(shards, 1):
                library = shard[0].template_instance.library
                client = clients.get(library)
                if client is None:
                    client = SrOracleHttpClient(
                        endpoint,
                        token,
                        cache_dir,
                        census_binding=bindings[library],
                        cache_read_policy=cache_read_policy,
                    )
                    clients[library] = client
                pages = _integer_pages(shard)
                assembled = _assemble_cases(shard, registry)
                execution = qualify_with_oracle_client(
                    client,
                    shard,
                    registry=registry,
                    vector_generator=vectors,
                    target_executor=executor,
                    pages=pages,
                    run_label=f"sr-a5-{phase}-s{shard_index:04d}",
                    assembled_templates=assembled,
                    host_pages=(),
                )
                cache_hits += execution.cache_hits
                cache_misses += execution.cache_misses
                oracle_seconds += execution.oracle_seconds
                host_seconds += execution.run.host_seconds
                mismatches.extend(execution.run.mismatches)
                for form in execution.run.ledger["forms"]:
                    records.extend(form["instances"])
                status_counts.update(execution.run.status_counts)
                completed_vectors += sum(case.vector_count for case in shard)
                completed_instances += len(shard)
                elapsed = time.monotonic() - started
                fraction = completed_vectors / planned_vectors if planned_vectors else 1.0
                eta = elapsed * (1.0 - fraction) / fraction if fraction > 0.0 else 0.0
                _emit_integer_progress(
                    progress_callback,
                    stage=f"sr-a5-integer-{phase}",
                    phase="execute",
                    progress=fraction * 100.0,
                    uptime=elapsed,
                    eta=eta,
                    items_completed=completed_instances,
                    items_total=len(cases),
                    cache_hits=cache_hits,
                    cache_misses=cache_misses,
                )
                if set(execution.run.status_counts) - {"qualified", "waived"}:
                    stopped = True
                    break
    except Exception:
        fraction = completed_vectors / planned_vectors if planned_vectors else 0.0
        _emit_integer_progress(
            progress_callback,
            stage=f"sr-a5-integer-{phase}",
            phase="stopped",
            progress=fraction * 100.0,
            uptime=time.monotonic() - started,
            eta=0.0,
            items_completed=completed_instances,
            items_total=len(cases),
            cache_hits=cache_hits,
            cache_misses=cache_misses,
        )
        raise
    executed_ids = {int(record["instance_id"]) for record in records}
    executed_cases = tuple(case for case in cases if case.instance_id in executed_ids)
    ledger = build_form_ledger(executed_cases, records)
    run = SrQualificationRun(
        ledger=ledger,
        mismatches=tuple(mismatches),
        status_counts=dict(sorted(status_counts.items())),
        host_seconds=host_seconds,
    )
    report = publish_qualification_run(
        output_dir,
        run,
        cache_hits=cache_hits,
        cache_misses=cache_misses,
        oracle_seconds=oracle_seconds,
        gate_name=f"sr-a5-integer-{phase}",
        precreated_output=True,
    )
    report["planned_instances"] = len(cases)
    report["planned_exact_pc"] = sum(case.accepted_pc_count for case in cases)
    report["executed_shards"] = len({
        case.template_instance.library + ":" + str(case.instance_id)
        for case in executed_cases
    }) and sum(1 for shard in shards if any(
        case.instance_id in executed_ids for case in shard
    ))
    report["planned_shards"] = len(shards)
    report["wall_seconds"] = time.monotonic() - started
    if range_optimizer is not None:
        report["range_optimizer"] = range_optimizer
    if stopped or len(executed_cases) != len(cases):
        report["decision"] = "STOP"
    write_json(output_dir / "qualification-summary.json", report)
    write_jsonl(output_dir / "mismatches.jsonl", mismatches)
    final_progress = (
        100.0
        if report["decision"] == "PASS"
        else (completed_vectors * 100.0 / planned_vectors if planned_vectors else 0.0)
    )
    _emit_integer_progress(
        progress_callback,
        stage=f"sr-a5-integer-{phase}",
        phase="complete" if report["decision"] == "PASS" else "stopped",
        progress=final_progress,
        uptime=time.monotonic() - started,
        eta=0.0,
        items_completed=completed_instances,
        items_total=len(cases),
        cache_hits=cache_hits,
        cache_misses=cache_misses,
    )
    return report


def _emit_integer_progress(
    callback: Callable[[Mapping[str, Any]], object] | None,
    **event: Any,
) -> None:
    """Keep optional remote reporting outside the qualification contract."""

    if callback is None:
        return
    try:
        callback({"cpus_active": 1, "cpus_total": 1, **event})
    except Exception:
        pass


def _assemble_cases(
    cases: Sequence[SrQualificationCase],
    registry: Any,
) -> Mapping[int, AssembledTemplate]:
    results = tuple(
        registry.emit(
            case.template_instance,
            TemplateContext.create(case.instance_id, guest_pc=case.guest_pc),
        )
        for case in cases
    )
    assembled: list[AssembledTemplate] = []
    for offset in range(0, len(results), 500):
        assembled.extend(assemble_template_group(results[offset:offset + 500]))
    return {
        case.instance_id: value
        for case, value in zip(cases, assembled, strict=True)
    }


def _case_pages(case: SrQualificationCase) -> set[int]:
    addresses = {
        case.guest_pc,
        case.guest_pc + len(case.template_instance.encoding),
    }
    if case.it_condition_code is not None:
        addresses.add(case.guest_pc - 2)
    return {address & ~0xFFF for address in addresses}


def _integer_pages(cases: Sequence[SrQualificationCase]) -> tuple[SrOraclePage, ...]:
    permissions = SR_ORACLE_PAGE_READ | SR_ORACLE_PAGE_WRITE | SR_ORACLE_PAGE_EXECUTE
    return tuple(
        SrOraclePage(address, bytes(4096), permissions)
        for address in sorted(set().union(*(_case_pages(case) for case in cases)))
    )


def _is_pc_destination(form: Mapping[str, Any]) -> bool:
    return any(
        isinstance(item, dict)
        and item.get("path") == "operand[0]"
        and item.get("role") == "pc"
        for item in form.get("pc_sp_roles", ())
    )


def _condition_code(condition: str | None) -> int | None:
    if condition is None:
        return None
    names = ("eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le")
    try:
        return names.index(condition)
    except ValueError as failure:
        raise InputError("SR_A5_PLAN: IT condition is invalid") from failure


def _form_text(case: SrQualificationCase) -> str:
    return json.dumps(case.form_key, sort_keys=True, separators=(",", ":"))


def _mnemonic(case: SrQualificationCase) -> str:
    return str(case.form_key.get("base_mnemonic", ""))


def _s_bit(case: SrQualificationCase) -> bool:
    return case.form_key.get("s_bit") is True


def _operands(case: SrQualificationCase) -> Sequence[Mapping[str, Any]]:
    values = case.form_key.get("operand_kind_signature", ())
    return tuple(item for item in values if isinstance(item, dict))


def _has_operand_kind(case: SrQualificationCase, kind: str) -> bool:
    return any(item.get("kind") == kind for item in _operands(case))


def _has_shift(case: SrQualificationCase, amount_kind: str) -> bool:
    return any(
        isinstance(item.get("shift"), dict)
        and item["shift"].get("amount_kind") == amount_kind
        for item in _operands(case)
    )


def _has_shift_kind(case: SrQualificationCase, kind: str) -> bool:
    return any(
        isinstance(item.get("shift"), dict) and item["shift"].get("kind") == kind
        for item in _operands(case)
    )


def _has_register_alias(case: SrQualificationCase) -> bool:
    aliases = [item.get("alias") for item in _operands(case) if "alias" in item]
    return len(aliases) != len(set(aliases))
