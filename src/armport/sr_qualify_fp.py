"""SR-A7 VFP/NEON census planning and physical-device qualification."""

from __future__ import annotations

import json
import re
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final

from capstone import arm_const

from .errors import InputError
from .io import read_jsonl, write_json, write_jsonl
from .sr_device_oracle import (
    SR_ORACLE_PAGE_EXECUTE,
    SR_ORACLE_PAGE_READ,
    SR_ORACLE_PAGE_WRITE,
    SrOraclePage,
)
from .sr_range_optimizer import legacy_optimizer_keywords
from .sr_range_optimizer import RangeOptimizerTemplateRegistry, qualification_summary
from .sr_qualify import (
    SrOracleHttpClient,
    SrQualificationCase,
    SrQualificationExecution,
    SrQualificationRun,
    build_form_ledger,
    canonical_census_bindings,
    census_bindings_for,
    qualification_census_records,
    publish_qualification_run,
    qualify_with_oracle_client,
    require_same_oracle_worker_session,
)
from .sr_qualify_int import (
    FMODEX_INTEGER_BINDING,
    MBEXP_INTEGER_BINDING,
    C4_FIXTURE_INTEGER_BINDING,
    SUPPORT_INTEGER_BINDING,
    _assemble_cases,
    _condition_code,
    select_complete_campaign_shards,
)
from .sr_qualify_mem import (
    DATA_PAGES,
    MAX_SHARD_INSTANCES,
    MAX_SHARD_PAGES,
    MAX_SHARD_VECTORS,
    _GuestImage,
    _core_register_number,
    _data_page_contents,
    _instruction_pages,
    _patched_host_pages,
)
from .sr_target_exec import NativeTargetExecutor, SrMappedPage, build_native_executor
from .sr_memory_alignment import structure_memory_alignment
from .sr_product import bundled_product_libraries
from .sr_template_core import TemplateContext, TemplateInstance
from .sr_template_lint import lint_template_text
from .sr_templates_fp import (
    FP_MNEMONICS, _SCALAR_MEMORY, _scalar_memory_operands, fp_literal_guest_address,
    fp_template_registry,
)
from .sr_templates_int import _decode
from .sr_templates_neon import STRUCTURE_MEMORY
from .sr_vectors import NativeVectorGenerator, SrMemoryVectorProfile, build_native_vector_generator


FP_BINDINGS: Final = {
    binding.library: binding
    for binding in (
        MBEXP_INTEGER_BINDING, FMODEX_INTEGER_BINDING, SUPPORT_INTEGER_BINDING,
        C4_FIXTURE_INTEGER_BINDING,
    )
}
INSTANCE_VECTORS: Final = 80
FORM_REPRESENTATIVE_VECTORS: Final = 4_096
CANARY_VECTORS: Final = 4_096
FP_MEMORY_MNEMONICS: Final = frozenset({
    "vldr", "vstr", "vldmia", "vldmdb", "vstmia", "vstmdb", "vpush", "vpop",
}) | STRUCTURE_MEMORY


@dataclass(frozen=True, slots=True)
class FpQualificationPlan:
    cases: tuple[SrQualificationCase, ...]
    held_out_fallback_pc: int

    @property
    def exact_pc(self) -> int:
        return sum(case.accepted_pc_count for case in self.cases)


def build_fp_qualification_plan(censuses: Sequence[Path], *, baseline_censuses: Sequence[Path] | None = None, link_address_bias: Mapping[str, int] | None = None) -> FpQualificationPlan:
    """Predeclare every accepted A7 instance before any device execution."""
    bindings = census_bindings_for([*censuses, *(baseline_censuses or ())], FP_BINDINGS, link_address_bias=link_address_bias)

    raw_cases: list[SrQualificationCase] = []
    fallback_pc = 0
    ordinal = 0
    registry = fp_template_registry()
    for expected_library, record in qualification_census_records(
        censuses, bindings, reason_prefix="SR_A7_PLAN", baseline_censuses=baseline_censuses,
    ):
        form = record.get("form_key")
        if not isinstance(form, dict):
            raise InputError("SR_A7_PLAN: census record has no form key")
        mnemonic = str(form.get("base_mnemonic", "")).lower()
        if mnemonic not in FP_MNEMONICS:
            continue
        library = str(record.get("library", ""))
        if library != expected_library:
            raise InputError("SR_A7_PLAN: census mixes admitted libraries")
        ownership = record.get("ownership_pc_counts")
        pc_count = record.get("pc_count")
        if not isinstance(ownership, dict) or type(pc_count) is not int:
            raise InputError("SR_A7_PLAN: ownership is malformed")
        fallback = ownership.get("fallback_lookup_qualified", 0)
        if type(fallback) is not int or not 0 <= fallback <= pc_count:
            raise InputError("SR_A7_PLAN: fallback ownership is malformed")
        accepted = pc_count - fallback
        fallback_pc += fallback
        if accepted == 0:
            continue
        exemplars = record.get("exemplar_pcs")
        if not isinstance(exemplars, list) or not exemplars or type(exemplars[0]) is not int:
            raise InputError("SR_A7_PLAN: exemplar is malformed")
        ordinal += 1
        guest_pc = bindings[expected_library].guest_pc(exemplars[0])
        instance = TemplateInstance.from_census_record(record)
        context = TemplateContext.create(ordinal, guest_pc=guest_pc)
        emitted = registry.emit(instance, context)
        if emitted.trap_code is not None:
            raise InputError("SR_A7_PLAN: accepted FP instance emits a trap")
        issues = lint_template_text(emitted)
        if issues:
            raise InputError(f"SR_A7_PLAN: {issues[0].reason_code}")
        profile = _fp_memory_vector_profile(instance, context)
        if (
            mnemonic in FP_MEMORY_MNEMONICS
            and fp_literal_guest_address(instance, context) is None
            and profile is None
        ):
            raise InputError("SR_A7_PLAN: FP memory instance has no deterministic vector profile")
        condition = _condition_code(instance.it_cond)
        raw_cases.append(SrQualificationCase(
            instance_id=ordinal,
            guest_pc=guest_pc,
            vector_seed=(0xA700_0000_0000_0000 + ordinal * 0x10001) & 0xFFFF_FFFF_FFFF_FFFF,
            vector_count=INSTANCE_VECTORS,
            template_instance=instance,
            form_key=dict(form),
            accepted_pc_count=accepted,
            fallback_pc_count=fallback,
            it_condition_code=condition,
            it_mask=8 if condition is not None else 0,
            memory_vector_profile=profile,
        ))
    representative_forms: set[str] = set()
    cases: list[SrQualificationCase] = []
    for case in raw_cases:
        key = json.dumps(case.form_key, sort_keys=True, separators=(",", ":"))
        vectors = INSTANCE_VECTORS
        if key not in representative_forms:
            representative_forms.add(key)
            vectors = FORM_REPRESENTATIVE_VECTORS
        cases.append(replace(case, vector_count=vectors))
    return FpQualificationPlan(tuple(cases), fallback_pc)


def select_fp_canary(
    plan: FpQualificationPlan,
    *,
    require_all_strata: bool = True,
) -> tuple[tuple[SrQualificationCase, ...], Mapping[str, int]]:
    """Select representatives for every present A7 failure and execution shape."""

    predicates: tuple[tuple[str, Callable[[SrQualificationCase], bool]], ...] = (
        ("scalar_f32_binary", lambda c: _mnemonic(c) in {"vadd", "vsub", "vmul", "vdiv"} and _fp_types(c) == ("f32",) and _register_class(c, 0) == "s"),
        ("scalar_f64", lambda c: _mnemonic(c) in {"vadd", "vsub", "vmul", "vdiv", "vabs", "vneg", "vsqrt"} and _fp_types(c) == ("f64",)),
        ("scalar_unary", lambda c: _mnemonic(c) in {"vabs", "vneg", "vsqrt"}),
        ("nonfused_accumulate", lambda c: _mnemonic(c) in {"vmla", "vmls", "vnmla", "vnmls"} and _register_class(c, 0) == "s"),
        ("compare_register", lambda c: _mnemonic(c) in {"vcmp", "vcmpe"} and _operand_kind(c, 1) == "register"),
        ("compare_zero", lambda c: _mnemonic(c) in {"vcmp", "vcmpe"} and _operand_kind(c, 1) == "immediate"),
        ("float_to_integer", lambda c: _mnemonic(c) in {"vcvt", "vcvtr"} and _conversion_direction(c) == "float_to_integer"),
        ("integer_to_float", lambda c: _mnemonic(c) in {"vcvt", "vcvtr"} and _conversion_direction(c) == "integer_to_float"),
        ("precision_convert", lambda c: _mnemonic(c) == "vcvt" and set(_fp_types(c)) == {"f32", "f64"}),
        ("core_to_scalar", lambda c: _mnemonic(c) == "vmov" and _register_class(c, 0) == "s" and _register_class(c, 1) == "core"),
        ("scalar_to_core", lambda c: _mnemonic(c) == "vmov" and _register_class(c, 0) == "core" and _register_class(c, 1) == "s"),
        ("core_pair_double", lambda c: _mnemonic(c) == "vmov" and len(_operands(c)) == 3),
        ("fp_immediate", lambda c: _mnemonic(c) == "vmov" and _operand_kind(c, 1) == "immediate"),
        ("fpscr_transfer", lambda c: _mnemonic(c) in {"vmrs", "vmsr"}),
        ("neon_fp_vector", lambda c: _mnemonic(c) in {"vadd", "vsub", "vmul", "vmla"} and _register_class(c, 0) == "q" and _fp_types(c) == ("f32",)),
        ("neon_lane", lambda c: _has_lane_operand(c)),
        ("neon_integer", lambda c: _mnemonic(c) in {"vand", "vbic", "vceq", "vclt", "vext", "vmovl", "vmovn", "vmvn", "vorr", "vrev64", "vshr"}),
        ("scalar_memory_load", lambda c: _mnemonic(c) == "vldr" and not _literal(c)),
        ("scalar_memory_store", lambda c: _mnemonic(c) == "vstr"),
        ("literal_memory", _literal),
        ("multi_memory_load", lambda c: _mnemonic(c) in {"vldmia", "vldmdb", "vpop"}),
        ("multi_memory_store", lambda c: _mnemonic(c) in {"vstmia", "vstmdb", "vpush"}),
        ("structure_load", lambda c: _mnemonic(c) in STRUCTURE_MEMORY and _mnemonic(c).startswith("vld")),
        ("structure_store", lambda c: _mnemonic(c) in STRUCTURE_MEMORY and _mnemonic(c).startswith("vst")),
        ("aligned_structure", lambda c: _mnemonic(c) in STRUCTURE_MEMORY and _structure_alignment(c) > 1),
        ("writeback", lambda c: c.form_key.get("writeback") is True),
        ("predicated", lambda c: c.form_key.get("condition_class") == "COND"),
    )
    selected: dict[int, SrQualificationCase] = {}
    labels: dict[str, int] = {}
    for label, predicate in predicates:
        case = next((item for item in plan.cases if predicate(item)), None)
        if case is None:
            if require_all_strata:
                raise InputError(f"SR_A7_CANARY: required stratum is absent: {label}")
            continue
        selected[case.instance_id] = replace(case, vector_count=CANARY_VECTORS)
        labels[label] = case.instance_id
    return tuple(selected[key] for key in sorted(selected)), dict(sorted(labels.items()))


def shard_fp_cases(cases: Sequence[SrQualificationCase]) -> tuple[tuple[SrQualificationCase, ...], ...]:
    shards: list[tuple[SrQualificationCase, ...]] = []
    current: list[SrQualificationCase] = []
    vectors = 0
    library: str | None = None
    base_pages = set(DATA_PAGES)
    pages: set[int] = set(base_pages)
    pages_by_id = {case.instance_id: _case_pages(case) for case in cases}
    ordered = sorted(
        cases,
        key=lambda c: (
            c.template_instance.library, min(pages_by_id[c.instance_id]), c.instance_id,
        ),
    )
    for case in ordered:
        case_pages = pages_by_id[case.instance_id]
        if current and (
            case.template_instance.library != library
            or len(current) >= MAX_SHARD_INSTANCES
            or vectors + case.vector_count > MAX_SHARD_VECTORS
            or len(pages | case_pages) > MAX_SHARD_PAGES
        ):
            shards.append(tuple(current))
            current, vectors, pages = [], 0, set(base_pages)
        library = case.template_instance.library
        current.append(case)
        vectors += case.vector_count
        pages.update(case_pages)
    if current:
        shards.append(tuple(current))
    return tuple(shards)


@legacy_optimizer_keywords
def run_fp_qualification(
    *, endpoint: str, token: str, censuses: Sequence[Path], images: Mapping[str, Path],
    cache_dir: Path, output_dir: Path, phase: str, cache_read_policy: str = "reuse",
    range_optimizer_version: str | None = None,
    progress_callback: Callable[[Mapping[str, Any]], object] | None = None,
    workers: int | None = None,
    link_address_bias: Mapping[str, int] | None = None,
    baseline_censuses: Sequence[Path] | None = None,
) -> dict[str, Any]:
    bindings = census_bindings_for(censuses, FP_BINDINGS, link_address_bias=link_address_bias)
    if phase not in {"canary", "campaign"}:
        raise InputError("SR_A7_RUN: phase must be canary or campaign")
    # The device runs the unchanged ARM32 instruction, so its result does not
    # depend on the range optimizer: cached results are read first and missing
    # ones fall back to the device ("reuse"). "fresh" would discard the cache.
    if range_optimizer_version is not None and cache_read_policy not in {"cache-only", "reuse"}:
        raise InputError("SR_B4_HOST_ONLY: range optimizer replay requires cached or reused evidence")
    selected = dict(canonical_census_bindings(
        censuses, bindings, reason_prefix="SR_A7_RUN",
    ))
    if set(images) != set(selected):
        raise InputError("SR_A7_RUN: source images must match the admitted census cohort")
    run_namespace = output_dir.name
    if len(run_namespace) > 48 or re.fullmatch(r"[A-Za-z0-9._-]+", run_namespace) is None:
        raise InputError("SR_A7_RUN: output namespace is not a valid oracle run label")
    started = time.monotonic()
    _progress(progress_callback, stage=f"sr-a7-fp-{phase}", phase="planning", progress=0.0)
    plan = build_fp_qualification_plan(
        censuses, link_address_bias=link_address_bias, baseline_censuses=baseline_censuses,
    )
    campaign_shards = shard_fp_cases(plan.cases)
    campaign_shard_ordinals: tuple[int, ...] = ()
    if phase == "canary":
        representatives, strata = select_fp_canary(
            plan,
            require_all_strata=set(selected) == set(bundled_product_libraries()),
        )
        if range_optimizer_version is not None:
            shards, campaign_shard_ordinals = select_complete_campaign_shards(
                campaign_shards,
                tuple(case.instance_id for case in representatives),
            )
            cases = tuple(case for shard in shards for case in shard)
        else:
            cases = representatives
            shards = shard_fp_cases(cases)
    else:
        cases, strata = plan.cases, {}
        shards = campaign_shards
    planned_vectors = sum(case.vector_count for case in cases)
    base_registry = fp_template_registry()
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
        "schema": "sr_a7_fp_qualification_plan_v1",
        "phase": phase,
        "instances": len(cases),
        "vectors": planned_vectors,
        "exact_pc_denominator": sum(case.accepted_pc_count for case in cases),
        "shards": len(shards),
        "held_out_fallback_pc": plan.held_out_fallback_pc,
        "strata": strata,
        "libraries": [bindings[name].to_record() for name in sorted(selected)],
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

    # A census cohort may contain no FP/NEON instances (the SR-C1 support
    # image is one such cohort). Publish the statically proved empty family
    # as a zero-denominator campaign without contacting the device.
    if not cases:
        run = SrQualificationRun(
            ledger=build_form_ledger((), ()),
            mismatches=(),
            status_counts={},
            host_seconds=0.0,
        )
        report = publish_qualification_run(
            output_dir,
            run,
            cache_hits=0,
            cache_misses=0,
            oracle_seconds=0.0,
            gate_name=f"sr-a7-fp-{phase}",
            precreated_output=True,
        )
        report.update({
            "planned_instances": 0,
            "planned_exact_pc": 0,
            "planned_shards": 0,
            "executed_shards": 0,
            "held_out_fallback_pc": plan.held_out_fallback_pc,
            "workers": 0,
            "wall_seconds": time.monotonic() - started,
            "empty_family": True,
        })
        if range_optimizer is not None:
            report["range_optimizer"] = range_optimizer
        write_json(output_dir / "qualification-summary.json", report)
        _progress(
            progress_callback,
            stage=f"sr-a7-fp-{phase}",
            phase="complete",
            progress=100.0,
            items_completed=0,
            items_total=0,
            cache_hits=0,
            cache_misses=0,
            cpus_active=0,
            cpus_total=1,
        )
        return report

    guest_images = {
        name: _GuestImage(
            path, link_address_bias=bindings[name].link_address_bias,
        )
        for name, path in images.items()
    }
    records: list[dict[str, Any]] = []
    mismatches: list[dict[str, Any]] = []
    status_counts: Counter[str] = Counter()
    cache_hits = cache_misses = 0
    oracle_seconds = host_seconds = 0.0
    clients: dict[str, SrOracleHttpClient] = {}
    worker_count = 1
    completed_vectors = completed_instances = 0
    stopped = False
    try:
        clients = {
            library: SrOracleHttpClient(
                endpoint, token, cache_dir, census_binding=bindings[library],
                cache_read_policy=cache_read_policy,
            )
            for library in sorted({case.template_instance.library for case in cases})
        }
        require_same_oracle_worker_session(tuple(clients.values()))
        advertised_workers = min(client.max_concurrency for client in clients.values())
        worker_count = advertised_workers if workers is None else workers
        if type(worker_count) is not int or not 1 <= worker_count <= advertised_workers:
            raise InputError("SR_A7_RUN: workers must be positive and not exceed oracle max_concurrency")
        with tempfile.TemporaryDirectory(prefix=f"sr-a7-{phase}-") as temporary:
            root = Path(temporary)
            vectors = NativeVectorGenerator(build_native_vector_generator(root / "libsr_vectors.so"))
            executor = NativeTargetExecutor(build_native_executor(root / "libsr_form_exec.so"))
            host_lock = threading.Lock()

            def execute_shard(
                shard_index: int,
                shard: Sequence[SrQualificationCase],
            ) -> SrQualificationExecution:
                library = shard[0].template_instance.library
                pages = _fp_pages(shard, guest_images[library])
                base_host_pages = tuple(
                    SrMappedPage(
                        page.guest_address, page.contents,
                        readable=bool(page.permissions & SR_ORACLE_PAGE_READ),
                        writable=bool(page.permissions & SR_ORACLE_PAGE_WRITE),
                    ) for page in pages
                )
                base_host_page_index = {
                    page.guest_address: page for page in base_host_pages
                }
                assembled = _assemble_cases(shard, registry)
                return qualify_with_oracle_client(
                    clients[library], shard, registry=registry, vector_generator=vectors,
                    target_executor=executor, pages=pages,
                    run_label=f"{run_namespace}-s{shard_index:04d}",
                    assembled_templates=assembled,
                    host_pages_for_case=lambda case, base=base_host_pages,
                    index=base_host_page_index: _patched_host_pages(case, base, index),
                    host_lock=host_lock,
                )

            pool = ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix="sr-a7-oracle")
            pending: dict[int, Future[SrQualificationExecution]] = {}
            next_shard = 0
            try:
                while next_shard < min(worker_count, len(shards)):
                    pending[next_shard] = pool.submit(execute_shard, next_shard + 1, shards[next_shard])
                    next_shard += 1
                while pending:
                    shard_offset = min(pending)
                    shard = shards[shard_offset]
                    execution = pending.pop(shard_offset).result()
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
                    _progress(
                        progress_callback, stage=f"sr-a7-fp-{phase}", phase="execute",
                        progress=fraction * 100.0, uptime=elapsed,
                        eta=elapsed * (1.0 - fraction) / fraction if fraction else 0.0,
                        items_completed=completed_instances, items_total=len(cases),
                        cache_hits=cache_hits, cache_misses=cache_misses,
                        cpus_active=worker_count, cpus_total=worker_count,
                    )
                    if set(execution.run.status_counts) - {"qualified", "waived"}:
                        stopped = True
                        break
                    if next_shard < len(shards):
                        pending[next_shard] = pool.submit(execute_shard, next_shard + 1, shards[next_shard])
                        next_shard += 1
            finally:
                for future in pending.values():
                    future.cancel()
                pool.shutdown(wait=True, cancel_futures=True)
    finally:
        for image in guest_images.values():
            image.close()

    executed_ids = {int(record["instance_id"]) for record in records}
    executed_cases = tuple(case for case in cases if case.instance_id in executed_ids)
    run = SrQualificationRun(
        ledger=build_form_ledger(executed_cases, records),
        mismatches=tuple(mismatches), status_counts=dict(sorted(status_counts.items())),
        host_seconds=host_seconds,
    )
    report = publish_qualification_run(
        output_dir, run, cache_hits=cache_hits, cache_misses=cache_misses,
        oracle_seconds=oracle_seconds, gate_name=f"sr-a7-fp-{phase}", precreated_output=True,
    )
    report.update({
        "planned_instances": len(cases),
        "planned_exact_pc": sum(case.accepted_pc_count for case in cases),
        "planned_shards": len(shards),
        "executed_shards": sum(1 for shard in shards if any(case.instance_id in executed_ids for case in shard)),
        "held_out_fallback_pc": plan.held_out_fallback_pc,
        "workers": worker_count,
        "wall_seconds": time.monotonic() - started,
    })
    if range_optimizer is not None:
        report["range_optimizer"] = range_optimizer
    if stopped or len(executed_cases) != len(cases):
        report["decision"] = "STOP"
    write_json(output_dir / "qualification-summary.json", report)
    write_jsonl(output_dir / "mismatches.jsonl", mismatches)
    _progress(
        progress_callback, stage=f"sr-a7-fp-{phase}",
        phase="complete" if report["decision"] == "PASS" else "stopped",
        progress=100.0 if report["decision"] == "PASS" else completed_vectors * 100.0 / planned_vectors,
        items_completed=completed_instances, items_total=len(cases),
        cache_hits=cache_hits, cache_misses=cache_misses,
    )
    return report


def _fp_pages(cases: Sequence[SrQualificationCase], image: _GuestImage) -> tuple[SrOraclePage, ...]:
    code_pages = {address for case in cases for address in _instruction_pages(case)}
    all_pages = set(DATA_PAGES)
    for case in cases:
        all_pages.update(_case_pages(case))
    pages = []
    for address in sorted(all_pages):
        if address in DATA_PAGES:
            contents = _data_page_contents(address)
            permissions = SR_ORACLE_PAGE_READ | SR_ORACLE_PAGE_WRITE
        else:
            contents = image.page(address)
            permissions = SR_ORACLE_PAGE_READ | SR_ORACLE_PAGE_WRITE
            if address in code_pages:
                permissions |= SR_ORACLE_PAGE_EXECUTE
        pages.append(SrOraclePage(address, contents, permissions))
    return tuple(pages)


def _case_pages(case: SrQualificationCase) -> set[int]:
    pages = _instruction_pages(case)
    literal = fp_literal_guest_address(
        case.template_instance,
        TemplateContext.create(case.instance_id, guest_pc=case.guest_pc),
    )
    if literal is not None:
        pages.add(literal & ~0xFFF)
    return pages


def _fp_memory_vector_profile(
    instance: TemplateInstance,
    context: TemplateContext,
) -> SrMemoryVectorProfile | None:
    family = str(instance.form_key.get("base_mnemonic", "")).lower()
    if family in _SCALAR_MEMORY:
        operands = _scalar_memory_operands(instance, context, family)
        if operands is None:
            return None
        _, memory, _ = operands
        if memory.base == 15:
            return None  # _case_pages maps the literal at its source address.
        return SrMemoryVectorProfile(memory.base, minimum_alignment=4)
    decoded = _decode(instance, context)
    if decoded is None or decoded.mnemonic not in FP_MEMORY_MNEMONICS:
        return None
    instruction = decoded.instruction
    operands = list(instruction.operands)
    memory = next((item for item in operands if int(item.type) == int(arm_const.ARM_OP_MEM)), None)
    if memory is not None:
        base_name = str(instruction.reg_name(memory.mem.base)).lower()
        base = _core_register_number(base_name)
        if base is None:
            return None
    elif decoded.mnemonic in {"vpush", "vpop"}:
        base = 13
    elif decoded.mnemonic.startswith(("vldm", "vstm")) and operands and _is_register(operands[0]):
        base = _core_register_number(instruction.reg_name(operands[0].reg))
        if base is None:
            return None
    else:
        return None
    alignment = 1
    if decoded.mnemonic.startswith(("vldm", "vstm")) or decoded.mnemonic in {"vpush", "vpop"}:
        alignment = 4
    elif memory is not None:
        # The vector protocol carries alignments up to 16 bytes.
        alignment = min(16, structure_memory_alignment(
            instance.encoding, instance.isa, decoded.mnemonic))
    return SrMemoryVectorProfile(base, minimum_alignment=alignment)


def _mnemonic(case: SrQualificationCase) -> str:
    return str(case.form_key.get("base_mnemonic", "")).lower()


def _operands(case: SrQualificationCase) -> tuple[Mapping[str, Any], ...]:
    values = case.form_key.get("operand_kind_signature", ())
    return tuple(item for item in values if isinstance(item, Mapping))


def _operand_kind(case: SrQualificationCase, index: int) -> str:
    operands = _operands(case)
    return str(operands[index].get("kind", "")) if index < len(operands) else ""


def _register_class(case: SrQualificationCase, index: int) -> str:
    operands = _operands(case)
    if index >= len(operands) or operands[index].get("kind") != "register":
        return ""
    return str(operands[index].get("class", ""))


def _fp_types(case: SrQualificationCase) -> tuple[str, ...]:
    value = case.form_key.get("fp_datatype")
    return tuple(str(item) for item in value) if isinstance(value, list) else ()


def _conversion_direction(case: SrQualificationCase) -> str:
    shape = case.form_key.get("width_signedness")
    datatypes = shape.get("datatype_shape", ()) if isinstance(shape, Mapping) else ()
    kinds = tuple(str(item.get("kind", "")) for item in datatypes if isinstance(item, Mapping))
    if len(kinds) != 2:
        return ""
    if kinds[0] in {"signed", "unsigned", "integer"} and kinds[1] == "float":
        return "float_to_integer"
    if kinds[0] == "float" and kinds[1] in {"signed", "unsigned", "integer"}:
        return "integer_to_float"
    return ""


def _has_lane_operand(case: SrQualificationCase) -> bool:
    return any(
        item.get("kind") == "register" and (
            "lane" in item or item.get("role") == "lane"
        )
        for item in _operands(case)
    ) or _mnemonic(case) in {"vdup"}


def _literal(case: SrQualificationCase) -> bool:
    return any(
        isinstance(item, Mapping)
        and item.get("role") == "pc"
        and str(item.get("path", "")).endswith(".base")
        for item in case.form_key.get("pc_sp_roles", ())
    )


def _structure_alignment(case: SrQualificationCase) -> int:
    profile = case.memory_vector_profile
    return profile.minimum_alignment if profile is not None else 1


def _is_register(operand: Any) -> bool:
    return int(operand.type) == int(arm_const.ARM_OP_REG)


def _progress(callback: Callable[[Mapping[str, Any]], object] | None, **event: Any) -> None:
    if callback is None:
        return
    try:
        callback({"cpus_active": 1, "cpus_total": 1, **event})
    except Exception:
        pass
