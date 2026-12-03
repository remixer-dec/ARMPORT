"""SR-A6 census planning and physical-device qualification."""

from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path
from typing import Any, Final

from capstone import arm_const
from elftools.elf.elffile import ELFFile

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
    SrOracleCensusBinding,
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
from .sr_target_exec import NativeTargetExecutor, SrMappedPage, build_native_executor
from .sr_product import bundled_product_libraries
from .sr_template_core import TemplateContext, TemplateInstance
from .sr_template_lint import lint_template_text
from .sr_templates_mem import (
    MEMORY_MNEMONICS,
    literal_guest_address,
    memory_template_registry,
)
from .sr_templates_int import _decode
from .sr_decode import Mem, UnsupportedEncoding, decode
from .sr_vectors import NativeVectorGenerator, build_native_vector_generator
from .sr_vectors import SrMemoryVectorProfile, encode_index_axis


MEMORY_BINDINGS: Final = {
    binding.library: binding
    for binding in (
        MBEXP_INTEGER_BINDING, FMODEX_INTEGER_BINDING, SUPPORT_INTEGER_BINDING,
        C4_FIXTURE_INTEGER_BINDING,
    )
}
INSTANCE_VECTORS: Final = 80
FORM_REPRESENTATIVE_VECTORS: Final = 4_096
CANARY_VECTORS: Final = 4_096
MAX_SHARD_VECTORS: Final = 150_000
MAX_SHARD_INSTANCES: Final = 2_048
MAX_SHARD_PAGES: Final = 16
DATA_PAGES: Final = (0x2800_1000, 0x2800_2000, 0x2800_3000)
MISALIGNED_MULTI_MNEMONICS: Final = frozenset({
    "ldrd", "strd", "ldm", "ldmda", "ldmdb", "ldmib",
    "stm", "stmda", "stmdb", "stmib", "push", "pop",
})


@dataclass(frozen=True, slots=True)
class MemoryQualificationPlan:
    cases: tuple[SrQualificationCase, ...]
    routed_a8_instances: int
    routed_a8_exact_pc: int
    hle_instances: int
    hle_exact_pc: int
    held_out_fallback_pc: int

    @property
    def exact_pc(self) -> int:
        return sum(case.accepted_pc_count for case in self.cases)


class _GuestImage:
    def __init__(self, path: Path, *, link_address_bias: int = 0):
        self.path = path.resolve()
        if not self.path.is_file():
            raise InputError(f"SR_A6_IMAGE: source ELF is missing: {self.path}")
        self._stream = self.path.open("rb")
        self._elf = ELFFile(self._stream)
        self._link_address_bias = link_address_bias
        self._segments = tuple(
            segment for segment in self._elf.iter_segments()
            if segment["p_type"] == "PT_LOAD"
        )

    def close(self) -> None:
        self._stream.close()

    def page(self, address: int) -> bytes:
        result = bytearray(4096)
        page_end = address + 4096
        for segment in self._segments:
            start = int(segment["p_vaddr"]) + self._link_address_bias
            file_end = start + int(segment["p_filesz"])
            overlap_start = max(address, start)
            overlap_end = min(page_end, file_end)
            if overlap_start >= overlap_end:
                continue
            file_offset = int(segment["p_offset"]) + overlap_start - start
            data = os.pread(
                self._stream.fileno(), overlap_end - overlap_start, file_offset,
            )
            if len(data) != overlap_end - overlap_start:
                raise InputError("SR_A6_IMAGE: truncated PT_LOAD contents")
            result[overlap_start - address:overlap_end - address] = data
        return bytes(result)


def build_memory_qualification_plan(censuses: Sequence[Path], *, baseline_censuses: Sequence[Path] | None = None, link_address_bias: Mapping[str, int] | None = None) -> MemoryQualificationPlan:
    bindings = census_bindings_for([*censuses, *(baseline_censuses or ())], MEMORY_BINDINGS, link_address_bias=link_address_bias)
    raw_cases: list[SrQualificationCase] = []
    routed_instances = routed_pc = hle_instances = hle_pc = fallback_pc = 0
    ordinal = 0
    registry = memory_template_registry()
    for expected_library, record in qualification_census_records(
        censuses, bindings, reason_prefix="SR_A6_PLAN", baseline_censuses=baseline_censuses,
    ):
        form = record.get("form_key")
        if not isinstance(form, dict):
            raise InputError("SR_A6_PLAN: census record has no form key")
        mnemonic = str(form.get("base_mnemonic", "")).lower()
        if mnemonic not in MEMORY_MNEMONICS:
            continue
        library = str(record.get("library", ""))
        if library != expected_library:
            raise InputError("SR_A6_PLAN: census mixes canonical libraries")
        ownership = record.get("ownership_pc_counts")
        pc_count = record.get("pc_count")
        if not isinstance(ownership, dict) or type(pc_count) is not int:
            raise InputError("SR_A6_PLAN: ownership is malformed")
        fallback = ownership.get("fallback_lookup_qualified", 0)
        if type(fallback) is not int or not 0 <= fallback <= pc_count:
            raise InputError("SR_A6_PLAN: fallback ownership is malformed")
        accepted = pc_count - fallback
        fallback_pc += fallback
        if _routes_a8(form):
            routed_instances += int(accepted > 0)
            routed_pc += accepted
            continue
        if accepted == 0:
            continue
        exemplars = record.get("exemplar_pcs")
        if not isinstance(exemplars, list) or not exemplars or type(exemplars[0]) is not int:
            raise InputError("SR_A6_PLAN: exemplar is malformed")
        ordinal += 1
        guest_pc = bindings[expected_library].guest_pc(exemplars[0])
        instance = TemplateInstance.from_census_record(record)
        context = TemplateContext.create(ordinal, guest_pc=guest_pc)
        emitted = registry.emit(instance, context)
        if emitted.trap_code is not None:
            raise InputError(
                f"SR_A6_PLAN: accepted {library} {instance.isa} {mnemonic} instance "
                f"at guest PC {guest_pc:#010x} emits trap {emitted.trap_code}"
            )
        issues = lint_template_text(emitted)
        if issues:
            raise InputError(f"SR_A6_PLAN: {issues[0].reason_code}")
        if mnemonic == "svc":
            hle_instances += 1
            hle_pc += accepted
            continue
        memory_profile = _memory_vector_profile(instance, context)
        if (
            mnemonic not in {"clrex", "dmb", "dsb", "isb", "mrc", "pld"}
            and literal_guest_address(instance, context) is None
            and memory_profile is None
        ):
            raise InputError("SR_A6_PLAN: memory instance has no deterministic vector profile")
        condition = _condition_code(instance.it_cond)
        raw_cases.append(SrQualificationCase(
            instance_id=ordinal,
            guest_pc=guest_pc,
            vector_seed=(0xA600_0000_0000_0000 + ordinal * 0x10001) & 0xFFFF_FFFF_FFFF_FFFF,
            vector_count=INSTANCE_VECTORS,
            template_instance=instance,
            form_key=dict(form),
            accepted_pc_count=accepted,
            fallback_pc_count=fallback,
            it_condition_code=condition,
            it_mask=8 if condition is not None else 0,
            memory_vector_profile=memory_profile,
            seed_device_exclusive_monitor=mnemonic.startswith("strex"),
        ))
    representative_forms: set[str] = set()
    cases: list[SrQualificationCase] = []
    for case in raw_cases:
        key = json.dumps(case.form_key, sort_keys=True, separators=(",", ":"))
        count = INSTANCE_VECTORS
        if key not in representative_forms:
            representative_forms.add(key)
            count = FORM_REPRESENTATIVE_VECTORS
        cases.append(replace(case, vector_count=count))
    return MemoryQualificationPlan(
        tuple(cases), routed_instances, routed_pc, hle_instances, hle_pc, fallback_pc
    )


def _canonical_memory_censuses(
    censuses: Sequence[Path],
) -> tuple[tuple[str, Path], ...]:
    """Bind census paths to libraries and remove CLI-order from plan identity."""
    bindings = census_bindings_for(censuses, MEMORY_BINDINGS)

    return canonical_census_bindings(
        censuses, bindings, reason_prefix="SR_A6_PLAN",
    )


def select_memory_canary(
    plan: MemoryQualificationPlan,
    *,
    require_all_strata: bool = True,
) -> tuple[tuple[SrQualificationCase, ...], Mapping[str, int]]:
    predicates: tuple[tuple[str, Callable[[SrQualificationCase], bool]], ...] = (
        ("word_load", lambda c: _mnemonic(c) == "ldr" and not _literal(c)),
        ("word_store", lambda c: _mnemonic(c) == "str"),
        ("byte", lambda c: _mnemonic(c) in {"ldrb", "ldrsb", "strb"}),
        ("halfword", lambda c: _mnemonic(c) in {"ldrh", "ldrsh", "strh"}),
        ("doubleword", lambda c: _mnemonic(c) in {"ldrd", "strd"}),
        ("literal", _literal),
        ("register_offset", lambda c: _memory_offset_kind(c) == "register"),
        ("shifted_offset", _shifted_memory_offset),
        ("writeback", lambda c: c.form_key.get("writeback") is True),
        ("load_multiple", lambda c: _mnemonic(c).startswith("ldm")),
        ("store_multiple", lambda c: _mnemonic(c).startswith("stm")),
        ("push", lambda c: _mnemonic(c) == "push"),
        ("pop", lambda c: _mnemonic(c) == "pop"),
        ("base_in_list", _base_in_list),
        ("exclusive_load", lambda c: _mnemonic(c).startswith("ldrex")),
        ("exclusive_store", lambda c: _mnemonic(c).startswith("strex")),
        ("barrier", lambda c: _mnemonic(c) in {"dmb", "dsb", "isb"}),
        ("predicated", lambda c: c.form_key.get("condition_class") == "COND"),
        ("thumb", lambda c: c.template_instance.isa != "A32"),
    )
    selected: dict[int, SrQualificationCase] = {}
    labels: dict[str, int] = {}
    for label, predicate in predicates:
        case = next((item for item in plan.cases if predicate(item)), None)
        if case is None:
            if require_all_strata:
                raise InputError(f"SR_A6_CANARY: required stratum is absent: {label}")
            continue
        selected[case.instance_id] = replace(case, vector_count=CANARY_VECTORS)
        labels[label] = case.instance_id
    return tuple(selected[key] for key in sorted(selected)), dict(sorted(labels.items()))


def shard_memory_cases(cases: Sequence[SrQualificationCase]) -> tuple[tuple[SrQualificationCase, ...], ...]:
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
def run_memory_qualification(
    *, endpoint: str, token: str, censuses: Sequence[Path], images: Mapping[str, Path],
    cache_dir: Path, output_dir: Path, phase: str, cache_read_policy: str = "reuse",
    range_optimizer_version: str | None = None,
    progress_callback: Callable[[Mapping[str, Any]], object] | None = None,
    workers: int | None = None,
    link_address_bias: Mapping[str, int] | None = None,
    baseline_censuses: Sequence[Path] | None = None,
) -> dict[str, Any]:
    bindings = census_bindings_for(censuses, MEMORY_BINDINGS, link_address_bias=link_address_bias)
    if phase not in {"canary", "campaign"}:
        raise InputError("SR_A6_RUN: phase must be canary or campaign")
    # The device runs the unchanged ARM32 instruction, so its result does not
    # depend on the range optimizer: cached results are read first and missing
    # ones fall back to the device ("reuse"). "fresh" would discard the cache.
    if range_optimizer_version is not None and cache_read_policy not in {"cache-only", "reuse"}:
        raise InputError("SR_B4_HOST_ONLY: range optimizer replay requires cached or reused evidence")
    selected = dict(_canonical_memory_censuses(censuses))
    if set(images) != set(selected):
        raise InputError("SR_A6_RUN: source images must match the admitted census cohort")
    run_namespace = output_dir.name
    if len(run_namespace) > 48 or re.fullmatch(r"[A-Za-z0-9._-]+", run_namespace) is None:
        raise InputError("SR_A6_RUN: output namespace is not a valid oracle run label")
    started = time.monotonic()
    _progress(progress_callback, stage=f"sr-a6-memory-{phase}", phase="planning", progress=0.0)
    plan = build_memory_qualification_plan(
        censuses, link_address_bias=link_address_bias, baseline_censuses=baseline_censuses,
    )
    campaign_shards = shard_memory_cases(plan.cases)
    campaign_shard_ordinals: tuple[int, ...] = ()
    if phase == "canary":
        representatives, strata = select_memory_canary(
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
            shards = shard_memory_cases(cases)
    else:
        cases, strata = plan.cases, {}
        shards = campaign_shards
    planned_vectors = sum(case.vector_count for case in cases)
    base_registry = memory_template_registry()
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
        "schema": "sr_a6_memory_qualification_plan_v1",
        "phase": phase, "instances": len(cases), "vectors": planned_vectors,
        "exact_pc_denominator": sum(case.accepted_pc_count for case in cases),
        "shards": len(shards), "routed_a8_instances": plan.routed_a8_instances,
        "routed_a8_exact_pc": plan.routed_a8_exact_pc,
        "hle_native_instances": plan.hle_instances, "hle_native_exact_pc": plan.hle_exact_pc,
        "held_out_fallback_pc": plan.held_out_fallback_pc, "strata": strata,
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
            raise InputError(
                "SR_A6_RUN: workers must be positive and not exceed oracle max_concurrency"
            )
        with tempfile.TemporaryDirectory(prefix=f"sr-a6-{phase}-") as temporary:
            root = Path(temporary)
            vectors = NativeVectorGenerator(build_native_vector_generator(root / "libsr_vectors.so"))
            executor = NativeTargetExecutor(build_native_executor(root / "libsr_form_exec.so"))
            host_lock = threading.Lock()

            def execute_shard(
                shard_index: int,
                shard: Sequence[SrQualificationCase],
            ) -> SrQualificationExecution:
                library = shard[0].template_instance.library
                pages = _memory_pages(shard, guest_images[library])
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
                    waivers={
                        case.instance_id: "misaligned_multi_register"
                        for case in shard
                        if _mnemonic(case) in MISALIGNED_MULTI_MNEMONICS
                    },
                    assembled_templates=assembled,
                    host_pages_for_case=lambda case, base=base_host_pages,
                    index=base_host_page_index: _patched_host_pages(case, base, index),
                    host_lock=host_lock,
                )

            pool = ThreadPoolExecutor(
                max_workers=worker_count, thread_name_prefix="sr-a6-oracle",
            )
            pending: dict[int, Future[SrQualificationExecution]] = {}
            next_shard = 0
            try:
                while next_shard < min(worker_count, len(shards)):
                    pending[next_shard] = pool.submit(
                        execute_shard, next_shard + 1, shards[next_shard],
                    )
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
                        progress_callback, stage=f"sr-a6-memory-{phase}", phase="execute",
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
                        pending[next_shard] = pool.submit(
                            execute_shard, next_shard + 1, shards[next_shard],
                        )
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
        oracle_seconds=oracle_seconds, gate_name=f"sr-a6-memory-{phase}", precreated_output=True,
    )
    report.update({
        "planned_instances": len(cases),
        "planned_exact_pc": sum(case.accepted_pc_count for case in cases),
        "planned_shards": len(shards),
        "executed_shards": sum(1 for shard in shards if any(c.instance_id in executed_ids for c in shard)),
        "hle_native_instances": plan.hle_instances,
        "hle_native_exact_pc": plan.hle_exact_pc,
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
        progress_callback, stage=f"sr-a6-memory-{phase}",
        phase="complete" if report["decision"] == "PASS" else "stopped",
        progress=100.0 if report["decision"] == "PASS" else completed_vectors * 100.0 / planned_vectors,
        items_completed=completed_instances, items_total=len(cases),
        cache_hits=cache_hits, cache_misses=cache_misses,
    )
    return report


def _memory_pages(cases: Sequence[SrQualificationCase], image: _GuestImage) -> tuple[SrOraclePage, ...]:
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


def _patched_host_pages(
    case: SrQualificationCase,
    pages: Sequence[SrMappedPage],
    page_index: Mapping[int, SrMappedPage] | None = None,
) -> tuple[SrMappedPage, ...]:
    source = (
        page_index
        if page_index is not None
        else {page.guest_address: page for page in pages}
    )
    patched: dict[int, bytearray] = {}

    def apply(address: int, value: bytes) -> None:
        page_address = address & ~0xFFF
        page = source.get(page_address)
        if page is None:
            raise InputError("SR_A6_PAGES: instruction patch crosses an unmapped page")
        target = patched.setdefault(page_address, bytearray(page.contents))
        offset = address - page_address
        if offset + len(value) > len(target):
            raise InputError("SR_A6_PAGES: instruction patch crosses an unmapped page")
        target[offset:offset + len(value)] = value

    apply(case.guest_pc, case.template_instance.encoding)
    if case.template_instance.isa == "A32":
        apply(case.guest_pc + 4, bytes.fromhex("f000f0e7"))
    else:
        apply(case.guest_pc + len(case.template_instance.encoding), bytes.fromhex("00de"))
        if case.it_condition_code is not None:
            it = 0xBF00 | (case.it_condition_code << 4) | case.it_mask
            apply(case.guest_pc - 2, it.to_bytes(2, "little"))
    return tuple(
        (
            SrMappedPage(
                page.guest_address,
                bytes(patched[page.guest_address]),
                page.readable,
                page.writable,
            )
            if page.guest_address in patched else page
        )
        for page in pages
    )


def _patch(pages: Mapping[int, bytearray], address: int, value: bytes) -> None:
    page_address = address & ~0xFFF
    page = pages.get(page_address)
    offset = address - page_address
    if page is None or offset + len(value) > len(page):
        raise InputError("SR_A6_PAGES: instruction patch crosses an unmapped page")
    page[offset:offset + len(value)] = value


@lru_cache(maxsize=len(DATA_PAGES))
def _data_page_contents(address: int) -> bytes:
    if address not in DATA_PAGES:
        raise InputError("SR_A6_PAGES: data-page address is outside the fixed pool")
    return bytes(
        (offset * 37 + (address >> 12)) & 0xFF for offset in range(4096)
    )


def _instruction_pages(case: SrQualificationCase) -> set[int]:
    addresses = {case.guest_pc, case.guest_pc + len(case.template_instance.encoding)}
    if case.it_condition_code is not None:
        addresses.add(case.guest_pc - 2)
    return {address & ~0xFFF for address in addresses}


def _case_pages(case: SrQualificationCase) -> set[int]:
    pages = _instruction_pages(case)
    literal = literal_guest_address(
        case.template_instance, TemplateContext.create(case.instance_id, guest_pc=case.guest_pc)
    )
    if literal is not None:
        pages.add(literal & ~0xFFF)
    return pages


def _routes_a8(form: Mapping[str, Any]) -> bool:
    mnemonic = str(form.get("base_mnemonic", "")).lower()
    paths = {
        str(item.get("path", ""))
        for item in form.get("pc_sp_roles", ())
        if isinstance(item, dict) and item.get("role") == "pc"
    }
    if mnemonic in {"ldr", "ldrb", "ldrh", "ldrsb", "ldrsh"}:
        return "operand[0]" in paths
    if mnemonic == "ldrd":
        return bool(paths & {"operand[0]", "operand[1]"})
    if mnemonic == "pop":
        return any(path.startswith("operand[") and "." not in path for path in paths)
    if mnemonic.startswith("ldm"):
        return any(path.startswith("operand[") and path != "operand[0]" and "." not in path for path in paths)
    return False


def _mnemonic(case: SrQualificationCase) -> str:
    return str(case.form_key.get("base_mnemonic", ""))


def _literal(case: SrQualificationCase) -> bool:
    return any(
        isinstance(item, dict) and item.get("role") == "pc" and str(item.get("path", "")).endswith(".base")
        for item in case.form_key.get("pc_sp_roles", ())
    )


def _memory_operand(case: SrQualificationCase) -> Mapping[str, Any]:
    return next(
        (item for item in case.form_key.get("operand_kind_signature", ()) if isinstance(item, dict) and item.get("kind") == "memory"),
        {},
    )


def _memory_vector_profile(
    instance: TemplateInstance,
    context: TemplateContext,
) -> SrMemoryVectorProfile | None:
    """Describe the registers the shared generator must keep in mapped memory."""

    decoded = _decode(instance, context)
    if decoded is None:
        return None
    instruction = decoded.instruction
    operands = list(instruction.operands)
    memory_index = next(
        (index for index, operand in enumerate(operands)
         if int(operand.type) == int(arm_const.ARM_OP_MEM)),
        None,
    )
    index_operand = None
    if memory_index is not None:
        memory = operands[memory_index]
        base_name = str(instruction.reg_name(memory.mem.base)).lower()
        base = _core_register_number(base_name)
        if base is None and base_name not in {"pc", "r15"}:
            return None
        if memory.mem.index:
            index_operand = memory
        elif memory_index + 1 < len(operands):
            trailing = operands[memory_index + 1]
            if int(trailing.type) == int(arm_const.ARM_OP_REG):
                index_operand = trailing
    elif decoded.mnemonic in {"push", "pop"}:
        base = 13
    elif decoded.mnemonic.startswith(("ldm", "stm")) and operands:
        first = operands[0]
        if int(first.type) != int(arm_const.ARM_OP_REG):
            return None
        base = _core_register_number(instruction.reg_name(first.reg))
        if base is None:
            return None
    else:
        return None

    index = None
    index_value = 0
    if index_operand is not None:
        register_id = index_operand.mem.index if int(index_operand.type) == int(arm_const.ARM_OP_MEM) else index_operand.reg
        index = _core_register_number(instruction.reg_name(register_id))
        if index is None:
            return None
        index_value = _safe_memory_index_value(index_operand)
    if base is None and index is None:
        return None
    alias = base is not None and index == base
    if alias:
        index_value = 0
    minimum_alignment = 4 if decoded.mnemonic in MISALIGNED_MULTI_MNEMONICS or decoded.mnemonic.startswith(("ldrex", "strex")) else 1
    if base is not None and index is not None and base < 13 and index < 13 and not alias:
        try:
            semantic = decode(instance.isa, instance.encoding, context.guest_pc, instance.it_cond)
            memory = next((operand for operand in semantic.operands if isinstance(operand, Mem)), None)
            if memory is not None and memory.base == base and memory.reg == index:
                axis = encode_index_axis(memory.shift_kind, memory.shift_amount,
                                         add=memory.add, pre_index=memory.index)
                return SrMemoryVectorProfile(base, index, axis, False, minimum_alignment, indexed_axis=True)
        except (UnsupportedEncoding, InputError):
            pass
    return SrMemoryVectorProfile(base, index, index_value, alias, minimum_alignment)


def _core_register_number(name: str) -> int | None:
    normalized = {
        "sb": "r9", "sl": "r10", "fp": "r11", "ip": "r12",
        "sp": "r13", "lr": "r14", "pc": "r15",
    }.get(str(name).lower(), str(name).lower())
    if not normalized.startswith("r") or not normalized[1:].isdigit():
        return None
    number = int(normalized[1:])
    return number if 0 <= number < 15 else None


def _safe_memory_index_value(operand: Any) -> int:
    shift_type = int(getattr(operand.shift, "type", 0))
    amount = int(getattr(operand.shift, "value", 0))
    if shift_type == 0:
        return 1
    if shift_type == int(getattr(arm_const, "ARM_SFT_LSL")):
        return 1 if 0 <= amount <= 10 else 0
    if shift_type in {
        int(getattr(arm_const, "ARM_SFT_LSR")),
        int(getattr(arm_const, "ARM_SFT_ASR")),
    }:
        return 1 << amount if 0 <= amount <= 15 else 0
    return 0


def _memory_offset_kind(case: SrQualificationCase) -> str:
    return str(_memory_operand(case).get("offset_kind", ""))


def _shifted_memory_offset(case: SrQualificationCase) -> bool:
    return isinstance(_memory_operand(case).get("index_shift"), dict)


def _base_in_list(case: SrQualificationCase) -> bool:
    if not _mnemonic(case).startswith(("ldm", "stm")):
        return False
    operands = [item for item in case.form_key.get("operand_kind_signature", ()) if isinstance(item, dict)]
    aliases = [item.get("alias") for item in operands if "alias" in item]
    return len(aliases) != len(set(aliases))


def _progress(callback: Callable[[Mapping[str, Any]], object] | None, **event: Any) -> None:
    if callback is None:
        return
    try:
        callback({"cpus_active": 1, "cpus_total": 1, **event})
    except Exception:
        pass
