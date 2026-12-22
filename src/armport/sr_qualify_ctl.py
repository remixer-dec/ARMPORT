"""SR-A8 control-transfer census planning and physical-device qualification.

Every accepted census instance whose exact bytes write the PC (``sr_decode``
control record) is qualified here, together with the few non-control
families no earlier card owns (``RESIDUAL_MNEMONICS``).  Control landings:

* **static targets** (``b``/``bl``/``blx`` immediate): one device landing at
  the decoded target, owned by that instance, in the mapped image page;
* **register targets** (``bx``/``blx`` register, ALU writes to ``pc``): a
  control vector profile puts the target on one of 16 shared dual-ISA landing
  slots (or, for ``add pc, pc, rI, lsl #2`` tables, on per-instance landings
  after the instruction);
* **loaded targets** (``pop``/``ldm``/``ldr`` with ``pc``): the memory vector
  profile keeps the base in the data pages, and every data word is a landing
  slot value, so any load returns a landing.

Landing slots are 4-aligned, with bit 0 selecting Thumb, so no vector reaches
the UNPREDICTABLE ``bits[1:0] == 0b10`` interworking case.  The device reports
the landed address plus the CPSR T bit; the host reports the interworking
value it computed.  Both sides therefore compare the ISA as well as the
address.
"""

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
from functools import lru_cache
from pathlib import Path
from typing import Any, Final

from .errors import InputError
from .io import read_jsonl, write_json, write_jsonl
from .sr_decode import Mem, Reg, RegList, Shifted, UnsupportedEncoding
from .sr_decode_types import VRegList
from .sr_device_oracle import (
    SR_LANDING_ISA_DUAL,
    SR_ORACLE_PAGE_EXECUTE,
    SR_ORACLE_PAGE_READ,
    SR_ORACLE_PAGE_WRITE,
    SR_VECTOR_ISA_T16,
    SrOracleLanding,
    SrOraclePage,
)
from .sr_qualify import (
    SrOracleHttpClient,
    SrQualificationCase,
    SrQualificationExecution,
    SrQualificationRun,
    build_form_ledger,
    canonical_census_bindings,
    SrOracleCensusBinding,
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
    _condition_code,
)
from .sr_qualify_mem import _GuestImage
from .sr_target_exec import (
    AssembledTemplate,
    NativeTargetExecutor,
    SrLandingPad,
    SrMappedPage,
    assemble_template_group,
    build_native_executor,
)
from .sr_product import bundled_product_libraries
from .sr_template_core import TemplateContext, TemplateInstance
from .sr_template_lint import lint_template_text
from .sr_templates_ctl import (
    RESIDUAL_MNEMONICS,
    ControlTemplate,
    ControlUnsupported,
    control_harness_registry,
    control_template,
    decode_instance,
    harness_binding,
)
from .sr_vectors import (
    SR_CONTROL_INDEX_VALUES,
    SR_CONTROL_LANDING_BASE,
    SR_CONTROL_LANDING_SLOTS,
    NativeVectorGenerator,
    SrControlVectorProfile,
    SrMemoryVectorProfile,
    build_native_vector_generator,
    control_landing_slots,
    encode_index_axis,
)


CONTROL_BINDINGS: Final = {
    binding.library: binding
    for binding in (
        MBEXP_INTEGER_BINDING, FMODEX_INTEGER_BINDING, SUPPORT_INTEGER_BINDING,
        C4_FIXTURE_INTEGER_BINDING,
    )
}
INSTANCE_VECTORS: Final = 80
FORM_REPRESENTATIVE_VECTORS: Final = 4_096
CANARY_VECTORS: Final = 4_096
# Control qualification executes both the source instruction and its landing
# contract, so a nominal vector can account for as many as two device runs.
# Keep the worst-case device work comfortably below the worker's frozen
# 300-second wall-time ceiling.  At the former 150,000-vector limit, observed
# full-campaign shards reached 300,000 device runs and 290 seconds.
MAX_SHARD_VECTORS: Final = 90_000
MAX_SHARD_INSTANCES: Final = 2_048
MAX_SHARD_PAGES: Final = 96
MAX_SHARD_LANDINGS: Final = 4_000
DATA_PAGES: Final = (0x2800_1000, 0x2800_2000, 0x2800_3000)
LANDING_PAGE: Final = SR_CONTROL_LANDING_BASE
DUAL_UDF: Final = bytes.fromhex("f0def0e7")  # 0xe7f0def0 little-endian
ARM_UDF: Final = bytes.fromhex("f000f0e7")
THUMB_UDF: Final = bytes.fromhex("00de")
CONTROL_OUTCOME: Final = 4
_LOW_RANGE: Final = (0x0001_0000, 0x0100_0000)
_IMAGE_RANGE: Final = (0x1000_0000, 0x2C00_0000)


@dataclass(frozen=True, slots=True)
class ControlQualificationPlan:
    cases: tuple[SrQualificationCase, ...]
    shapes: Mapping[int, str]
    extra_pages: Mapping[int, frozenset[int]]
    trap_instances: tuple[Mapping[str, Any], ...]
    unsupported_fallback_only: int
    held_out_fallback_pc: int
    routed_families: Mapping[str, int]
    # Unconditional branch-to-self: no observable exit, so never executed;
    # A9 records them as waived (static_self_loop), counted separately.
    static_instances: tuple[Mapping[str, Any], ...] = ()

    @property
    def exact_pc(self) -> int:
        return sum(case.accepted_pc_count for case in self.cases)


def build_control_qualification_plan(censuses: Sequence[Path], *, baseline_censuses: Sequence[Path] | None = None, link_address_bias: Mapping[str, int] | None = None) -> ControlQualificationPlan:
    """Predeclare every accepted control and residual census instance."""
    bindings = census_bindings_for([*censuses, *(baseline_censuses or ())], CONTROL_BINDINGS, link_address_bias=link_address_bias)

    registry = control_harness_registry()
    cases: list[SrQualificationCase] = []
    shapes: dict[int, str] = {}
    extra_pages: dict[int, frozenset[int]] = {}
    traps: list[dict[str, Any]] = []
    statics: list[dict[str, Any]] = []
    routed: Counter[str] = Counter()
    unsupported_fallback_only = 0
    fallback_pc = 0
    ordinal = 0
    for expected_library, record in qualification_census_records(
        censuses, bindings, reason_prefix="SR_A8_PLAN", baseline_censuses=baseline_censuses,
    ):
        form = record.get("form_key")
        if not isinstance(form, dict):
            raise InputError("SR_A8_PLAN: census record has no form key")
        family = str(form.get("base_mnemonic", "")).lower()
        instance = TemplateInstance.from_census_record(record)
        exemplars = record.get("exemplar_pcs")
        if not isinstance(exemplars, list) or not exemplars or type(exemplars[0]) is not int:
            raise InputError("SR_A8_PLAN: exemplar is malformed")
        guest_pc = bindings[expected_library].guest_pc(exemplars[0])
        try:
            decoded = decode_instance(instance, guest_pc)
        except UnsupportedEncoding:
            continue
        residual = decoded.control is None and family in _RESIDUAL_AND_TRAP
        if decoded.control is None and not residual:
            continue
        library = str(record.get("library", ""))
        if library != expected_library:
            raise InputError("SR_A8_PLAN: census mixes canonical libraries")
        ownership = record.get("ownership_pc_counts")
        pc_count = record.get("pc_count")
        if not isinstance(ownership, dict) or type(pc_count) is not int:
            raise InputError("SR_A8_PLAN: ownership is malformed")
        fallback = ownership.get("fallback_lookup_qualified", 0)
        if type(fallback) is not int or not 0 <= fallback <= pc_count:
            raise InputError("SR_A8_PLAN: fallback ownership is malformed")
        accepted = pc_count - fallback
        fallback_pc += fallback
        if accepted == 0:
            if decoded.control is not None and not _supported(instance, guest_pc):
                unsupported_fallback_only += 1
            continue
        ordinal += 1
        context = TemplateContext.create(ordinal, guest_pc=guest_pc)
        emitted = registry.emit(instance, context)
        if emitted.trap_code is not None:
            if decoded.control is not None:
                raise InputError(
                    f"SR_A8_PLAN: accepted control instance traps: {family} "
                    f"{instance.encoding.hex()}"
                )
            traps.append({
                "library": library, "isa": instance.isa,
                "encoding": instance.encoding.hex(), "family": family,
                "exemplar_pc": guest_pc, "accepted_pc_count": accepted,
                "reason": emitted.trap_code,
            })
            ordinal -= 1
            continue
        issues = lint_template_text(emitted)
        if issues:
            raise InputError(f"SR_A8_PLAN: {issues[0].reason_code}")
        template = None if residual else control_template(instance, context)
        if template is not None and _self_loop(template, guest_pc):
            if template.links or not _unconditional(instance):
                raise InputError(
                    f"SR_A8_PLAN: conditional or linking self-branch is not profiled: "
                    f"{instance.encoding.hex()}"
                )
            statics.append({
                "library": library, "isa": instance.isa,
                "encoding": instance.encoding.hex(), "family": family,
                "exemplar_pc": guest_pc, "accepted_pc_count": accepted,
                "reason": "static_self_loop",
            })
            ordinal -= 1
            continue
        routed[family] += 1
        case_plan = _case_plan(instance, template, decoded, guest_pc, ordinal)
        condition = _condition_code(instance.it_cond)
        pads = () if template is None else harness_binding(template, ordinal)[1]
        case = SrQualificationCase(
            instance_id=ordinal,
            guest_pc=guest_pc,
            vector_seed=(0xA800_0000_0000_0000 + ordinal * 0x10001) & 0xFFFF_FFFF_FFFF_FFFF,
            vector_count=INSTANCE_VECTORS,
            template_instance=instance,
            form_key=dict(form),
            accepted_pc_count=accepted,
            fallback_pc_count=fallback,
            it_condition_code=condition,
            it_mask=8 if condition is not None else 0,
            oracle_landings=case_plan.oracle_landings,
            host_landings=pads,
            memory_vector_profile=case_plan.memory_profile,
            control_vector_profile=case_plan.control_profile,
        )
        cases.append(case)
        shapes[ordinal] = case_plan.shape
        extra_pages[ordinal] = case_plan.pages
    representative_forms: set[str] = set()
    planned: list[SrQualificationCase] = []
    for case in cases:
        key = json.dumps(case.form_key, sort_keys=True, separators=(",", ":"))
        count = INSTANCE_VECTORS
        if key not in representative_forms:
            representative_forms.add(key)
            count = FORM_REPRESENTATIVE_VECTORS
        planned.append(replace(case, vector_count=count))
    return ControlQualificationPlan(
        cases=tuple(planned),
        shapes=shapes,
        extra_pages=extra_pages,
        trap_instances=tuple(traps),
        static_instances=tuple(statics),
        unsupported_fallback_only=unsupported_fallback_only,
        held_out_fallback_pc=fallback_pc,
        routed_families=dict(sorted(routed.items())),
    )


def _canonical_control_censuses(
    censuses: Sequence[Path],
) -> tuple[tuple[str, Path], ...]:
    """Bind census paths to libraries and remove CLI-order from plan identity."""
    bindings = census_bindings_for(censuses, CONTROL_BINDINGS)

    return canonical_census_bindings(
        censuses, bindings, reason_prefix="SR_A8_PLAN",
    )


_RESIDUAL_AND_TRAP: Final = frozenset(RESIDUAL_MNEMONICS) | frozenset({
    "cdp", "ldc", "ldc2", "ldcl", "stc", "stc2", "stcl", "mcr", "ldrbt", "strt",
})


def _supported(instance: TemplateInstance, guest_pc: int) -> bool:
    try:
        control_template(instance, TemplateContext.create(1, guest_pc=guest_pc))
    except ControlUnsupported:
        return False
    return True


@dataclass(frozen=True, slots=True)
class _CasePlan:
    shape: str
    oracle_landings: tuple[SrOracleLanding, ...] = ()
    memory_profile: SrMemoryVectorProfile | None = None
    control_profile: SrControlVectorProfile | None = None
    pages: frozenset[int] = frozenset()


def _case_plan(
    instance: TemplateInstance,
    template: ControlTemplate | None,
    decoded: Any,
    guest_pc: int,
    instance_id: int,
) -> _CasePlan:
    if template is None:
        return _residual_plan(decoded)
    owned = _owned_bytes(instance, guest_pc)
    if template.static_target is not None:
        if template.elided:
            return _CasePlan("static_elided")
        address = template.static_target & ~1
        dual = address % 4 == 0
        landing = SrOracleLanding(
            address, SR_LANDING_ISA_DUAL if dual else SR_VECTOR_ISA_T16,
            CONTROL_OUTCOME, instance_id,
        )
        _require_disjoint(owned, address, landing.size)
        shape = f"static_{template.kind}_{template.isa.lower()}"
        if template.static_target & 1 != int(template.isa != "A32"):
            shape += "_interworking"
        return _CasePlan(shape, (landing,), pages=_pages(address, landing.size))
    shared = _shared_landings()
    if template.source in {"indirect_branch", "indirect_call"}:
        register = decoded.control.target_register
        if register is None or register == 15:
            raise InputError("SR_A8_PLAN: register branch through PC is not profiled")
        return _CasePlan(
            f"register_{template.kind}_{template.isa.lower()}", shared,
            control_profile=SrControlVectorProfile("register_target", register),
            pages=frozenset({LANDING_PAGE}),
        )
    if template.source == "pc_alu":
        operands = decoded.operands
        if decoded.mnemonic == "mov" and isinstance(operands[1], Reg) and operands[1].n < 15:
            return _CasePlan(
                f"alu_move_{template.isa.lower()}", shared,
                control_profile=SrControlVectorProfile("register_target", operands[1].n),
                pages=frozenset({LANDING_PAGE}),
            )
        if decoded.mnemonic == "add" and len(operands) == 3 and isinstance(operands[1], Reg):
            base, operand2 = operands[1], operands[2]
            if (base.n == 15 and template.isa == "A32" and isinstance(operand2, Shifted)
                    and operand2.kind == "lsl" and operand2.amount == 2
                    and operand2.amount_reg is None and operand2.reg < 15):
                table = (guest_pc + 8) & 0xFFFF_FFFF
                landings = tuple(
                    SrOracleLanding(table + 4 * index, SR_LANDING_ISA_DUAL,
                                    CONTROL_OUTCOME, instance_id)
                    for index in range(SR_CONTROL_INDEX_VALUES)
                )
                for landing in landings:
                    _require_disjoint(owned, landing.guest_address, 4)
                return _CasePlan(
                    "alu_table_index", landings,
                    control_profile=SrControlVectorProfile(
                        "table_index", operand2.reg, isa_policy="arm",
                    ),
                    pages=_pages(table, 4 * SR_CONTROL_INDEX_VALUES),
                )
            if (base.n < 15 and isinstance(operand2, Reg) and operand2.n < 15
                    and operand2.n != base.n):
                return _CasePlan(
                    f"alu_sum_{template.isa.lower()}", shared,
                    control_profile=SrControlVectorProfile(
                        "sum_target", base.n, operand2.n,
                    ),
                    pages=frozenset({LANDING_PAGE}),
                )
        raise InputError(
            f"SR_A8_PLAN: no vector profile for ALU PC write {instance.encoding.hex()}"
        )
    if template.source == "pc_load":
        profile = _load_profile(decoded)
        return _CasePlan(
            f"load_{decoded.mnemonic}_{template.isa.lower()}", shared,
            memory_profile=profile,
            pages=frozenset({LANDING_PAGE, *DATA_PAGES}),
        )
    raise InputError(f"SR_A8_PLAN: unplanned control source {template.source!r}")


def _residual_plan(decoded: Any) -> _CasePlan:
    if decoded.mnemonic in {"fldmiax", "fstmiax"}:
        base = decoded.operands[0]
        if not isinstance(base, Reg) or not isinstance(decoded.operands[1], VRegList):
            raise InputError("SR_A8_PLAN: malformed FLDMX/FSTMX")
        return _CasePlan(
            f"residual_{decoded.mnemonic}",
            memory_profile=SrMemoryVectorProfile(base.n, minimum_alignment=4),
            pages=frozenset(DATA_PAGES),
        )
    return _CasePlan(f"residual_{decoded.mnemonic}")


def _load_profile(decoded: Any) -> SrMemoryVectorProfile:
    operands = decoded.operands
    if decoded.mnemonic == "pop":
        return SrMemoryVectorProfile(13, minimum_alignment=4)
    if decoded.mnemonic.startswith("ldm") and isinstance(operands[0], Reg):
        return SrMemoryVectorProfile(operands[0].n, minimum_alignment=4)
    if decoded.mnemonic == "ldr" and isinstance(operands[1], Mem):
        memory = operands[1]
        if memory.base == 15:
            raise InputError("SR_A8_PLAN: literal PC loads need an image-backed profile")
        if memory.reg is None:
            return SrMemoryVectorProfile(memory.base, minimum_alignment=4)
        if memory.reg == memory.base:
            return SrMemoryVectorProfile(memory.base, memory.reg, 0, True, 4)
        if memory.base < 13 and memory.reg < 13:
            try:
                axis = encode_index_axis(memory.shift_kind, memory.shift_amount,
                                         add=memory.add, pre_index=memory.index)
            except InputError:
                pass
            else:
                # Compensate for the shifted index in the base so the actual
                # word load remains aligned even with odd or negative indexes.
                return SrMemoryVectorProfile(
                    memory.base, memory.reg, axis, minimum_alignment=4, indexed_axis=True,
                )
        # Preserve the fixed aligned profile for unmodeled register shapes.
        if memory.shift_kind not in {None, "lsl"} or memory.shift_amount > 8:
            raise InputError("SR_A8_PLAN: unsupported PC load index shift")
        return SrMemoryVectorProfile(memory.base, memory.reg, 4, False, 4)
    raise InputError(f"SR_A8_PLAN: no memory profile for PC load {decoded.mnemonic!r}")


def _shared_landings() -> tuple[SrOracleLanding, ...]:
    return tuple(
        SrOracleLanding(address, SR_LANDING_ISA_DUAL, CONTROL_OUTCOME, 0)
        for address in control_landing_slots()
    )


def _self_loop(template: ControlTemplate, guest_pc: int) -> bool:
    """A static branch whose target is its own address (``b .``)."""
    return template.static_target is not None and (template.static_target & ~1) == guest_pc


def _unconditional(instance: TemplateInstance) -> bool:
    if instance.it_cond is not None:
        return False
    if instance.isa == "A32":
        return int.from_bytes(instance.encoding, "little") >> 28 == 0xE
    if instance.isa == "T16":
        return int.from_bytes(instance.encoding, "little") & 0xF800 == 0xE000
    second = int.from_bytes(instance.encoding[2:4], "little")
    return second & 0xD000 == 0x9000  # T32 B.W encoding T4


def _owned_bytes(instance: TemplateInstance, guest_pc: int) -> tuple[int, int]:
    start = guest_pc - 2 if instance.it_cond is not None else guest_pc
    fallthrough = guest_pc + len(instance.encoding)
    return start, fallthrough + (4 if instance.isa == "A32" else 2)


def _require_disjoint(owned: tuple[int, int], address: int, size: int) -> None:
    if address < owned[1] and address + size > owned[0]:
        raise InputError(
            f"SR_A8_PLAN: landing 0x{address:08x} overlaps the instance bytes"
        )


def _pages(address: int, size: int) -> frozenset[int]:
    return frozenset({address & ~0xFFF, (address + size - 1) & ~0xFFF})


def _instruction_pages(case: SrQualificationCase) -> set[int]:
    start, end = _owned_bytes(case.template_instance, case.guest_pc)
    return {start & ~0xFFF, (end - 1) & ~0xFFF}


def _case_pages(case: SrQualificationCase, plan: ControlQualificationPlan) -> set[int]:
    return _instruction_pages(case) | set(plan.extra_pages.get(case.instance_id, ()))


# --------------------------------------------------------------------------
# Canary, shards, pages
# --------------------------------------------------------------------------


_CANARY_SHAPES: Final = (
    ("a32_branch", lambda c, s: s == "static_direct_a32" and c.it_condition_code is None
        and _a32_cond(c) == 14),
    ("a32_branch_conditional", lambda c, s: s == "static_direct_a32" and _a32_cond(c) != 14),
    ("t16_branch", lambda c, s: s == "static_direct_t16" and _t16_conditional(c) is False),
    ("t16_branch_conditional", lambda c, s: s == "static_direct_t16" and _t16_conditional(c)),
    ("branch_to_next", lambda c, s: s == "static_elided"),
    ("a32_call", lambda c, s: s == "static_direct_call_a32" and _a32_cond(c) == 14),
    ("a32_call_conditional", lambda c, s: s == "static_direct_call_a32" and _a32_cond(c) != 14),
    ("a32_call_to_thumb", lambda c, s: s == "static_direct_call_a32_interworking"),
    ("t32_call", lambda c, s: s == "static_direct_call_t32"),
    ("t32_call_to_arm", lambda c, s: s == "static_direct_call_t32_interworking"),
    ("a32_bx", lambda c, s: s == "register_indirect_a32" and _a32_cond(c) == 14),
    ("a32_bx_conditional", lambda c, s: s == "register_indirect_a32" and _a32_cond(c) != 14),
    ("t16_bx", lambda c, s: s == "register_indirect_t16"),
    ("a32_blx_register", lambda c, s: s == "register_indirect_call_a32"),
    ("t16_blx_register", lambda c, s: s == "register_indirect_call_t16"),
    ("t16_mov_pc", lambda c, s: s == "alu_move_t16"),
    ("a32_add_pc_table", lambda c, s: s == "alu_table_index"),
    ("a32_add_pc_sum", lambda c, s: s == "alu_sum_a32"),
    ("a32_pop_pc", lambda c, s: s == "load_pop_a32" and _a32_cond(c) == 14),
    ("a32_pop_pc_conditional", lambda c, s: s == "load_pop_a32" and _a32_cond(c) != 14),
    ("a32_pop_single_pc", lambda c, s: s == "load_pop_a32" and _pop_count(c) == 1),
    ("t16_pop_pc", lambda c, s: s == "load_pop_t16"),
    ("a32_ldr_pc_immediate", lambda c, s: s == "load_ldr_a32" and _ldr_shape(c) == "immediate"),
    ("a32_ldr_pc_post_index", lambda c, s: s == "load_ldr_a32" and _ldr_shape(c) == "post"),
    ("a32_ldr_pc_register", lambda c, s: s == "load_ldr_a32" and _ldr_shape(c) == "register"),
    ("a32_ldm_pc", lambda c, s: s == "load_ldm_a32"),
    ("residual_nop", lambda c, s: s == "residual_nop"),
    ("residual_movs", lambda c, s: s == "residual_mov"),
    ("residual_fldmiax", lambda c, s: s == "residual_fldmiax"),
    ("residual_fstmiax", lambda c, s: s == "residual_fstmiax"),
    ("t32_cross_page", lambda c, s: c.template_instance.isa == "T32"
        and _instruction_crosses_page(c)),
)


def _instruction_crosses_page(case: SrQualificationCase) -> bool:
    start = case.guest_pc
    end = start + len(case.template_instance.encoding) - 1
    return start & ~0xFFF != end & ~0xFFF


def select_control_canary(
    plan: ControlQualificationPlan,
    *,
    require_all_strata: bool = True,
) -> tuple[tuple[SrQualificationCase, ...], Mapping[str, int]]:
    selected: dict[int, SrQualificationCase] = {}
    labels: dict[str, int] = {}
    for label, predicate in _CANARY_SHAPES:
        case = next((
            item for item in plan.cases
            if predicate(item, plan.shapes[item.instance_id])
        ), None)
        if case is None:
            if require_all_strata:
                raise InputError(f"SR_A8_CANARY: required stratum is absent: {label}")
            continue
        selected[case.instance_id] = replace(case, vector_count=CANARY_VECTORS)
        labels[label] = case.instance_id
    return tuple(selected[key] for key in sorted(selected)), dict(sorted(labels.items()))


def shard_control_cases(
    cases: Sequence[SrQualificationCase],
    plan: ControlQualificationPlan,
) -> tuple[tuple[SrQualificationCase, ...], ...]:
    base_pages = {LANDING_PAGE, *DATA_PAGES}
    shards: list[tuple[SrQualificationCase, ...]] = []
    current: list[SrQualificationCase] = []
    vectors = landings = 0
    library: str | None = None
    pages: set[int] = set(base_pages)
    instruction_pages_by_id = {
        case.instance_id: _instruction_pages(case) for case in cases
    }
    pages_by_id = {
        case.instance_id: instruction_pages_by_id[case.instance_id]
        | set(plan.extra_pages.get(case.instance_id, ()))
        for case in cases
    }
    ordered = sorted(
        cases,
        key=lambda c: (
            c.template_instance.library,
            min(instruction_pages_by_id[c.instance_id]),
            c.instance_id,
        ),
    )
    for case in ordered:
        case_pages = pages_by_id[case.instance_id]
        case_landings = sum(1 for item in case.oracle_landings if item.owner_instance_id)
        if current and (
            case.template_instance.library != library
            or len(current) >= MAX_SHARD_INSTANCES
            or vectors + case.vector_count > MAX_SHARD_VECTORS
            or len(pages | case_pages) > MAX_SHARD_PAGES
            or landings + case_landings + SR_CONTROL_LANDING_SLOTS > MAX_SHARD_LANDINGS
        ):
            shards.append(tuple(current))
            current, vectors, landings, pages = [], 0, 0, set(base_pages)
        library = case.template_instance.library
        current.append(case)
        vectors += case.vector_count
        landings += case_landings
        pages.update(case_pages)
    if current:
        shards.append(tuple(current))
    return tuple(shards)


def control_pages(
    cases: Sequence[SrQualificationCase],
    plan: ControlQualificationPlan,
    image: _GuestImage,
) -> tuple[SrOraclePage, ...]:
    """Device pages: image pages (code and landing targets), data, landing slots."""

    image_pages: set[int] = set()
    for case in cases:
        image_pages.update(_case_pages(case, plan))
    image_pages -= {LANDING_PAGE, *DATA_PAGES}
    pages: list[SrOraclePage] = []
    for address in sorted(image_pages | {LANDING_PAGE, *DATA_PAGES}):
        if address == LANDING_PAGE:
            contents = DUAL_UDF * 1024
            permissions = SR_ORACLE_PAGE_READ | SR_ORACLE_PAGE_EXECUTE
        elif address in DATA_PAGES:
            contents = control_data_page(address)
            permissions = SR_ORACLE_PAGE_READ | SR_ORACLE_PAGE_WRITE
        else:
            if not (_LOW_RANGE[0] <= address < _LOW_RANGE[1]
                    or _IMAGE_RANGE[0] <= address < _IMAGE_RANGE[1]):
                raise InputError(f"SR_A8_PAGES: page 0x{address:08x} is not device-reproducible")
            contents = image.page(address)
            # A8's memory profiles confine every load/store operand to the
            # dedicated DATA_PAGES.  Source-image pages contain only the
            # instruction, fall-through trap, and static landing traps.  Keep
            # them RX so the oracle can activate each immutable baseline once
            # per instance instead of treating dozens of code pages as guest-
            # mutable state on every deterministic replay.
            permissions = SR_ORACLE_PAGE_READ | SR_ORACLE_PAGE_EXECUTE
        pages.append(SrOraclePage(address, contents, permissions))
    return tuple(pages)


@lru_cache(maxsize=16)
def control_data_page(address: int) -> bytes:
    """Every aligned word is a landing slot value; bit 0 alternates the ISA."""

    words = bytearray()
    for offset in range(0, 4096, 4):
        word_index = (address + offset) >> 2
        slot = word_index % SR_CONTROL_LANDING_SLOTS
        thumb = (word_index // SR_CONTROL_LANDING_SLOTS) & 1
        words += (SR_CONTROL_LANDING_BASE + 4 * slot + thumb).to_bytes(4, "little")
    return bytes(words)


def control_host_pages(
    case: SrQualificationCase,
    pages: Sequence[SrOraclePage],
    page_index: Mapping[int, SrOraclePage] | None = None,
    mapped_pages: Sequence[SrMappedPage] | None = None,
) -> tuple[SrMappedPage, ...]:
    """Mirror the device's per-instance page image on the host."""

    source = (
        page_index
        if page_index is not None
        else {page.guest_address: page for page in pages}
    )
    base = (
        tuple(mapped_pages)
        if mapped_pages is not None
        else tuple(
            SrMappedPage(
                page.guest_address,
                page.contents,
                readable=bool(page.permissions & SR_ORACLE_PAGE_READ),
                writable=bool(page.permissions & SR_ORACLE_PAGE_WRITE),
            )
            for page in pages
        )
    )
    patched: dict[int, bytearray] = {}

    def apply(address: int, value: bytes) -> None:
        cursor = address
        remaining = memoryview(value)
        while remaining:
            page_address = cursor & ~0xFFF
            offset = cursor - page_address
            page = source.get(page_address)
            if page is None:
                raise InputError("SR_A8_PAGES: patch reaches an unmapped page")
            target = patched.setdefault(page_address, bytearray(page.contents))
            count = min(len(remaining), 4096 - offset)
            target[offset:offset + count] = remaining[:count]
            cursor += count
            remaining = remaining[count:]

    instance = case.template_instance
    apply(case.guest_pc, instance.encoding)
    fallthrough = case.guest_pc + len(instance.encoding)
    apply(fallthrough, ARM_UDF if instance.isa == "A32" else THUMB_UDF)
    if case.it_condition_code is not None:
        it = 0xBF00 | (case.it_condition_code << 4) | case.it_mask
        apply(case.guest_pc - 2, it.to_bytes(2, "little"))
    for landing in case.oracle_landings:
        if landing.owner_instance_id not in {0, case.instance_id}:
            continue
        word = {
            SR_LANDING_ISA_DUAL: DUAL_UDF,
            1: ARM_UDF,
        }.get(landing.isa, THUMB_UDF)
        apply(landing.guest_address & ~1, word)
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
        for page in base
    )


def assemble_control_cases(
    cases: Sequence[SrQualificationCase],
) -> Mapping[int, AssembledTemplate]:
    registry = control_harness_registry()
    results = tuple(
        registry.emit(case.template_instance,
                      TemplateContext.create(case.instance_id, guest_pc=case.guest_pc))
        for case in cases
    )
    pads = tuple(tuple(case.host_landings) for case in cases)
    assembled: list[AssembledTemplate] = []
    for offset in range(0, len(results), 500):
        assembled.extend(assemble_template_group(
            results[offset:offset + 500], landing_pads=pads[offset:offset + 500],
        ))
    return {case.instance_id: value for case, value in zip(cases, assembled, strict=True)}


# --------------------------------------------------------------------------
# Campaign
# --------------------------------------------------------------------------


def _remaining_execution_seconds(
    elapsed_seconds: float, completed_work: int, total_work: int,
) -> float:
    """Estimate remaining execution time from execution-only throughput.

    Planning and native-helper construction can be substantial for a full A8
    campaign but do not scale with the number of vectors.  Callers therefore
    pass only time measured after execution starts.  Vector-weighted work
    keeps differently sized final shards from distorting the estimate.
    """

    if completed_work <= 0 or completed_work >= total_work:
        return 0.0
    return max(0.0, elapsed_seconds) * (total_work - completed_work) / completed_work


def run_control_qualification(
    *, endpoint: str, token: str, censuses: Sequence[Path], images: Mapping[str, Path],
    cache_dir: Path, output_dir: Path, phase: str, cache_read_policy: str = "reuse",
    progress_callback: Callable[[Mapping[str, Any]], object] | None = None,
    workers: int | None = None,
    link_address_bias: Mapping[str, int] | None = None,
    baseline_censuses: Sequence[Path] | None = None,
) -> dict[str, Any]:
    bindings = census_bindings_for(censuses, CONTROL_BINDINGS, link_address_bias=link_address_bias)
    if phase not in {"canary", "campaign"}:
        raise InputError("SR_A8_RUN: phase must be canary or campaign")
    selected = dict(_canonical_control_censuses(censuses))
    if set(images) != set(selected):
        raise InputError("SR_A8_RUN: source images must match the admitted census cohort")
    run_namespace = output_dir.name
    if len(run_namespace) > 48 or re.fullmatch(r"[A-Za-z0-9._-]+", run_namespace) is None:
        raise InputError("SR_A8_RUN: output namespace is not a valid oracle run label")
    started = time.monotonic()
    stage = f"sr-a8-control-{phase}"
    _progress(progress_callback, stage=stage, phase="planning", progress=0.0)
    plan = build_control_qualification_plan(censuses, link_address_bias=link_address_bias,
                                           baseline_censuses=baseline_censuses)
    cases, strata = (
        select_control_canary(
            plan,
            require_all_strata=set(selected) == set(bundled_product_libraries()),
        )
        if phase == "canary" else (plan.cases, {})
    )
    shards = shard_control_cases(cases, plan)
    planned_vectors = sum(case.vector_count for case in cases)
    output_dir.mkdir(parents=True, exist_ok=False)
    write_json(
        output_dir / "qualification-plan.json",
        control_plan_summary(
            plan, cases, shards, phase, strata, bindings=bindings,
            libraries=tuple(sorted(selected)),
        ),
    )

    guest_images = {
        name: _GuestImage(
            path, link_address_bias=bindings[name].link_address_bias,
        )
        for name, path in images.items()
    }
    registry = control_harness_registry()
    records: list[dict[str, Any]] = []
    mismatches: list[dict[str, Any]] = []
    status_counts: Counter[str] = Counter()
    cache_hits = cache_misses = 0
    oracle_seconds = host_seconds = 0.0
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
        advertised = min(client.max_concurrency for client in clients.values())
        worker_count = advertised if workers is None else workers
        if type(worker_count) is not int or not 1 <= worker_count <= advertised:
            raise InputError("SR_A8_RUN: workers must be positive and not exceed oracle max_concurrency")
        with tempfile.TemporaryDirectory(prefix=f"sr-a8-{phase}-") as temporary:
            root = Path(temporary)
            vectors = NativeVectorGenerator(build_native_vector_generator(root / "libsr_vectors.so"))
            executor = NativeTargetExecutor(build_native_executor(root / "libsr_form_exec.so"))
            host_lock = threading.Lock()
            execution_started = time.monotonic()
            _progress(
                progress_callback, stage=stage, phase="execute", progress=0.0,
                uptime=execution_started - started, eta=0.0,
                items_completed=0, items_total=len(cases),
                cache_hits=0, cache_misses=0,
                cpus_active=worker_count, cpus_total=worker_count,
            )

            def execute_shard(index: int, shard: Sequence[SrQualificationCase]) -> SrQualificationExecution:
                library = shard[0].template_instance.library
                pages = control_pages(shard, plan, guest_images[library])
                page_index = {page.guest_address: page for page in pages}
                base_host_pages = tuple(
                    SrMappedPage(
                        page.guest_address,
                        page.contents,
                        readable=bool(page.permissions & SR_ORACLE_PAGE_READ),
                        writable=bool(page.permissions & SR_ORACLE_PAGE_WRITE),
                    )
                    for page in pages
                )
                return qualify_with_oracle_client(
                    clients[library], shard, registry=registry, vector_generator=vectors,
                    target_executor=executor, pages=pages,
                    run_label=f"{run_namespace}-s{index:04d}",
                    assembled_templates=assemble_control_cases(shard),
                    host_pages_for_case=lambda case, device=pages,
                    index=page_index, base=base_host_pages: control_host_pages(
                        case, device, index, base,
                    ),
                    host_lock=host_lock,
                )

            pool = ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix="sr-a8-oracle")
            pending: dict[int, Future[SrQualificationExecution]] = {}
            next_shard = 0
            try:
                while next_shard < min(worker_count, len(shards)):
                    pending[next_shard] = pool.submit(execute_shard, next_shard + 1, shards[next_shard])
                    next_shard += 1
                while pending:
                    offset = min(pending)
                    shard = shards[offset]
                    execution = pending.pop(offset).result()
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
                    now = time.monotonic()
                    elapsed = now - started
                    execution_elapsed = now - execution_started
                    fraction = completed_vectors / planned_vectors if planned_vectors else 1.0
                    _progress(
                        progress_callback, stage=stage, phase="execute",
                        progress=fraction * 100.0, uptime=elapsed,
                        eta=_remaining_execution_seconds(
                            execution_elapsed, completed_vectors, planned_vectors,
                        ),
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
        oracle_seconds=oracle_seconds, gate_name=stage, precreated_output=True,
    )
    report.update({
        "planned_instances": len(cases),
        "planned_exact_pc": sum(case.accepted_pc_count for case in cases),
        "planned_shards": len(shards),
        "executed_shards": sum(1 for shard in shards if any(c.instance_id in executed_ids for c in shard)),
        "listed_trap_instances": len(plan.trap_instances),
        "listed_trap_exact_pc": sum(item["accepted_pc_count"] for item in plan.trap_instances),
        "listed_static_instances": len(plan.static_instances),
        "listed_static_exact_pc": sum(item["accepted_pc_count"] for item in plan.static_instances),
        "held_out_fallback_pc": plan.held_out_fallback_pc,
        "workers": worker_count,
        "wall_seconds": time.monotonic() - started,
    })
    if stopped or len(executed_cases) != len(cases):
        report["decision"] = "STOP"
    write_json(output_dir / "qualification-summary.json", report)
    write_jsonl(output_dir / "mismatches.jsonl", mismatches)
    _progress(
        progress_callback, stage=stage,
        phase="complete" if report["decision"] == "PASS" else "stopped",
        progress=100.0 if report["decision"] == "PASS" else completed_vectors * 100.0 / max(planned_vectors, 1),
        items_completed=completed_instances, items_total=len(cases),
        cache_hits=cache_hits, cache_misses=cache_misses,
    )
    return report


def control_plan_summary(
    plan: ControlQualificationPlan,
    cases: Sequence[SrQualificationCase],
    shards: Sequence[Sequence[SrQualificationCase]],
    phase: str,
    strata: Mapping[str, int],
    *,
    bindings: Mapping[str, SrOracleCensusBinding],
    libraries: Sequence[str] | None = None,
) -> dict[str, Any]:
    shape_counts: Counter[str] = Counter()
    shape_pcs: Counter[str] = Counter()
    for case in cases:
        shape = plan.shapes[case.instance_id]
        shape_counts[shape] += 1
        shape_pcs[shape] += case.accepted_pc_count
    return {
        "schema": "sr_a8_control_qualification_plan_v1",
        "phase": phase,
        "instances": len(cases),
        "vectors": sum(case.vector_count for case in cases),
        "exact_pc_denominator": sum(case.accepted_pc_count for case in cases),
        "shards": len(shards),
        "shapes": {
            shape: {"instances": shape_counts[shape], "exact_pc": shape_pcs[shape]}
            for shape in sorted(shape_counts)
        },
        "families": dict(plan.routed_families),
        "listed_traps": list(plan.trap_instances),
        "listed_static": list(plan.static_instances),
        "unsupported_fallback_only_instances": plan.unsupported_fallback_only,
        "held_out_fallback_pc": plan.held_out_fallback_pc,
        "strata": dict(strata),
        "libraries": [
            bindings[name].to_record()
            for name in sorted(bindings if libraries is None else libraries)
        ],
    }


# --------------------------------------------------------------------------
# Canary predicates
# --------------------------------------------------------------------------


def _a32_cond(case: SrQualificationCase) -> int:
    if case.template_instance.isa != "A32":
        return -1
    return int.from_bytes(case.template_instance.encoding, "little") >> 28


def _t16_conditional(case: SrQualificationCase) -> bool:
    half = int.from_bytes(case.template_instance.encoding, "little")
    return (half >> 12) == 0xD


def _pop_count(case: SrQualificationCase) -> int:
    decoded = decode_instance(case.template_instance, case.guest_pc)
    operand = decoded.operands[0] if decoded.operands else None
    return len(operand.regs) if isinstance(operand, RegList) else 0


def _ldr_shape(case: SrQualificationCase) -> str:
    decoded = decode_instance(case.template_instance, case.guest_pc)
    memory = decoded.operands[1] if len(decoded.operands) > 1 else None
    if not isinstance(memory, Mem):
        return ""
    if memory.reg is not None:
        return "register"
    return "immediate" if memory.index else "post"


def _progress(callback: Callable[[Mapping[str, Any]], object] | None, **event: Any) -> None:
    if callback is None:
        return
    try:
        callback({"cpus_active": 1, "cpus_total": 1, **event})
    except Exception:
        pass
