"""Core template primitives for the FASTPATH static recompiler.

The helpers in this module deliberately know nothing about functions or whole
programs.  A template is a deterministic function of one instruction instance
and the frozen SR contract.  Later generator modules build on these primitives;
the default generator remains a fail-closed trap.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, Protocol

from .errors import InputError
from .sr_contract import SR_CONTRACT_ID, get_sr_contract, validate_sr_contract


SR_TEMPLATE_SCHEMA_VERSION = 1
# One isolated copy shared by every default context (A9 creates one per PC).
_FROZEN_CONTRACT = validate_sr_contract(get_sr_contract())

_CONDITIONS = frozenset(
    {"eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls",
     "ge", "lt", "gt", "le", "al"}
)
_INVERSE_CONDITION = {
    "eq": "ne", "ne": "eq", "cs": "cc", "cc": "cs",
    "mi": "pl", "pl": "mi", "vs": "vc", "vc": "vs",
    "hi": "ls", "ls": "hi", "ge": "lt", "lt": "ge",
    "gt": "le", "le": "gt",
}
_CONTROL_KINDS = frozenset(
    {"fallthrough", "branch", "call", "return", "dispatch", "trap"}
)
_MEMORY_EFFECTS = frozenset(
    {"none", "read", "write", "read_write", "barrier", "exclusive"}
)


@dataclass(frozen=True, slots=True)
class TemplateInstance:
    """The value-bearing portion of one SR census instance."""

    isa: str
    encoding: bytes
    it_cond: str | None
    form_key: Mapping[str, Any]
    library: str = ""

    @classmethod
    def from_census_record(cls, record: Mapping[str, Any]) -> "TemplateInstance":
        key = record.get("instance_key")
        form_key = record.get("form_key")
        if not isinstance(key, Mapping) or not isinstance(form_key, Mapping):
            raise InputError("SR_TEMPLATE_INSTANCE: census record is incomplete")
        isa = str(key.get("isa", ""))
        if isa not in {"A32", "T16", "T32"}:
            raise InputError(f"SR_TEMPLATE_INSTANCE: invalid ISA {isa!r}")
        encoded = key.get("encoding")
        if not isinstance(encoded, str):
            raise InputError("SR_TEMPLATE_INSTANCE: encoding must be hexadecimal text")
        try:
            encoding = bytes.fromhex(encoded)
        except ValueError as error:
            raise InputError("SR_TEMPLATE_INSTANCE: encoding is not hexadecimal") from error
        expected_size = 4 if isa in {"A32", "T32"} else 2
        if len(encoding) != expected_size:
            raise InputError(
                f"SR_TEMPLATE_INSTANCE: {isa} encoding must be {expected_size} bytes"
            )
        condition = key.get("it_cond")
        if condition is not None:
            condition = str(condition).lower()
            if isa == "A32" or condition not in _CONDITIONS - {"al"}:
                raise InputError("SR_TEMPLATE_INSTANCE: invalid IT condition")
        return cls(
            isa=isa,
            encoding=encoding,
            it_cond=condition,
            form_key=dict(form_key),
            library=str(record.get("library", "")),
        )


@dataclass(frozen=True, slots=True)
class TemplateContext:
    """Instruction-local inputs that do not depend on a containing function."""

    instance_id: int
    contract: Mapping[str, Any]
    guest_pc: int = 0
    guest_flags_live: bool = True
    resolved_targets: tuple[int, ...] = ()
    # NZCV live after this instruction (N=8, Z=4, C=2, V=1), from
    # sr_guest_flags. Templates may leave dead flags with any value.
    guest_nzcv_live: int = 15

    @classmethod
    def create(
        cls,
        instance_id: int,
        *,
        guest_pc: int = 0,
        guest_flags_live: bool = True,
        resolved_targets: Sequence[int] = (),
        contract: Mapping[str, Any] | None = None,
    ) -> "TemplateContext":
        if type(instance_id) is not int or not 0 <= instance_id <= 0xFFFF_FFFF:
            raise InputError("SR_TEMPLATE_CONTEXT: instance ID must fit one data word")
        if type(guest_pc) is not int or not 0 <= guest_pc <= 0xFFFF_FFFF:
            raise InputError("SR_TEMPLATE_CONTEXT: guest PC must be a 32-bit address")
        if contract is None:
            # The frozen contract is validated at import; templates only read it.
            materialized = _FROZEN_CONTRACT
        else:
            materialized = dict(contract)
            validate_sr_contract(materialized)
        normalized_targets = tuple(int(value) for value in resolved_targets)
        if any(not 0 <= value <= 0xFFFF_FFFF for value in normalized_targets):
            raise InputError("SR_TEMPLATE_CONTEXT: resolved target is not 32-bit")
        return cls(
            instance_id=instance_id,
            contract=materialized,
            guest_pc=guest_pc,
            guest_flags_live=bool(guest_flags_live),
            resolved_targets=normalized_targets,
        )


@dataclass(frozen=True, slots=True)
class TemplateResult:
    """Assembly text plus the conservative effects of one template."""

    lines: tuple[str, ...]
    reads: frozenset[str] = frozenset()
    writes: frozenset[str] = frozenset()
    clobbers_nzcv: bool = False
    memory_effects: frozenset[str] = frozenset({"none"})
    control_kind: str = "fallthrough"
    trap_code: str | None = None
    # A scalar FP generator may identify its final cumulative-status commit.
    # This is descriptive metadata; a later pass must revalidate the fragment
    # after any other template transformation. Ordinary emission retains it.
    fp_status_commit: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.lines or any(not isinstance(line, str) or "\n" in line for line in self.lines):
            raise InputError("SR_TEMPLATE_RESULT: lines must be non-empty single lines")
        if self.control_kind not in _CONTROL_KINDS:
            raise InputError("SR_TEMPLATE_RESULT: invalid control kind")
        if not self.memory_effects or not self.memory_effects <= _MEMORY_EFFECTS:
            raise InputError("SR_TEMPLATE_RESULT: invalid memory effect")
        if self.trap_code is not None and self.control_kind != "trap":
            raise InputError("SR_TEMPLATE_RESULT: trap code requires trap control")
        if self.control_kind == "trap" and self.trap_code is None:
            raise InputError("SR_TEMPLATE_RESULT: trap control requires a trap code")


class TemplateGenerator(Protocol):
    def emit(
        self, instance: TemplateInstance, context: TemplateContext
    ) -> TemplateResult: ...


GeneratorFunction = Callable[[TemplateInstance, TemplateContext], TemplateResult]


class TemplateRegistry:
    """Pure form-family dispatch with a universal fail-closed fallback."""

    def __init__(self) -> None:
        self._generators: dict[str, GeneratorFunction] = {}

    def register(self, base_mnemonic: str, generator: GeneratorFunction) -> None:
        name = base_mnemonic.strip().lower()
        if not name or name in self._generators:
            raise InputError(f"SR_TEMPLATE_REGISTRY: duplicate or empty family {name!r}")
        self._generators[name] = generator

    def emit(
        self, instance: TemplateInstance, context: TemplateContext
    ) -> TemplateResult:
        mnemonic = str(instance.form_key.get("base_mnemonic", "")).lower()
        generator = self._generators.get(mnemonic, emit_unsupported_trap)
        return generator(instance, context)


def trap_immediate(trap_code: str, contract: Mapping[str, Any]) -> int:
    """Return the stable, one-based BRK immediate for a contract trap code."""

    registry = contract.get("traps", {}).get("registry", ())
    if not isinstance(registry, list) or trap_code not in registry:
        raise InputError(f"SR_TEMPLATE_TRAP: unknown trap code {trap_code!r}")
    immediate = registry.index(trap_code) + 1
    if immediate > 0xFFFF:
        raise InputError("SR_TEMPLATE_TRAP: trap registry exceeds BRK immediate space")
    return immediate


def emit_trap(
    instance: TemplateInstance,
    context: TemplateContext,
    trap_code: str,
) -> TemplateResult:
    """Emit the universal trap body and its non-hashed numeric instance ID."""

    del instance
    immediate = trap_immediate(trap_code, context.contract)
    return TemplateResult(
        lines=(f"brk #{immediate}", f".word 0x{context.instance_id:08x}"),
        control_kind="trap",
        trap_code=trap_code,
    )


def emit_unsupported_trap(
    instance: TemplateInstance, context: TemplateContext
) -> TemplateResult:
    return emit_trap(instance, context, "SR_UNSUPPORTED_INSTANCE")


def emit_identity(
    instance: TemplateInstance, context: TemplateContext
) -> TemplateResult:
    """An architectural no-op used by the SR-A2 executor self-test."""

    del instance, context
    return TemplateResult(lines=("nop",))


def wrap_condition_skip(
    body: TemplateResult,
    condition: str | None,
    context: TemplateContext,
) -> TemplateResult:
    """Guard a template with an inverse-condition skip branch."""

    normalized = _normalize_condition(condition)
    if normalized in {None, "al"}:
        return body
    label = f".Lsr_cond_skip_{context.instance_id:08x}"
    return replace(
        body,
        lines=(f"b.{_INVERSE_CONDITION[normalized]} {label}", *body.lines, f"{label}:"),
        reads=body.reads | {"nzcv"},
    )


def wrap_condition_csel(
    body: TemplateResult,
    condition: str | None,
    *,
    destination: str,
    computed: str,
) -> TemplateResult:
    """Commit a single ALU destination with CSEL when its condition passes."""

    normalized = _normalize_condition(condition)
    if normalized in {None, "al"}:
        if destination == computed:
            return body
        return replace(
            body,
            lines=(*body.lines, f"mov {destination}, {computed}"),
            reads=body.reads | {computed},
            writes=body.writes | {destination},
        )
    _require_same_integer_width(destination, computed)
    return replace(
        body,
        lines=(*body.lines, f"csel {destination}, {computed}, {destination}, {normalized}"),
        reads=body.reads | {computed, destination, "nzcv"},
        writes=body.writes | {destination},
    )


def preserve_nzcv(
    body: TemplateResult,
    context: TemplateContext,
    *,
    scratch: str = "x14",
) -> TemplateResult:
    """Preserve live guest flags around a host sequence that clobbers NZCV."""

    if not body.clobbers_nzcv or not context.guest_flags_live:
        return body
    _require_contract_scratch(scratch, context.contract)
    return replace(
        body,
        lines=(f"mrs {scratch}, nzcv", *body.lines, f"msr nzcv, {scratch}"),
        reads=body.reads | {"nzcv", scratch},
        writes=body.writes | {scratch, "nzcv"},
        clobbers_nzcv=False,
    )


def fp_lane_extract(guest_register: str, scratch_register: str) -> tuple[str, ...]:
    """Move one guest S/D lane into lane zero of a scratch vector register."""

    kind, number = _parse_guest_scalar(guest_register)
    scratch = _parse_fp_scratch(scratch_register)
    lanes = 4 if kind == "s" else 2
    vector, lane = divmod(number, lanes)
    return (f"mov {kind}{scratch}, v{vector}.{kind}[{lane}]",)


def fp_lane_insert(guest_register: str, scratch_register: str) -> tuple[str, ...]:
    """Insert lane zero of a scratch register without changing sibling lanes."""

    kind, number = _parse_guest_scalar(guest_register)
    scratch = _parse_fp_scratch(scratch_register)
    lanes = 4 if kind == "s" else 2
    vector, lane = divmod(number, lanes)
    return (f"mov v{vector}.{kind}[{lane}], v{scratch}.{kind}[0]",)


def form_guest_address(
    destination: str,
    guest_address: str,
    context: TemplateContext,
) -> tuple[str, ...]:
    """Form ``W + zero_extend(guest_address)`` in an integer scratch register."""

    _require_contract_scratch(destination, context.contract)
    if not guest_address.startswith("w"):
        raise InputError("SR_TEMPLATE_ADDRESS: guest address must be a w register")
    window = str(context.contract["register_map"]["dedicated_host"]["window_base"])
    return (f"add {destination}, {window}, {guest_address}, uxtw",)


def form_guest_address_with_immediate(
    destination: str,
    guest_base: str,
    immediate: int,
    context: TemplateContext,
) -> tuple[str, ...]:
    """Apply a 32-bit guest offset before adding the 64-bit window base."""

    _require_contract_scratch(destination, context.contract)
    if not guest_base.startswith("w"):
        raise InputError("SR_TEMPLATE_ADDRESS: guest base must be a w register")
    if type(immediate) is not int or not -4095 <= immediate <= 4095:
        raise InputError("SR_TEMPLATE_ADDRESS: immediate is outside helper range")
    wide = "w" + destination[1:]
    operation = "add" if immediate >= 0 else "sub"
    amount = abs(immediate)
    window = str(context.contract["register_map"]["dedicated_host"]["window_base"])
    return (
        f"{operation} {wide}, {guest_base}, #{amount}",
        f"add {destination}, {window}, {wide}, uxtw",
    )


def _normalize_condition(condition: str | None) -> str | None:
    if condition is None:
        return None
    normalized = condition.lower()
    aliases = {"hs": "cs", "lo": "cc"}
    normalized = aliases.get(normalized, normalized)
    if normalized not in _CONDITIONS:
        raise InputError(f"SR_TEMPLATE_CONDITION: unsupported condition {condition!r}")
    return normalized


def _require_same_integer_width(left: str, right: str) -> None:
    if (
        len(left) < 2
        or len(right) < 2
        or left[0] not in {"w", "x"}
        or right[0] != left[0]
    ):
        raise InputError("SR_TEMPLATE_CSEL: registers must have the same integer width")


def _require_contract_scratch(register: str, contract: Mapping[str, Any]) -> None:
    scratch = contract["register_map"]["integer_scratch"]
    physical = "x" + register[1:] if register[:1] in {"w", "x"} else register
    if physical not in scratch:
        raise InputError(f"SR_TEMPLATE_SCRATCH: {register!r} is not contract scratch")


def _parse_guest_scalar(register: str) -> tuple[str, int]:
    if len(register) < 2 or register[0].lower() not in {"s", "d"}:
        raise InputError("SR_TEMPLATE_LANE: expected a guest S or D register")
    kind = register[0].lower()
    try:
        number = int(register[1:])
    except ValueError as error:
        raise InputError("SR_TEMPLATE_LANE: malformed guest scalar register") from error
    if not 0 <= number < 32:
        raise InputError("SR_TEMPLATE_LANE: guest scalar register is out of range")
    return kind, number


def _parse_fp_scratch(register: str) -> int:
    if len(register) < 2 or register[0].lower() not in {"v", "s", "d", "q"}:
        raise InputError("SR_TEMPLATE_LANE: malformed FP scratch register")
    try:
        number = int(register[1:])
    except ValueError as error:
        raise InputError("SR_TEMPLATE_LANE: malformed FP scratch register") from error
    if not 16 <= number < 32:
        raise InputError("SR_TEMPLATE_LANE: FP scratch must be V16-V31")
    return number


def template_contract_id(context: TemplateContext) -> str:
    """Expose the already-frozen artifact identity for downstream binding."""

    value = context.contract.get("sr_contract_id")
    if value != SR_CONTRACT_ID:
        raise InputError("SR_TEMPLATE_CONTRACT: context is not bound to contract v1")
    return str(value)
