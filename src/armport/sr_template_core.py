"""Core template primitives for the FASTPATH static recompiler.

The helpers in this module deliberately know nothing about functions or whole
programs.  A template is a deterministic function of one instruction instance
and the frozen SR contract.  Later generator modules build on these primitives;
the default generator remains a fail-closed trap.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, Protocol

from .errors import InputError
from .sr_decode import Decoded, UnsupportedEncoding, decode
from .sr_host_ir import HostOp, parse_line, print_op
from .sr_contract import (
    GUEST_CORE_INDEX, HOST_W_TO_GUEST, SR_CONTRACT_ID, get_sr_contract, validate_sr_contract,
)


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


_GUEST_EFFECT_NAMES = frozenset({
    *(f"r{i}" for i in range(16)),
    *(f"{kind}{i}" for kind, count in (("s", 32), ("d", 32), ("q", 16)) for i in range(count)),
    "nzcv", "fpscr", "q", "ge", "memory",
})
_EFFECT_ALIASES = {
    **{name: (f"r{index}",) for name, index in GUEST_CORE_INDEX.items()},
    **{name: (guest,) for host, guest in HOST_W_TO_GUEST.items()
       for name in (host, "x" + host[1:])},
    "apsr_nzcv": ("nzcv",),
    "apsr": ("nzcv", "q", "ge"),
    "cpsr": ("nzcv", "q", "ge"),
}
_PRIVATE_EFFECT_NAMES = frozenset({
    name for host in _FROZEN_CONTRACT["register_map"]["integer_scratch"]
    for name in (host, "w" + host[1:])
}) | {"wzr", "xzr"}


def _guest_effects(effects: frozenset[str]) -> frozenset[str]:
    if effects <= _GUEST_EFFECT_NAMES:
        return effects
    normalized = set()
    for name in effects:
        if name in _GUEST_EFFECT_NAMES:
            normalized.add(name)
        elif name in _EFFECT_ALIASES:
            normalized.update(_EFFECT_ALIASES[name])
        elif name not in _PRIVATE_EFFECT_NAMES:
            raise InputError(f"SR_TEMPLATE_EFFECT: unknown register effect {name!r}")
    return frozenset(normalized)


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
    resolved_targets: tuple[int, ...] = ()
    # NZCV live after this instruction (N=8, Z=4, C=2, V=1), from
    # sr_guest_flags. Templates may leave dead flags with any value.
    guest_nzcv_live: int = 15
    # None means a standalone caller has not prepared a decode. A string
    # retains the decoder's rejection so unsupported inputs are not retried.
    decoded: Decoded | str | None = None

    def __post_init__(self) -> None:
        if type(self.instance_id) is not int or not 0 <= self.instance_id <= 0xFFFF_FFFF:
            raise InputError("SR_TEMPLATE_CONTEXT: instance ID must fit one data word")
        if type(self.guest_pc) is not int or not 0 <= self.guest_pc <= 0xFFFF_FFFF:
            raise InputError("SR_TEMPLATE_CONTEXT: guest PC must be a 32-bit address")
        if type(self.guest_nzcv_live) is not int or not 0 <= self.guest_nzcv_live <= 15:
            raise InputError("SR_TEMPLATE_CONTEXT: NZCV liveness must be a four-bit mask")

    def decode(self, instance: TemplateInstance) -> Decoded:
        if isinstance(self.decoded, str):
            raise UnsupportedEncoding(self.decoded)
        if self.decoded is not None:
            return self.decoded
        return decode(instance.isa, instance.encoding, self.guest_pc, instance.it_cond)

    @classmethod
    def create(
        cls,
        instance_id: int,
        *,
        guest_pc: int = 0,
        guest_nzcv_live: int = 15,
        resolved_targets: Sequence[int] = (),
        contract: Mapping[str, Any] | None = None,
    ) -> "TemplateContext":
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
            guest_nzcv_live=guest_nzcv_live,
            resolved_targets=normalized_targets,
        )


@dataclass(frozen=True, slots=True)
class TemplateResult:
    """Assembly and guest effects. Memory access kinds are tracked separately.

    Incoming aliases and mapped host registers are normalized at construction.
    Private scratch registers do not describe any guest register effect.
    """

    lines: tuple[str, ...]
    reads: frozenset[str] = frozenset()
    writes: frozenset[str] = frozenset()
    memory_effects: frozenset[str] = frozenset({"none"})
    control_kind: str = "fallthrough"
    trap_code: str | None = None
    # A scalar FP generator may identify its final cumulative-status commit.
    # This is descriptive metadata; a later pass must revalidate the fragment
    # after any other template transformation. Ordinary emission retains it.
    fp_status_commit: tuple[str, ...] = ()
    internal_error: str | None = None

    ops: tuple[HostOp, ...] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not self.lines or any(not isinstance(line, str) or "\n" in line for line in self.lines):
            raise InputError("SR_TEMPLATE_RESULT: lines must be non-empty single lines")
        ops = tuple(parse_line(line) for line in self.lines)
        object.__setattr__(self, "ops", ops)
        object.__setattr__(self, "lines", tuple(print_op(op) for op in ops))
        if self.control_kind not in _CONTROL_KINDS:
            raise InputError("SR_TEMPLATE_RESULT: invalid control kind")
        if not self.memory_effects or not self.memory_effects <= _MEMORY_EFFECTS:
            raise InputError("SR_TEMPLATE_RESULT: invalid memory effect")
        if self.trap_code is not None and self.control_kind != "trap":
            raise InputError("SR_TEMPLATE_RESULT: trap code requires trap control")
        if self.control_kind == "trap" and self.trap_code is None:
            raise InputError("SR_TEMPLATE_RESULT: trap control requires a trap code")
        object.__setattr__(self, "reads", _guest_effects(frozenset(self.reads)))
        object.__setattr__(self, "writes", _guest_effects(frozenset(self.writes)))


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
        result = generator(instance, context)
        lines = normalize_flag_lines(result.lines)
        return result if lines == result.lines else replace(result, lines=lines)


# Operations that neither read nor write NZCV and have no control effect.
# Anything else (S forms, compares, MSR, branches, calls, labels, directives
# and unknown spellings) ends a candidate save/restore window.
_NZCV_NEUTRAL_OPS = frozenset(
    "mov movz movk movn mvn add sub and orr eor bic orn eon lsl lsr asr ror "
    "lslv lsrv asrv rorv ubfx sbfx ubfiz sbfiz bfi bfxil bfc extr clz rev rev16 "
    "rev32 rbit uxtb uxth sxtb sxth sxtw mul madd msub mneg umull smull umaddl "
    "smaddl umsubl smsubl umulh smulh udiv sdiv nop ldr ldrb ldrh ldrsb ldrsh "
    "ldrsw ldur ldurb ldurh ldursb ldursh ldursw ldp str strb strh stur sturb "
    "sturh stp".split())
_LOGICAL_TEST = frozenset({"and", "bic"})


def normalize_flag_lines(lines: tuple[str, ...]) -> tuple[str, ...]:
    """Template-core flag cleanups that apply to every generator's output.

    1. An NZCV save ``mrs xS, nzcv`` and its restore ``msr nzcv, xS`` are
       dropped when every line between them is NZCV-neutral and leaves xS
       untouched, and xS is named nowhere else in the body: the restore then
       writes the flags they already hold, and xS (contract scratch) carries
       no value to the next guest PC.
    2. ``and|bic wD, ...`` immediately followed by ``tst wD, wD`` becomes
       ``ands|bics wD, ...``: both set N and Z from wD and clear C and V.
    """
    ops = [parse_line(line) for line in lines]
    removed: set[int] = set()
    for start, op in enumerate(ops):
        if op.kind != "instruction" or op.op != "mrs" or len(op.operands) != 2 \
                or op.operands[1].strip() != "nzcv":
            continue
        saved = op.operands[0].strip()
        number = saved[1:]
        if saved[:1] != "x" or not number.isdigit():
            continue
        names = re.compile(rf"(?<![A-Za-z0-9_])[wx]{number}(?![A-Za-z0-9_])")
        end = None
        for index in range(start + 1, len(ops)):
            other = ops[index]
            if other.kind == "empty":
                continue
            if (other.kind == "instruction" and other.op == "msr"
                    and [part.strip() for part in other.operands] == ["nzcv", saved]):
                end = index
                break
            if (other.kind != "instruction" or other.op not in _NZCV_NEUTRAL_OPS
                    or names.search(",".join(other.operands))):
                break
        if end is None:
            continue
        if any(names.search(",".join(other.operands))
               for index, other in enumerate(ops) if index not in (start, end)):
            continue
        removed |= {start, end}
    output = [line for index, line in enumerate(lines) if index not in removed]
    if not output:
        # Every PC keeps at least one host word (its patch word).
        return tuple(lines)
    index = 0
    while index + 1 < len(output):
        first, second = parse_line(output[index]), parse_line(output[index + 1])
        destination = first.operands[0].strip() if first.operands else ""
        if (first.kind == second.kind == "instruction" and first.op in _LOGICAL_TEST
                and destination[:1] == "w" and len(first.operands) in (3, 4)
                and not (first.op == "bic" and first.operands[2].strip().startswith("#"))
                and second.op == "tst"
                and [part.strip() for part in second.operands] == [destination, destination]):
            output[index:index + 2] = [
                first.leading + first.op + "s" + output[index].strip()[len(first.op):]]
        index += 1
    return tuple(output)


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


def emit_template_error(
    instance: TemplateInstance, context: TemplateContext, error: Exception,
) -> TemplateResult:
    """Retain a fail-closed body while distinguishing an internal template error."""
    return replace(emit_unsupported_trap(instance, context), internal_error=type(error).__name__)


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
