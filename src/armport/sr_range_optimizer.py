"""Range-local post-processing for SR instruction templates (SR-B4).

The pass only rewrites the text of one guest instruction template.  It never
sees a containing function, so labels, control targets, map boundaries, and
trap attribution cannot move across a guest-PC range.  Every matcher is
deliberately fail closed: an unfamiliar spelling or data-flow shape is left
unchanged.
"""

from __future__ import annotations

import re
from functools import lru_cache, wraps
from collections import Counter
from dataclasses import dataclass, replace
from typing import Any, Final, Protocol, Sequence

from .errors import InputError
from .sr_decode import Decoded, Imm, Mem, Reg, UnsupportedEncoding
from .sr_template_core import TemplateContext, TemplateInstance, TemplateResult


SR_RANGE_OPTIMIZER_SCHEMA_VERSION: Final = 1
SR_RANGE_OPTIMIZER_VERSIONS: Final = frozenset({"v1", "v2"})
# Owner's O2 scope: the five most frequent non-control integer/memory
# families. v1 remains the identity authority for every unaffected range.
SR_RANGE_OPTIMIZER_V2_FAMILIES: Final = frozenset({"ldr", "mov", "add", "str", "cmp"})


def read_range_optimizer_report(record, default=None):
    """Read qualification and emission reports published before or after the rename."""
    return record.get("range_optimizer", record.get("peephole", default))


def legacy_optimizer_keywords(function):
    """Keep historical Python entrypoints usable without changing identities."""
    @wraps(function)
    def compatible(*args, **kwargs):
        for old in tuple(kwargs):
            if old == 'peephole' or old.startswith('peephole_'):
                new = old.replace('peephole', 'range_optimizer', 1)
                if new in kwargs:
                    raise InputError('SR_B4_ARGUMENT: optimizer option supplied twice')
                kwargs[new] = kwargs.pop(old)
        return function(*args, **kwargs)
    return compatible

_REGISTER = r"w(?:[0-9]|[12][0-9]|30)"
_LOAD_U32_FIRST = re.compile(
    rf"^movz (?P<reg>{_REGISTER}), #(?P<imm>0x[0-9a-f]+|[0-9]+)"
    r"(?:, lsl #(?P<shift>16))?$",
    re.IGNORECASE,
)
_LOAD_U32_KEEP = re.compile(
    rf"^movk (?P<reg>{_REGISTER}), #(?P<imm>0x[0-9a-f]+|[0-9]+), lsl #16$",
    re.IGNORECASE,
)
_FINAL_MOVE = re.compile(rf"^mov (?P<dst>{_REGISTER}), w4$", re.IGNORECASE)
_MEMORY_X12 = re.compile(
    r"^(?P<op>ldr|ldrb|ldrh|ldrsb|ldrsh|str|strb|strh) "
    rf"(?P<value>{_REGISTER}), \[x12\]$",
    re.IGNORECASE,
)
_ADDRESS = re.compile(
    rf"^(?P<op>add|sub) w8, (?P<base>{_REGISTER}), (?P<offset>{_REGISTER})$",
    re.IGNORECASE,
)
_POST_ADDRESS = re.compile(
    rf"^(?P<op>add|sub) w11, (?P<base>{_REGISTER}), (?P<offset>{_REGISTER})$",
    re.IGNORECASE,
)
_MOVE_REGISTER = re.compile(
    rf"^mov (?P<dst>{_REGISTER}), (?P<src>{_REGISTER})$", re.IGNORECASE,
)
_SHIFT_REGISTER = re.compile(
    rf"^(?P<kind>lsl|lsr|asr) (?P<dst>{_REGISTER}), (?P<src>{_REGISTER}), "
    r"#(?P<amount>[0-9]+)$",
    re.IGNORECASE,
)

_DIRECT_DESTINATION_OPS: Final = frozenset({
    "mov", "movz", "movn", "mvn", "add", "adds", "sub", "subs",
    "and", "ands", "orr", "eor", "bic", "bics", "lsl", "lsr", "asr",
    "ror", "ubfx", "sbfx", "bfi", "bfxil", "clz", "rev", "rev16",
    "rev32", "rbit", "uxtb", "uxth", "sxtb", "sxth", "mul", "madd",
    "msub", "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh",
})
_NZCV_PRESERVING_OPS: Final = frozenset({
    "mov", "movz", "movk", "movn", "mvn", "add", "sub", "and", "orr",
    "eor", "bic", "lsl", "lsr", "asr", "ror", "ubfx", "sbfx", "bfi",
    "bfxil", "clz", "rev", "rev16", "rev32", "rbit", "uxtb", "uxth",
    "sxtb", "sxth", "mul", "madd", "msub", "ldr", "ldrb", "ldrh",
    "ldrsb", "ldrsh", "str", "strb", "strh", "nop", "csel",
})


class _Registry(Protocol):
    def emit(
        self, instance: TemplateInstance, context: TemplateContext,
    ) -> TemplateResult: ...


@dataclass(frozen=True, slots=True)
class RangeOptimizerOutcome:
    result: TemplateResult
    changed: bool
    rules: tuple[str, ...]
    shape: str
    instructions_before: int
    instructions_after: int
    pc_derived_immediates: tuple[int, ...] = ()


class RangeOptimizerTemplateRegistry:
    """Apply one SR-B4 version after a normal template registry emits."""

    def __init__(self, base: _Registry, version: str):
        require_range_optimizer_version(version)
        self._base = base
        self._version = version

    def emit(
        self, instance: TemplateInstance, context: TemplateContext,
    ) -> TemplateResult:
        return self.outcome(instance, context).result

    def outcome(
        self, instance: TemplateInstance, context: TemplateContext,
    ) -> RangeOptimizerOutcome:
        result = self._base.emit(instance, context)
        decoded = _decode(instance, context)
        if decoded is not None and decoded.control is not None:
            instructions = count_instructions(result.lines)
            return RangeOptimizerOutcome(
                result=result,
                changed=False,
                rules=(),
                shape="control",
                instructions_before=instructions,
                instructions_after=instructions,
            )
        return optimize_template(
            result, instance, context, version=self._version,
        )


def qualification_summary(
    cases: Sequence[Any], base: _Registry, *, version: str,
) -> dict[str, Any]:
    """Measure one qualification cohort with accepted exact-PC weights."""

    registry = RangeOptimizerTemplateRegistry(base, version)
    rules: Counter[str] = Counter()
    shapes: Counter[str] = Counter()
    families: Counter[str] = Counter()
    rewritten_instances = rewritten_exact_pcs = 0
    exact_pc_denominator = 0
    identity_preserved = True
    for case in cases:
        weight = int(case.accepted_pc_count)
        exact_pc_denominator += weight
        context = TemplateContext.create(case.instance_id, guest_pc=case.guest_pc)
        original = base.emit(case.template_instance, context)
        outcome = registry.outcome(case.template_instance, context)
        if not outcome.changed:
            identity_preserved = identity_preserved and outcome.result == original
            continue
        rewritten_instances += 1
        rewritten_exact_pcs += weight
        shapes[outcome.shape] += weight
        family = str(case.form_key.get("base_mnemonic", "unknown")).lower()
        families[family] += weight
        for rule in outcome.rules:
            rules[rule] += weight
    if not identity_preserved:
        raise InputError("SR_B4_IDENTITY: an unrewritten qualification template changed")
    return {
        "version": version,
        "exact_pc_denominator": exact_pc_denominator,
        "rewritten": {
            "instances": rewritten_instances,
            "exact_pcs": rewritten_exact_pcs,
        },
        "unrewritten": {
            "instances": len(cases) - rewritten_instances,
            "exact_pcs": exact_pc_denominator - rewritten_exact_pcs,
            "identity_preserved": identity_preserved,
        },
        "rules_exact_pcs": dict(sorted(rules.items())),
        "shapes_exact_pcs": dict(sorted(shapes.items())),
        "families_exact_pcs": dict(sorted(families.items())),
    }


def require_range_optimizer_version(version: str) -> None:
    if version not in SR_RANGE_OPTIMIZER_VERSIONS:
        raise InputError(f"SR_B4_VERSION: unsupported range optimizer version {version!r}")


def optimize_template(
    result: TemplateResult,
    instance: TemplateInstance,
    context: TemplateContext,
    *,
    version: str,
) -> RangeOptimizerOutcome:
    """Rewrite one template without crossing its guest-instruction range."""

    require_range_optimizer_version(version)
    if version == "v2":
        baseline = optimize_template(result, instance, context, version="v1")
        decoded = _decode(instance, context)
        family = str(instance.form_key.get("base_mnemonic", "")).lower()
        # O2's shipped-map cohort predeclares A32. Thumb IT state is absent
        # from that map and has no v2 replay cohort yet; preserve its v1 bytes.
        if instance.isa != "A32" or family not in SR_RANGE_OPTIMIZER_V2_FAMILIES or decoded is None \
                or decoded.control is not None or result.trap_code is not None:
            return baseline
        lines = [line for line in baseline.result.lines
                 if line != "// sr-peephole v1"]
        rewritten, added_rules = _optimize_v2_lines(lines)
        if not added_rules:
            return baseline
        pc_values = baseline.pc_derived_immediates
        if _reads_pc(decoded):
            pc_values = tuple(sorted(set(_constant_values_v2(rewritten))))
        rewritten.append("// sr-range-optimizer v2")
        return replace(
            baseline, result=replace(baseline.result, lines=tuple(rewritten)),
            changed=True, rules=(*baseline.rules, *added_rules),
            instructions_after=count_instructions(rewritten),
            pc_derived_immediates=pc_values,
        )
    original = tuple(result.lines)
    lines = list(original)
    rules: list[str] = []

    lines, applied = _remove_redundant_flags(lines)
    if applied:
        rules.append("R1_flags")
    lines, applied = _collapse_addresses(lines)
    if applied:
        rules.append("R3_addresses")
    lines, applied = _direct_result(lines)
    if applied:
        rules.append("R4_results")
    lines, applied = _fold_constants(lines)
    if applied:
        rules.append("R2_constants")
    # Constant folding can expose a direct-result move, and redirecting a
    # result can in turn expose a shorter constant materialization.
    lines, applied = _direct_result(lines)
    if applied and "R4_results" not in rules:
        rules.append("R4_results")
    lines, applied = _shorten_constants(lines)
    if applied and "R2_constants" not in rules:
        rules.append("R2_constants")

    decoded = _decode(instance, context)
    shape = classify_shape(decoded, instance)
    pc_values: tuple[int, ...] = ()
    if lines != list(original) and _reads_pc(decoded):
        if "R5_pc_constants" not in rules:
            rules.append("R5_pc_constants")
        pc_values = tuple(sorted(set(_constant_values(lines))))

    changed = lines != list(original)
    if changed:
        # The comment is assembler-inert but makes the rewrite version part of
        # the template identity.  Unrewritten templates retain their exact old
        # text and therefore retain their evidence identity.
        lines.append(f"// sr-peephole {version}")
    optimized = replace(result, lines=tuple(lines))
    return RangeOptimizerOutcome(
        result=optimized,
        changed=changed,
        rules=tuple(rules),
        shape=shape,
        instructions_before=count_instructions(original),
        instructions_after=count_instructions(lines),
        pc_derived_immediates=pc_values,
    )


def count_instructions(lines: list[str] | tuple[str, ...]) -> int:
    return sum(bool(_opcode(line)) for line in lines)


def classify_shape(decoded: Decoded | None, instance: TemplateInstance) -> str:
    if decoded is None or decoded.conditional or instance.it_cond is not None:
        return "other"
    mnemonic = decoded.mnemonic.lower()
    memory = next((item for item in decoded.operands if isinstance(item, Mem)), None)
    if mnemonic in {"ldr", "str"} and memory is not None:
        prefix = mnemonic
        if memory.base == 15:
            return f"{prefix}_literal_pc_imm"
        if memory.reg is not None:
            return f"{prefix}_rn_rm"
        if not memory.imm:
            return f"{prefix}_rn"
        return f"{prefix}_rn_imm"
    if mnemonic == "mov" and len(decoded.operands) >= 2:
        if isinstance(decoded.operands[1], Reg):
            return "mov_reg"
        if isinstance(decoded.operands[1], Imm):
            return "mov_imm"
    if mnemonic == "add" and any(isinstance(item, Imm) for item in decoded.operands):
        if any(isinstance(item, Reg) and item.n == 15 for item in decoded.operands):
            return "add_pc_relative"
        return "add_imm"
    if mnemonic == "cmp" and any(isinstance(item, Imm) for item in decoded.operands):
        return "cmp_imm"
    return mnemonic or "other"


def _decode(instance: TemplateInstance, context: TemplateContext) -> Decoded | None:
    try:
        return context.decode(instance)
    except UnsupportedEncoding:
        return None


def _reads_pc(decoded: Decoded | None) -> bool:
    if decoded is None:
        return False
    return any(
        (isinstance(item, Reg) and item.n == 15)
        or (isinstance(item, Mem) and item.base == 15)
        for item in decoded.operands
    )


def _opcode(line: str) -> str:
    text = line.split("//", 1)[0].strip().lower()
    if not text or text.startswith(".") or text.endswith(":"):
        return ""
    return text.split(None, 1)[0]


def _remove_redundant_flags(lines: list[str]) -> tuple[list[str], bool]:
    save = "mrs x14, nzcv"
    restore = "msr nzcv, x14"
    saves = [index for index, line in enumerate(lines) if line.lower() == save]
    restores = [index for index, line in enumerate(lines) if line.lower() == restore]
    if len(saves) != 1:
        return lines, False
    start = saves[0]
    if not restores:
        if all("x14" not in line.lower() for line in lines[start + 1:]):
            return lines[:start] + lines[start + 1:], True
        return lines, False
    if len(restores) != 1 or restores[0] <= start:
        return lines, False
    end = restores[0]
    middle = lines[start + 1:end]
    if any("x14" in line.lower() for line in middle):
        return lines, False
    if any(_opcode(line) not in _NZCV_PRESERVING_OPS for line in middle):
        return lines, False
    return lines[:start] + middle + lines[end + 1:], True


def _direct_result(lines: list[str]) -> tuple[list[str], bool]:
    if not lines:
        return lines, False
    final = _FINAL_MOVE.fullmatch(lines[-1])
    if final is None or final.group("dst").lower() == "w4":
        return lines, False
    destination = final.group("dst").lower()
    producers = []
    for index, line in enumerate(lines[:-1]):
        operands = line.strip().split(None, 1)
        if len(operands) != 2 or operands[0].lower() not in _DIRECT_DESTINATION_OPS:
            continue
        first = operands[1].split(",", 1)[0].strip().lower()
        if first == "w4":
            producers.append(index)
    if len(producers) != 1:
        return lines, False
    producer = producers[0]
    if any(re.search(r"(?<![a-z0-9_])w4(?![a-z0-9_])", line, re.I)
           for line in lines[producer + 1:-1]):
        return lines, False
    destination_pattern = re.compile(
        rf"(?<![a-z0-9_]){re.escape(destination)}(?![a-z0-9_])", re.I,
    )
    if any(destination_pattern.search(line) for line in lines[producer + 1:-1]):
        # The destination may be a live source for a post-access writeback or
        # another continuation. Writing it in the producer would clobber that
        # value before the original final move occurred.
        return lines, False
    rewritten = list(lines)
    rewritten[producer] = re.sub(
        r"^(\S+) w4(?=,|$)", rf"\1 {destination}", rewritten[producer], count=1,
        flags=re.IGNORECASE,
    )
    del rewritten[-1]
    return rewritten, True


def _collapse_addresses(lines: list[str]) -> tuple[list[str], bool]:
    rewritten = list(lines)
    changed = False
    index = 0
    while index < len(rewritten):
        memory = _MEMORY_X12.fullmatch(rewritten[index])
        if memory is None or index == 0 or rewritten[index - 1].lower() != "add x12, x28, w8, uxtw":
            index += 1
            continue
        # Post-index: old base addresses the access and w11 carries writeback.
        if index >= 3:
            post = _POST_ADDRESS.fullmatch(rewritten[index - 2])
            old = _MOVE_REGISTER.fullmatch(rewritten[index - 3])
            if post is not None and old is not None and old.group("dst").lower() == "w8" \
                    and old.group("src").lower() == post.group("base").lower() \
                    and index + 1 < len(rewritten):
                commit = _MOVE_REGISTER.fullmatch(rewritten[index + 1])
                if commit is not None and commit.group("src").lower() == "w11":
                    start, expression = _address_expression(
                        rewritten, index - 3, post.group("offset").lower(),
                        post.group("base").lower(), post.group("op").lower(),
                        post.group("base").lower(),
                    )
                    if expression is not None and len(expression) == 1:
                        access = _memory_with_index(memory, post.group("base").lower())
                        update = expression[0].replace(
                            "w8,", commit.group("dst").lower() + ",", 1,
                        )
                        rewritten[start:index + 2] = [access, update]
                        changed = True
                        index = start + 2
                        continue
        address = _ADDRESS.fullmatch(rewritten[index - 2]) if index >= 2 else None
        if address is None:
            index += 1
            continue
        writeback = None
        if index + 1 < len(rewritten):
            candidate = _MOVE_REGISTER.fullmatch(rewritten[index + 1])
            if candidate is not None and candidate.group("src").lower() == "w8":
                writeback = candidate.group("dst").lower()
        if writeback is None and any(
            re.search(r"(?<![a-z0-9_])x12(?![a-z0-9_])", line, re.I)
            for line in rewritten[index + 1:]
        ):
            # The address temporary is shared by multi-register forms. Keep
            # the original sequence when a later access still consumes x12.
            index += 1
            continue
        # The source templates deliberately commit writeback after the access
        # so an address fault has the established architectural register
        # state. Keep that ordering while removing only the x12 materialization.
        start, expression = _address_expression(
            rewritten, index - 2, address.group("offset").lower(),
            address.group("base").lower(), address.group("op").lower(),
            "w8",
        )
        if expression is None:
            index += 1
            continue
        target = "w8"
        if writeback is None and expression == (f"mov w8, {address.group('base').lower()}",):
            target = address.group("base").lower()
            expression = ()
        access = _memory_with_index(memory, target)
        replacement = [*expression, access]
        if writeback is not None:
            replacement.append(rewritten[index + 1])
        end = index + 2 if writeback is not None else index + 1
        rewritten[start:end] = replacement
        changed = True
        index = start + len(replacement)
    return rewritten, changed


def _address_expression(
    lines: list[str], arithmetic_index: int, offset: str, base: str,
    operation: str, destination: str,
) -> tuple[int, tuple[str, ...] | None]:
    """Return the first consumed line and one exact 32-bit address expression."""

    offset_constant = _constant_ending_at(lines, arithmetic_index, offset)
    offset_register = _register_definition_ending_at(lines, arithmetic_index, offset)
    start = arithmetic_index
    if offset_constant is not None:
        start, value = offset_constant
        base_constant = _constant_ending_at(lines, start, base)
        if base_constant is not None:
            base_start, base_value = base_constant
            combined = (
                base_value + value if operation == "add" else base_value - value
            ) & 0xFFFF_FFFF
            materialized = _shortest_move(destination, combined)
            return base_start, materialized
        if value == 0:
            if destination == base:
                return start, ()
            return start, (f"mov {destination}, {base}",)
        if _addsub_immediate(value):
            return start, (f"{operation} {destination}, {base}, #{value}",)
        return arithmetic_index, None
    if offset_register is not None:
        start, source, suffix = offset_register
        return start, (f"{operation} {destination}, {base}, {source}{suffix}",)
    return arithmetic_index, None


def _constant_ending_at(
    lines: list[str], end: int, register: str,
) -> tuple[int, int] | None:
    if end >= 2:
        first = _LOAD_U32_FIRST.fullmatch(lines[end - 2])
        keep = _LOAD_U32_KEEP.fullmatch(lines[end - 1])
        if first is not None and keep is not None \
                and first.group("reg").lower() == register \
                and keep.group("reg").lower() == register:
            low = int(first.group("imm"), 0)
            first_shift = int(first.group("shift") or 0)
            value = (low << first_shift) & 0xFFFF_FFFF
            value = (value & 0xFFFF) | ((int(keep.group("imm"), 0) & 0xFFFF) << 16)
            return end - 2, value
    if end >= 1:
        first = _LOAD_U32_FIRST.fullmatch(lines[end - 1])
        if first is not None and first.group("reg").lower() == register:
            return end - 1, (
                int(first.group("imm"), 0) << int(first.group("shift") or 0)
            ) & 0xFFFF_FFFF
    return None


def _register_definition_ending_at(
    lines: list[str], end: int, register: str,
) -> tuple[int, str, str] | None:
    if end < 1:
        return None
    move = _MOVE_REGISTER.fullmatch(lines[end - 1])
    if move is not None and move.group("dst").lower() == register:
        return end - 1, move.group("src").lower(), ""
    shift = _SHIFT_REGISTER.fullmatch(lines[end - 1])
    if shift is not None and shift.group("dst").lower() == register:
        amount = int(shift.group("amount"))
        if 0 <= amount <= 31:
            return (
                end - 1, shift.group("src").lower(),
                f", {shift.group('kind').lower()} #{amount}",
            )
    return None


def _memory_with_index(match: re.Match[str], index: str) -> str:
    return f"{match.group('op').lower()} {match.group('value').lower()}, [x28, {index}, uxtw]"


def _fold_constants(lines: list[str]) -> tuple[list[str], bool]:
    rewritten = list(lines)
    changed = False
    index = 0
    while index + 2 < len(rewritten):
        first = _LOAD_U32_FIRST.fullmatch(rewritten[index])
        keep = _LOAD_U32_KEEP.fullmatch(rewritten[index + 1])
        if first is None or keep is None or first.group("reg").lower() != keep.group("reg").lower():
            index += 1
            continue
        register = first.group("reg").lower()
        parsed = _constant_ending_at(rewritten, index + 2, register)
        assert parsed is not None
        value = parsed[1]
        consumer = rewritten[index + 2]
        replacement = _fold_consumer(consumer, register, value)
        if replacement is None:
            index += 1
            continue
        # Do not propagate a value whose temporary has another use.
        pattern = re.compile(rf"(?<![a-z0-9_]){register}(?![a-z0-9_])", re.I)
        if any(pattern.search(line) for line in rewritten[index + 3:]):
            index += 1
            continue
        rewritten[index:index + 3] = replacement
        changed = True
        index += len(replacement)
    return rewritten, changed


def _fold_consumer(line: str, register: str, value: int) -> list[str] | None:
    move = _MOVE_REGISTER.fullmatch(line)
    if move is not None and move.group("src").lower() == register:
        return list(_shortest_move(move.group("dst").lower(), value))
    parts = line.replace(",", " ").split()
    if len(parts) != 4:
        return None
    opcode, destination, left, right = (part.lower() for part in parts)
    if opcode == "add" and left == register and right != register:
        left, right = right, left
    if right != register:
        return None
    if opcode in {"add", "sub", "adds", "subs"} and _addsub_immediate(value):
        if opcode == "subs" and destination == "wzr":
            return [f"cmp {left}, #{value}"]
        if opcode == "adds" and destination == "wzr":
            return [f"cmn {left}, #{value}"]
        return [f"{opcode} {destination}, {left}, #{value}"]
    if opcode in {"and", "ands", "orr", "eor"} and _logical_immediate(value):
        return [f"{opcode} {destination}, {left}, #0x{value:08x}"]
    return None


def _shorten_constants(lines: list[str]) -> tuple[list[str], bool]:
    rewritten = list(lines)
    changed = False
    index = 0
    while index + 1 < len(rewritten):
        first = _LOAD_U32_FIRST.fullmatch(rewritten[index])
        keep = _LOAD_U32_KEEP.fullmatch(rewritten[index + 1])
        if first is None or keep is None or first.group("reg").lower() != keep.group("reg").lower():
            index += 1
            continue
        register = first.group("reg").lower()
        parsed = _constant_ending_at(rewritten, index + 2, register)
        assert parsed is not None
        replacement = list(_shortest_move(register, parsed[1]))
        if len(replacement) < 2:
            rewritten[index:index + 2] = replacement
            changed = True
        index += len(replacement)
    return rewritten, changed


def _shortest_move(register: str, value: int) -> tuple[str, ...]:
    value &= 0xFFFF_FFFF
    low = value & 0xFFFF
    high = value >> 16
    if high == 0:
        return (f"movz {register}, #{low}",)
    if low == 0:
        return (f"movz {register}, #{high}, lsl #16",)
    if high == 0xFFFF:
        return (f"movn {register}, #{(~low) & 0xFFFF}",)
    if low == 0xFFFF:
        return (f"movn {register}, #{(~high) & 0xFFFF}, lsl #16",)
    return (
        f"movz {register}, #{low}",
        f"movk {register}, #{high}, lsl #16",
    )


def _constant_values(lines: list[str]) -> list[int]:
    values: list[int] = []
    for index, line in enumerate(lines):
        first = _LOAD_U32_FIRST.fullmatch(line)
        if first is None:
            continue
        parsed = (
            _constant_ending_at(lines, index + 2, first.group("reg").lower())
            if index + 1 < len(lines) else None
        )
        if parsed is not None:
            values.append(parsed[1])
            continue
        values.append(
            (int(first.group("imm"), 0) << int(first.group("shift") or 0))
            & 0xFFFF_FFFF
        )
    return values


def _constant_values_v2(lines: list[str]) -> list[int]:
    # Keep the v1 parser and its metadata identities frozen. v2 can replace
    # MOVZ/MOVK with a logical-immediate move; retain its PC-derived value.
    values = _constant_values(lines)
    for line in lines:
        match = re.fullmatch(rf"orr {_REGISTER}, wzr, #(0x[0-9a-f]+|[0-9]+)", line, re.I)
        if match is not None:
            values.append(int(match.group(1), 0) & 0xFFFF_FFFF)
    return values


def _addsub_immediate(value: int) -> bool:
    return 0 <= value <= 0xFFF or (
        value & 0xFFF == 0 and 0 <= (value >> 12) <= 0xFFF
    )


def _logical_immediate(value: int) -> bool:
    value &= 0xFFFF_FFFF
    return value in _logical_immediate_values()


@lru_cache(maxsize=1)
def _logical_immediate_values() -> frozenset[int]:
    """Enumerate the same A64 bitmasks once, avoiding per-PC brute force."""
    values: set[int] = set()
    for width in (2, 4, 8, 16, 32):
        mask = (1 << width) - 1
        for ones in range(1, width):
            base = (1 << ones) - 1
            for rotation in range(width):
                element = ((base >> rotation) | (base << (width - rotation))) & mask
                repeated = 0
                for offset in range(0, 32, width):
                    repeated |= element << offset
                values.add(repeated)
    return frozenset(values)


# Closed instruction vocabulary: a new instruction or control-flow edge is
# never silently treated as a pure operation. Memory operations remain in
# place even when their result is dead, preserving faults and access order.
_V2_PURE_OPS: Final = frozenset({
    "mov", "movz", "movn", "movk", "mvn", "add", "sub", "and", "orr",
    "eor", "bic", "lsl", "lsr", "asr", "ror", "ubfx", "sbfx", "bfi",
    "bfxil", "clz", "rev", "rev16", "rbit", "uxtb", "uxth", "sxtb",
    "sxth", "mul", "madd", "msub", "csel",
})
_V2_LINEAR_OPS: Final = _V2_PURE_OPS | frozenset({
    "mrs", "msr", "adds", "subs", "ands", "bics", "cmp", "cmn", "tst",
    "adc", "adcs", "sbc", "sbcs", "cset", "cinc", "csinc", "csinv",
    "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "str", "strb", "strh", "nop",
})
_V2_REG_TOKEN: Final = re.compile(r"(?<![a-z0-9_])[wx]([0-9]|[12][0-9]|30)(?![a-z0-9_])", re.I)
# Transfer scratch is deliberately live at exit. Guest registers, pinned
# state, the host frame and w10 are never candidates for dead-write removal.
_V2_DEAD_SCRATCH: Final = frozenset({4, 5, 6, 7, 8, 11, 12, 13, 14})
_V2_BINARY: Final = re.compile(
    rf"^(?P<op>add|adds|sub|subs|and|ands|orr|eor|bic|bics) "
    rf"(?P<dst>{_REGISTER}|wzr), (?P<left>{_REGISTER}|wzr), "
    rf"(?P<right>{_REGISTER})$", re.I,
)


def _v2_linear(lines: Sequence[str]) -> bool:
    return all(not line.strip() or line.strip().startswith("//")
               or _opcode(line) in _V2_LINEAR_OPS for line in lines)


def _remove_dead_scratch(lines: list[str]) -> tuple[list[str], bool]:
    if not _v2_linear(lines):
        return lines, False
    live = set(range(31)) - _V2_DEAD_SCRATCH
    kept: list[str] = []
    for line in reversed(lines):
        opcode = _opcode(line)
        registers = {int(match.group(1)) for match in _V2_REG_TOKEN.finditer(line)}
        destination = re.match(r"^\S+ [wx](\d+)(?=,|$)", line, re.I)
        if opcode in _V2_PURE_OPS and destination is not None:
            register = int(destination.group(1))
            if register in _V2_DEAD_SCRATCH and register not in live:
                continue
            live.discard(register)
            # A destination used again as a source must remain live. movk
            # and insert-bitfield operations also consume their old value.
            operands = line.split(None, 1)[1].split(",", 1)
            reads = set()
            if len(operands) == 2:
                reads = {int(m.group(1)) for m in _V2_REG_TOKEN.finditer(operands[1])}
            if opcode in {"movk", "bfi", "bfxil"}:
                reads.add(register)
            live.update(reads)
        else:
            # Non-pure instructions are retained and conservatively mark all
            # their register operands live, including x/w aliases.
            live.update(registers)
        kept.append(line)
    rewritten = list(reversed(kept))
    return rewritten, rewritten != lines


def _fold_shift_operands(lines: list[str]) -> tuple[list[str], bool]:
    if not _v2_linear(lines):
        return lines, False
    rewritten = list(lines)
    index = 0
    while index + 1 < len(rewritten):
        shift = _SHIFT_REGISTER.fullmatch(rewritten[index])
        consumer = _V2_BINARY.fullmatch(rewritten[index + 1])
        if shift is None or consumer is None:
            index += 1
            continue
        temporary = shift.group("dst").lower()
        number = int(temporary[1:])
        # Only disposable scratch, a sole RHS use, and an encodable 32-bit
        # shift. The arithmetic encodings support LSL/LSR/ASR, not ROR.
        if number not in _V2_DEAD_SCRATCH \
                or consumer.group("right").lower() != temporary \
                or consumer.group("left").lower() == temporary \
                or not 0 <= int(shift.group("amount")) <= 31 \
                or any(number == int(m.group(1))
                       for line in rewritten[index + 2:]
                       for m in _V2_REG_TOKEN.finditer(line)):
            index += 1
            continue
        rewritten[index:index + 2] = [
            f"{consumer.group('op').lower()} {consumer.group('dst').lower()}, "
            f"{consumer.group('left').lower()}, {shift.group('src').lower()}, "
            f"{shift.group('kind').lower()} #{int(shift.group('amount'))}"
        ]
        index += 1
    return rewritten, rewritten != lines


def _fold_short_constants(lines: list[str]) -> tuple[list[str], bool]:
    if not _v2_linear(lines):
        return lines, False
    rewritten = list(lines)
    index = 0
    while index + 1 < len(rewritten):
        first = _LOAD_U32_FIRST.fullmatch(rewritten[index])
        if first is None:
            index += 1
            continue
        register = first.group("reg").lower()
        number = int(register[1:])
        if number not in _V2_DEAD_SCRATCH:
            index += 1
            continue
        parsed = _constant_ending_at(rewritten, index + 1, register)
        assert parsed is not None
        replacement = _fold_consumer(rewritten[index + 1], register, parsed[1])
        if replacement is None or any(
            number == int(m.group(1)) for line in rewritten[index + 2:]
            for m in _V2_REG_TOKEN.finditer(line)
        ):
            index += 1
            continue
        # The consumer must not also read the constant as its other operand.
        binary = _V2_BINARY.fullmatch(rewritten[index + 1])
        if binary is not None and binary.group("left").lower() == register:
            index += 1
            continue
        rewritten[index:index + 2] = replacement
        index += len(replacement)
    return rewritten, rewritten != lines


def _logical_moves(lines: list[str]) -> tuple[list[str], bool]:
    if not _v2_linear(lines):
        return lines, False
    rewritten = list(lines)
    index = 0
    while index + 1 < len(rewritten):
        first = _LOAD_U32_FIRST.fullmatch(rewritten[index])
        keep = _LOAD_U32_KEEP.fullmatch(rewritten[index + 1])
        if first is None or keep is None \
                or first.group("reg").lower() != keep.group("reg").lower():
            index += 1
            continue
        register = first.group("reg").lower()
        parsed = _constant_ending_at(rewritten, index + 2, register)
        assert parsed is not None
        if _logical_immediate(parsed[1]):
            rewritten[index:index + 2] = [f"orr {register}, wzr, #0x{parsed[1]:08x}"]
        index += 1
    return rewritten, rewritten != lines


def _conditional_register_moves(lines: list[str]) -> tuple[list[str], bool]:
    if not _v2_linear(lines):
        return lines, False
    rewritten = list(lines)
    index = 0
    select = re.compile(
        rf"^csel (?P<dst>{_REGISTER}), (?P<value>{_REGISTER}), "
        rf"(?P<old>{_REGISTER}), (?P<cond>eq|ne|cs|cc|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)$", re.I,
    )
    while index + 1 < len(rewritten):
        move = _MOVE_REGISTER.fullmatch(rewritten[index])
        consumer = select.fullmatch(rewritten[index + 1])
        if move is None or consumer is None:
            index += 1
            continue
        temporary = move.group("dst").lower()
        number = int(temporary[1:])
        if number not in _V2_DEAD_SCRATCH \
                or consumer.group("value").lower() != temporary \
                or consumer.group("old").lower() == temporary \
                or any(number == int(m.group(1)) for line in rewritten[index + 2:]
                       for m in _V2_REG_TOKEN.finditer(line)):
            index += 1
            continue
        rewritten[index:index + 2] = [
            f"csel {consumer.group('dst').lower()}, {move.group('src').lower()}, "
            f"{consumer.group('old').lower()}, {consumer.group('cond').lower()}"
        ]
        index += 1
    return rewritten, rewritten != lines


def _optimize_v2_lines(lines: list[str]) -> tuple[list[str], tuple[str, ...]]:
    rules: list[str] = []
    for name, rewrite in (
        ("R6_dead_scratch", _remove_dead_scratch),
        ("R7_shift_operands", _fold_shift_operands),
        ("R8_short_constants", _fold_short_constants),
        ("R9_logical_moves", _logical_moves),
        ("R10_conditional_moves", _conditional_register_moves),
    ):
        lines, changed = rewrite(lines)
        if changed:
            rules.append(name)
    return lines, tuple(rules)
