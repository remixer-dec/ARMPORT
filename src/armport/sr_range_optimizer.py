"""Range-local post-processing for SR instruction templates (SR-B4).

The pass only rewrites the text of one guest instruction template.  It never
sees a containing function, so labels, control targets, map boundaries, and
trap attribution cannot move across a guest-PC range.  Every matcher is
deliberately fail closed: an unfamiliar spelling or data-flow shape is left
unchanged.
"""

from __future__ import annotations

from functools import lru_cache, wraps
from collections import Counter
from dataclasses import dataclass, replace
from typing import Any, Final, Protocol, Sequence

from .errors import InputError
from .sr_a64 import (
    MERGING_OPS, Imm as Imm64, Inst, Mem as Mem64, Reg as Reg64, Shift as Shift64,
    flags_restored, flags_saved, has_immediate, host_registers, is_core, is_gpr, is_word,
    make, parse,
)
from .sr_decode import Decoded, Imm, Mem, Reg, UnsupportedEncoding
from .sr_host_ir import numbered_registers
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

_W4: Final = Reg64("w", 4)
_W8: Final = Reg64("w", 8)
_W11: Final = Reg64("w", 11)
_HIGH_HALF: Final = Shift64("lsl", 16, "lsl #16")
_WORD_ACCESSES: Final = frozenset({
    "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "str", "strb", "strh",
})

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
            pc_values = tuple(sorted(set(_constant_values_v2(list(map(parse, rewritten))))))
        rewritten.append("// sr-range-optimizer v2")
        return replace(
            baseline, result=replace(baseline.result, lines=tuple(rewritten)),
            changed=True, rules=(*baseline.rules, *added_rules),
            instructions_after=count_instructions(rewritten),
            pc_derived_immediates=pc_values,
        )
    original = tuple(result.lines)
    insts = list(map(parse, original))
    rules: list[str] = []

    for name, rewrite in _V1_PASSES:
        insts, applied = rewrite(insts)
        if applied and name not in rules:
            rules.append(name)

    decoded = _decode(instance, context)
    shape = classify_shape(decoded, instance)
    pc_values: tuple[int, ...] = ()
    lines = [inst.text for inst in insts]
    changed = lines != list(original)
    if changed and _reads_pc(decoded):
        rules.append("R5_pc_constants")
        pc_values = tuple(sorted(set(_constant_values(insts))))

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


def _names(inst: Inst, register: Reg64) -> bool:
    """Whether a line names this register in this width."""
    return (register.kind, register.number) in numbered_registers(inst.code)


def _remove_redundant_flags(lines: list[Inst]) -> tuple[list[Inst], bool]:
    saves = [index for index, inst in enumerate(lines) if flags_saved(inst) == 14]
    restores = [index for index, inst in enumerate(lines) if flags_restored(inst) == 14]
    if len(saves) != 1:
        return lines, False
    start = saves[0]
    if not restores:
        if all(14 not in inst.registers for inst in lines[start + 1:]):
            return lines[:start] + lines[start + 1:], True
        return lines, False
    if len(restores) != 1 or restores[0] <= start:
        return lines, False
    end = restores[0]
    middle = lines[start + 1:end]
    if any(14 in inst.registers or inst.op not in _NZCV_PRESERVING_OPS for inst in middle):
        return lines, False
    return lines[:start] + middle + lines[end + 1:], True


def _word_move(inst: Inst) -> tuple[Reg64, Reg64] | None:
    """(destination, source) of ``mov wD, wS``."""
    if inst.op == "mov" and len(inst.args) == 2 and is_word(*inst.args):
        return inst.args
    return None


def _direct_result(lines: list[Inst]) -> tuple[list[Inst], bool]:
    final = _word_move(lines[-1]) if lines else None
    if final is None or final[1] != _W4 or final[0] == _W4:
        return lines, False
    destination = final[0]
    producers = [
        index for index, inst in enumerate(lines[:-1])
        if inst.op in _DIRECT_DESTINATION_OPS and inst.args and inst.args[0] == _W4
    ]
    if len(producers) != 1:
        return lines, False
    producer = producers[0]
    # The destination may be a live source for a post-access writeback or
    # another continuation. Writing it in the producer would clobber that
    # value before the original final move occurred.
    if any(_names(inst, _W4) or _names(inst, destination)
           for inst in lines[producer + 1:-1]):
        return lines, False
    inst = lines[producer]
    return [*lines[:producer], make(inst.op, destination, *inst.args[1:]),
            *lines[producer + 1:-1]], True


def _word_access(inst: Inst) -> bool:
    """An access through the materialized address: ``op wV, [x12]``."""
    return (inst.op in _WORD_ACCESSES and len(inst.args) == 2 and is_word(inst.args[0])
            and type(inst.args[1]) is Mem64 and inst.args[1].text == "[x12]")


def _address_sum(inst: Inst, destination: Reg64) -> bool:
    """``add|sub destination, wBase, wOffset``."""
    return (inst.op in {"add", "sub"} and len(inst.args) == 3
            and inst.args[0] == destination and is_word(*inst.args[1:]))


def _guest_access(inst: Inst, index: Reg64) -> Inst:
    return make(inst.op, inst.args[0], f"[x28, {index.text}, uxtw]")


def _collapse_addresses(lines: list[Inst]) -> tuple[list[Inst], bool]:
    rewritten = list(lines)
    changed = False
    index = 0
    while index < len(rewritten):
        memory = rewritten[index]
        if index < 2 or not _word_access(memory) \
                or rewritten[index - 1].code != "add x12, x28, w8, uxtw":
            index += 1
            continue
        arithmetic = rewritten[index - 2]
        after = _word_move(rewritten[index + 1]) if index + 1 < len(rewritten) else None
        # Post-index: old base addresses the access and w11 carries writeback.
        if index >= 3 and after is not None and after[1] == _W11 \
                and _address_sum(arithmetic, _W11):
            base, offset = arithmetic.args[1:]
            if offset != _W8 and _word_move(rewritten[index - 3]) == (_W8, base):
                start, expression = _address_expression(
                    rewritten, index - 3, offset, base, arithmetic.op, after[0],
                )
                if expression is not None and len(expression) == 1:
                    rewritten[start:index + 2] = [_guest_access(memory, base), *expression]
                    changed = True
                    index = start + 2
                    continue
        if not _address_sum(arithmetic, _W8):
            index += 1
            continue
        writeback = after is not None and after[1] == _W8
        if not writeback and any(
            _names(inst, Reg64("x", 12)) for inst in rewritten[index + 1:]
        ):
            # The address temporary is shared by multi-register forms. Keep
            # the original sequence when a later access still consumes x12.
            index += 1
            continue
        # The source templates deliberately commit writeback after the access
        # so an address fault has the established architectural register
        # state. Keep that ordering while removing only the x12 materialization.
        base, offset = arithmetic.args[1:]
        start, expression = _address_expression(
            rewritten, index - 2, offset, base, arithmetic.op, _W8,
        )
        if expression is None:
            index += 1
            continue
        target = _W8
        if not writeback and len(expression) == 1 and _word_move(expression[0]) == (_W8, base):
            target = base
            expression = ()
        replacement = [*expression, _guest_access(memory, target)]
        if writeback:
            replacement.append(rewritten[index + 1])
        rewritten[start:index + 2 if writeback else index + 1] = replacement
        changed = True
        index = start + len(replacement)
    return rewritten, changed


def _address_expression(
    lines: list[Inst], arithmetic_index: int, offset: Reg64, base: Reg64,
    operation: str, destination: Reg64,
) -> tuple[int, tuple[Inst, ...] | None]:
    """Return the first consumed line and one exact 32-bit address expression."""

    offset_constant = _constant_ending_at(lines, arithmetic_index, offset)
    if offset_constant is not None:
        start, value = offset_constant
        base_constant = _constant_ending_at(lines, start, base)
        if base_constant is not None:
            base_start, base_value = base_constant
            combined = base_value + value if operation == "add" else base_value - value
            return base_start, _constant_move(destination, combined)
        if value == 0:
            return start, () if destination == base else (make("mov", destination, base),)
        if _addsub_immediate(value):
            return start, (make(operation, destination, base, f"#{value}"),)
        return arithmetic_index, None
    definition = lines[arithmetic_index - 1] if arithmetic_index >= 1 else None
    if definition is not None and definition.args and definition.args[0] == offset:
        if _word_move(definition) is not None:
            return arithmetic_index - 1, (
                make(operation, destination, base, definition.args[1]),
            )
        if _word_shift(definition):
            return arithmetic_index - 1, (
                make(operation, destination, base, *_shifted_operand(definition)),
            )
    return arithmetic_index, None


def _word_shift(inst: Inst) -> bool:
    """``lsl|lsr|asr wD, wS, #0..31``."""
    return (inst.op in {"lsl", "lsr", "asr"} and has_immediate(inst, 2)
            and is_word(*inst.args[:2]) and 0 <= inst.args[2].value <= 31)


def _shifted_operand(inst: Inst) -> tuple[Reg64, str]:
    return inst.args[1], f"{inst.op} #{inst.args[2].value}"


def _constant_low(inst: Inst) -> tuple[Reg64, int] | None:
    """(register, value) of ``movz wD, #imm{, lsl #16}``."""
    args = inst.args
    if inst.op != "movz" or len(args) not in {2, 3} or not is_word(args[0]) \
            or type(args[1]) is not Imm64 or args[1].value < 0 \
            or len(args) == 3 and args[2] != _HIGH_HALF:
        return None
    return args[0], args[1].value << (16 if len(args) == 3 else 0) & 0xFFFF_FFFF


def _constant_high(inst: Inst) -> tuple[Reg64, int] | None:
    """(register, upper half) of ``movk wD, #imm, lsl #16``."""
    args = inst.args
    if inst.op != "movk" or len(args) != 3 or not is_word(args[0]) \
            or type(args[1]) is not Imm64 or args[1].value < 0 or args[2] != _HIGH_HALF:
        return None
    return args[0], args[1].value & 0xFFFF


def _constant_pair(lines: list[Inst], index: int) -> tuple[Reg64, int] | None:
    """(register, value) of the movz/movk pair starting at ``index``."""
    if index < 0 or index + 1 >= len(lines):
        return None
    first, keep = _constant_low(lines[index]), _constant_high(lines[index + 1])
    if first is None or keep is None or first[0] != keep[0]:
        return None
    return first[0], first[1] & 0xFFFF | keep[1] << 16


def _constant_ending_at(
    lines: list[Inst], end: int, register: Reg64,
) -> tuple[int, int] | None:
    pair = _constant_pair(lines, end - 2)
    if pair is not None and pair[0] == register:
        return end - 2, pair[1]
    single = _constant_low(lines[end - 1]) if end >= 1 else None
    if single is not None and single[0] == register:
        return end - 1, single[1]
    return None


def _fold_constants(lines: list[Inst]) -> tuple[list[Inst], bool]:
    rewritten = list(lines)
    changed = False
    index = 0
    while index + 2 < len(rewritten):
        constant = _constant_pair(rewritten, index)
        replacement = None if constant is None else _fold_consumer(rewritten[index + 2], *constant)
        # Do not propagate a value whose temporary has another use.
        if replacement is None or any(
            _names(inst, constant[0]) for inst in rewritten[index + 3:]
        ):
            index += 1
            continue
        rewritten[index:index + 3] = replacement
        changed = True
        index += len(replacement)
    return rewritten, changed


def _fold_consumer(inst: Inst, register: Reg64, value: int) -> tuple[Inst, ...] | None:
    move = _word_move(inst)
    if move is not None and move[1] == register:
        return _constant_move(move[0], value)
    if len(inst.args) != 3:
        return None
    opcode, (destination, left, right) = inst.op, inst.args
    if opcode == "add" and left == register:
        left, right = right, left
    if right != register or left == register or not is_core(destination, left):
        return None
    if opcode in {"add", "sub", "adds", "subs"} and _addsub_immediate(value):
        if opcode in {"adds", "subs"} and destination.zero:
            return (make("cmp" if opcode == "subs" else "cmn", left, f"#{value}"),)
        return (make(opcode, destination, left, f"#{value}"),)
    if opcode in {"and", "ands", "orr", "eor"} and _logical_immediate(value):
        return (make(opcode, destination, left, f"#0x{value:08x}"),)
    return None


def _shorten_constants(lines: list[Inst]) -> tuple[list[Inst], bool]:
    rewritten = list(lines)
    changed = False
    index = 0
    while index + 1 < len(rewritten):
        constant = _constant_pair(rewritten, index)
        if constant is None:
            index += 1
            continue
        replacement = _constant_move(*constant)
        if len(replacement) < 2:
            rewritten[index:index + 2] = replacement
            changed = True
        index += len(replacement)
    return rewritten, changed


def _constant_move(register: Reg64, value: int) -> tuple[Inst, ...]:
    return tuple(map(parse, _shortest_move(register.text, value)))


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


def _constant_values(lines: list[Inst]) -> list[int]:
    values: list[int] = []
    for index, inst in enumerate(lines):
        first = _constant_low(inst)
        if first is None:
            continue
        parsed = (_constant_ending_at(lines, index + 2, first[0])
                  if index + 1 < len(lines) else None)
        values.append(first[1] if parsed is None else parsed[1])
    return values


def _constant_values_v2(lines: list[Inst]) -> list[int]:
    # Keep the v1 parser and its metadata identities frozen. v2 can replace
    # MOVZ/MOVK with a logical-immediate move; retain its PC-derived value.
    return _constant_values(lines) + [
        inst.args[2].value & 0xFFFF_FFFF for inst in lines
        if inst.op == "orr" and has_immediate(inst, 2) and is_word(inst.args[0])
        and inst.args[1] == Reg64("w", 31)
    ]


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
# Transfer scratch is deliberately live at exit. Guest registers, pinned
# state, the host frame and w10 are never candidates for dead-write removal.
_V2_DEAD_SCRATCH: Final = frozenset({4, 5, 6, 7, 8, 11, 12, 13, 14})
_V2_BINARY_OPS: Final = frozenset({
    "add", "adds", "sub", "subs", "and", "ands", "orr", "eor", "bic", "bics",
})


def _v2_linear(lines: Sequence[Inst]) -> bool:
    return all(inst.kind == "empty" or inst.kind == "instruction" and inst.op in _V2_LINEAR_OPS
               for inst in lines)


def _private_temporary(register: Reg64, later: Sequence[Inst]) -> bool:
    """A disposable scratch register no later line names in either width."""
    return (register.number in _V2_DEAD_SCRATCH
            and all(register.number not in inst.registers for inst in later))


def _remove_dead_scratch(lines: list[Inst]) -> tuple[list[Inst], bool]:
    live = set(range(31)) - _V2_DEAD_SCRATCH
    kept: list[Inst] = []
    for inst in reversed(lines):
        if inst.op in _V2_PURE_OPS and is_gpr(inst.args[0]):
            register = inst.args[0].number
            if register in _V2_DEAD_SCRATCH and register not in live:
                continue
            live.discard(register)
            # A destination used again as a source must remain live. movk
            # and insert-bitfield operations also consume their old value.
            for operand in inst.args[1:]:
                live |= host_registers(operand.text)
            if inst.op in MERGING_OPS:
                live.add(register)
        else:
            # Non-pure instructions are retained and conservatively mark all
            # their register operands live, including x/w aliases.
            live |= inst.registers
        kept.append(inst)
    kept.reverse()
    return kept, kept != lines


def _fold_shift_operands(lines: list[Inst]) -> tuple[list[Inst], bool]:
    rewritten = list(lines)
    index = 0
    while index + 1 < len(rewritten):
        shift, consumer = rewritten[index:index + 2]
        # Only disposable scratch, a sole RHS use, and an encodable 32-bit
        # shift. The arithmetic encodings support LSL/LSR/ASR, not ROR.
        if _word_shift(shift) and consumer.op in _V2_BINARY_OPS and len(consumer.args) == 3 \
                and is_core(*consumer.args) and consumer.args[2] == shift.args[0] \
                and consumer.args[1] != shift.args[0] \
                and _private_temporary(shift.args[0], rewritten[index + 2:]):
            rewritten[index:index + 2] = [
                make(consumer.op, *consumer.args[:2], *_shifted_operand(shift)),
            ]
        index += 1
    return rewritten, rewritten != lines


def _fold_short_constants(lines: list[Inst]) -> tuple[list[Inst], bool]:
    rewritten = list(lines)
    index = 0
    while index + 1 < len(rewritten):
        constant, consumer = _constant_low(rewritten[index]), rewritten[index + 1]
        # A three-operand consumer must read the constant only as its last operand.
        if constant is None or not _private_temporary(constant[0], rewritten[index + 2:]) \
                or len(consumer.args) == 3 and consumer.args[1] == constant[0]:
            index += 1
            continue
        replacement = _fold_consumer(consumer, *constant)
        if replacement is None:
            index += 1
            continue
        rewritten[index:index + 2] = replacement
        index += len(replacement)
    return rewritten, rewritten != lines


def _logical_moves(lines: list[Inst]) -> tuple[list[Inst], bool]:
    rewritten = list(lines)
    index = 0
    while index + 1 < len(rewritten):
        constant = _constant_pair(rewritten, index)
        if constant is not None and _logical_immediate(constant[1]):
            rewritten[index:index + 2] = [
                make("orr", constant[0], "wzr", f"#0x{constant[1]:08x}"),
            ]
        index += 1
    return rewritten, rewritten != lines


def _conditional_register_moves(lines: list[Inst]) -> tuple[list[Inst], bool]:
    rewritten = list(lines)
    index = 0
    while index + 1 < len(rewritten):
        move, consumer = _word_move(rewritten[index]), rewritten[index + 1]
        if move is not None and consumer.op == "csel" and len(consumer.args) == 4 \
                and is_word(*consumer.args[:3]) and consumer.args[1] == move[0] \
                and consumer.args[2] != move[0] \
                and _private_temporary(move[0], rewritten[index + 2:]):
            destination, _value, old, condition = consumer.args
            rewritten[index:index + 2] = [make("csel", destination, move[1], old, condition)]
        index += 1
    return rewritten, rewritten != lines


# Constant folding can expose a direct-result move, and redirecting a result
# can in turn expose a shorter constant materialization.
_V1_PASSES: Final = (
    ("R1_flags", _remove_redundant_flags),
    ("R3_addresses", _collapse_addresses),
    ("R4_results", _direct_result),
    ("R2_constants", _fold_constants),
    ("R4_results", _direct_result),
    ("R2_constants", _shorten_constants),
)


def _optimize_v2_lines(lines: Sequence[str]) -> tuple[list[str], tuple[str, ...]]:
    insts = list(map(parse, lines))
    if not _v2_linear(insts):
        return list(lines), ()
    rules: list[str] = []
    for name, rewrite in (
        ("R6_dead_scratch", _remove_dead_scratch),
        ("R7_shift_operands", _fold_shift_operands),
        ("R8_short_constants", _fold_short_constants),
        ("R9_logical_moves", _logical_moves),
        ("R10_conditional_moves", _conditional_register_moves),
    ):
        insts, changed = rewrite(insts)
        if changed:
            rules.append(name)
    return [inst.text for inst in insts], tuple(rules)
