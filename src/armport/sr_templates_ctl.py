"""SR-A8 control-transfer templates, sourced only from ``sr_decode``.

Every control instance is split into two parts:

* the **value part**: every guest-visible effect of the instruction (loads,
  base writeback, the link register ``w10``, and the computed guest target in
  ``w16``).  Its text is identical in qualification and in product code, and it
  is what the device oracle qualifies (AD-9);
* the **transfer**: the host control transfer.  A static transfer carries the
  decoded guest target; a dynamic transfer carries it in ``w16``.  The
  qualification harness binds transfers to capture pads.  The function emitter
  (SR-B1) binds them to local labels, ``sr_f_*`` entries, thunks, dispatch, or
  the return check, and SR-B2 verifies that binding structurally.

Targets are architectural interworking values: bit 0 is set for a Thumb
target.  BXWritePC/LoadWritePC (and ARM-state ALUWritePC) keep the value
unchanged; Thumb BranchWritePC forces bit 0.  A transfer whose static target
is the instruction's own fall-through (``b``/``bl`` to the next instruction)
may be elided when the binding owns that fall-through.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from .sr_contract import GUEST_INDEX_TO_HOST_W
from .sr_decode import (
    Coproc, Decoded, Imm, Mem, Reg, RegList, Shifted, Target, UnsupportedEncoding, decode,
)
from .sr_decode_types import VRegList
from .sr_target_exec import SrLandingPad
from .sr_memory_alignment import memory_alignment_guard
from .sr_template_core import (
    TemplateContext,
    TemplateInstance,
    TemplateRegistry,
    TemplateResult,
    emit_unsupported_trap,
    wrap_condition_skip,
)


SR_CONTROL_TEMPLATE_VERSION: Final = 1
CONTROL_OUTCOME: Final = 4
HARNESS_STATIC_PAD: Final = "sr_land_static"
HARNESS_DYNAMIC_PAD: Final = "sr_land_dynamic"
# Families that SR-A8 owns outright.  PC-destination instances of integer and
# memory families (``add pc``, ``pop {pc}``, ``ldr pc``) are control too; the
# decoder's control record, not the family name, routes them here.
CONTROL_MNEMONICS: Final = ("b", "bl", "blx", "bx", "cbz", "cbnz", "tbb", "tbh")
# Non-control families no earlier card owns.  They are admitted here so every
# census family has exactly one generator.
_COPROCESSOR_MNEMONICS: Final = (
    'cdp', 'mcr', 'mrc', 'mcrr', 'mrrc', 'ldc', 'ldcl', 'stc', 'stcl',
    'cdp2', 'mcr2', 'mrc2', 'mcrr2', 'mrrc2', 'ldc2', 'ldc2l', 'stc2', 'stc2l',
)
# Spin-wait hints keep their AArch64 meaning: guest LDREX/WFE ... DSB/SEV
# lock loops wake on the same host events (and the kernel event stream).
_HINT_MNEMONICS: Final = ("sev", "wfe", "yield")
RESIDUAL_MNEMONICS: Final = ("fldmiax", "fstmiax", "it", "movs", "nop", "udf", *_HINT_MNEMONICS,
                             *(name for name in _COPROCESSOR_MNEMONICS if name != "mrc"))
# The Android AArch32-on-ARMv8 execution profile has no Intel WMMX
# coprocessors (CP0/CP1). VFP CP10/11 and system/debug CP14/15 are deliberately
# excluded: an unimplemented translator form is not an architectural fault.
_ABSENT_COPROCESSORS: Final = frozenset({0, 1})
SR_GUEST_UNDEFINED_BRK: Final = 0x8021
# The ARMv6 barriers, MCR p15, 0, Rt, c7, CRm, opc2 (keyed by CRm and opc2),
# which code built for ARMv6 still uses on ARMv7.
_CP15_BARRIERS: Final = {(10, 5): "dmb sy", (10, 4): "dsb sy", (5, 4): "isb sy"}

_INVERSE: Final = {
    "eq": "ne", "ne": "eq", "cs": "cc", "cc": "cs", "mi": "pl", "pl": "mi",
    "vs": "vc", "vc": "vs", "hi": "ls", "ls": "hi", "ge": "lt", "lt": "ge",
    "gt": "le", "le": "gt",
}
_TRANSFER_KINDS: Final = frozenset({"direct", "direct_call", "indirect", "indirect_call"})


class ControlUnsupported(ValueError):
    """The instance is a control form outside the implemented rules."""


@dataclass(frozen=True, slots=True)
class ControlTemplate:
    isa: str
    guest_pc: int
    size: int
    kind: str  # direct, direct_call, indirect, indirect_call
    source: str  # decoder control kind
    pc_write: str
    condition: str | None
    value: tuple[str, ...]
    static_target: int | None = None
    return_address: int | None = None
    reads: frozenset[str] = frozenset()
    writes: frozenset[str] = frozenset()
    memory_read: bool = False
    register_branch: tuple[str, str] | None = None

    def __post_init__(self) -> None:
        if self.kind not in _TRANSFER_KINDS:
            raise ControlUnsupported(f"unknown transfer kind {self.kind!r}")
        static = self.kind in {"direct", "direct_call"}
        if static != (self.static_target is not None):
            raise ControlUnsupported("static transfers need exactly one static target")
        if self.condition is not None and self.condition not in _INVERSE:
            raise ControlUnsupported(f"invalid condition {self.condition!r}")

    @property
    def fallthrough(self) -> int:
        """The next instruction as an interworking value."""

        return ((self.guest_pc + self.size) & 0xFFFF_FFFF) | int(self.isa != "A32")

    @property
    def elided(self) -> bool:
        return self.static_target is not None and self.static_target == self.fallthrough

    @property
    def dynamic(self) -> bool:
        return self.kind in {"indirect", "indirect_call"}

    @property
    def links(self) -> bool:
        return self.kind in {"direct_call", "indirect_call"}


def decode_instance(instance: TemplateInstance, guest_pc: int) -> Decoded:
    """Decode the exact census bytes, including Thumb IT context."""

    return decode(instance.isa, instance.encoding, guest_pc, instance.it_cond)


def is_control_instance(instance: TemplateInstance, guest_pc: int) -> bool:
    try:
        return decode_instance(instance, guest_pc).control is not None
    except UnsupportedEncoding:
        return False


def control_template(instance: TemplateInstance, context: TemplateContext) -> ControlTemplate:
    """Build the value part and transfer description for one control instance."""

    try:
        decoded = context.decode(instance)
    except UnsupportedEncoding as failure:
        raise ControlUnsupported(str(failure)) from failure
    control = decoded.control
    if control is None:
        raise ControlUnsupported("instance does not write the PC")
    if decoded.unpredictable is not None:
        raise ControlUnsupported(f"UNPREDICTABLE: {decoded.unpredictable}")
    condition = decoded.cond if decoded.cond not in (None, "al") else None
    common = {
        "isa": decoded.isa,
        "guest_pc": decoded.address,
        "size": decoded.size,
        "source": control.kind,
        "pc_write": control.pc_write,
        "condition": condition,
    }
    if control.kind == "compare_branch":
        register, target = decoded.operands
        if (not isinstance(register, Reg) or not isinstance(target, Target)
                or decoded.mnemonic not in {"cbz", "cbnz"}):
            raise ControlUnsupported("invalid register-conditional branch")
        host = GUEST_INDEX_TO_HOST_W[register.n]
        return ControlTemplate(kind="direct", value=(), static_target=target.address | 1,
                               reads=frozenset({host}), register_branch=(decoded.mnemonic, host),
                               **common)
    if control.kind in {"branch", "call"}:
        if control.target is None:
            raise ControlUnsupported("immediate branch has no decoded target")
        target = control.target.address | int(control.target.isa == "thumb")
        if control.kind == "branch":
            return ControlTemplate(kind="direct", value=(), static_target=target, **common)
        if control.return_address is None:
            raise ControlUnsupported("call has no decoded return address")
        return ControlTemplate(
            kind="direct_call",
            value=_load_u32("w10", control.return_address),
            static_target=target,
            return_address=control.return_address,
            writes=frozenset({"w10"}),
            **common,
        )
    if control.kind in {"indirect_branch", "indirect_call"}:
        register = control.target_register
        if register is None:
            raise ControlUnsupported("register branch has no target register")
        if register == 15:
            if control.kind == "indirect_call":
                raise ControlUnsupported("BLX PC is UNPREDICTABLE")
            value = _load_u32("w16", _pc_read(decoded))
            reads: frozenset[str] = frozenset()
        else:
            value = (f"mov w16, {GUEST_INDEX_TO_HOST_W[register]}",)
            reads = frozenset({GUEST_INDEX_TO_HOST_W[register]})
        if control.kind == "indirect_branch":
            return ControlTemplate(kind="indirect", value=value, reads=reads,
                                   writes=frozenset({"w16"}), **common)
        if control.return_address is None:
            raise ControlUnsupported("register call has no decoded return address")
        return ControlTemplate(
            kind="indirect_call",
            value=(*value, *_load_u32("w10", control.return_address)),
            return_address=control.return_address,
            reads=reads,
            writes=frozenset({"w16", "w10"}),
            **common,
        )
    if control.kind == "pc_alu":
        return _pc_alu(decoded, common)
    if control.kind == "pc_load":
        return _pc_load(decoded, common, context)
    if control.kind == "table_branch":
        return _table_branch(decoded, common)
    raise ControlUnsupported(f"unknown control kind {control.kind!r}")


def _table_branch(decoded: Decoded, common: dict[str, object]) -> ControlTemplate:
    memory, = decoded.operands
    if not isinstance(memory, Mem) or memory.reg is None:
        raise ControlUnsupported("table branch needs a register index")
    index = GUEST_INDEX_TO_HOST_W[memory.reg]
    reads = {index}
    lines = list(_load_u32("w16", _pc_read(decoded)))
    base = "w16"
    if memory.base != 15:
        base = GUEST_INDEX_TO_HOST_W[memory.base]
        reads.add(base)
    halfword = decoded.mnemonic == "tbh"
    scaled_index = f"{index}, lsl #1" if halfword else index
    load = "ldrh" if halfword else "ldrb"
    lines.extend((
        f"add w8, {base}, {scaled_index}",
        "add x12, x28, w8, uxtw",
        f"{load} w17, [x12]",
        "add w16, w16, w17, lsl #1",
        "orr w16, w16, #1",
    ))
    return ControlTemplate(kind="indirect", value=tuple(lines), reads=frozenset(reads),
                           writes=frozenset({"w16"}), memory_read=True, **common)


def bind_control(
    template: ControlTemplate,
    transfer: Sequence[str],
    *,
    skip_label: str,
    long_form: bool = False,
    elide_fallthrough: bool = True,
) -> TemplateResult:
    """Compose the value part with one binding's transfer lines."""

    transfer = () if template.elided and elide_fallthrough else tuple(transfer)
    body = (*template.value, *transfer)
    condition = template.condition
    if template.register_branch is not None and body:
        mnemonic, register = template.register_branch
        inverse = "cbnz" if mnemonic == "cbz" else "cbz"
        lines = (f"{inverse} {register}, {skip_label}", *body, f"{skip_label}:")
    elif condition is None:
        lines = body or ("nop",)
    elif (
        not long_form
        and not template.value
        and len(transfer) == 1
        and transfer[0].startswith("b ")
    ):
        lines = (f"b.{condition} {transfer[0][2:].strip()}",)
    elif not body:
        lines = ("nop",)
    else:
        lines = (f"b.{_INVERSE[condition]} {skip_label}", *body, f"{skip_label}:")
    if template.elided:
        control_kind = "fallthrough"
    elif template.links:
        control_kind = "call"
    elif template.dynamic:
        control_kind = "dispatch"
    else:
        control_kind = "branch"
    return TemplateResult(
        lines=lines,
        reads=template.reads | (frozenset({"nzcv"}) if condition else frozenset()),
        writes=template.writes,
        memory_effects=frozenset({"read"}) if template.memory_read else frozenset({"none"}),
        control_kind=control_kind,
    )


def harness_transfer(template: ControlTemplate) -> tuple[tuple[str, ...], tuple[SrLandingPad, ...]]:
    """Qualification binding: every taken transfer lands on one capture pad."""

    if template.elided:
        return (), ()
    instruction = "bl" if template.links else "b"
    if template.dynamic:
        pad = SrLandingPad(HARNESS_DYNAMIC_PAD, CONTROL_OUTCOME, 0, dynamic=True)
    else:
        assert template.static_target is not None
        pad = SrLandingPad(HARNESS_STATIC_PAD, CONTROL_OUTCOME, template.static_target)
    return (f"{instruction} {pad.symbol}",), (pad,)


def harness_binding(
    template: ControlTemplate, instance_id: int
) -> tuple[TemplateResult, tuple[SrLandingPad, ...]]:
    transfer, pads = harness_transfer(template)
    result = bind_control(template, transfer, skip_label=f".Lsr_cond_skip_{instance_id:08x}")
    return result, pads


def control_template_hash(template: ControlTemplate) -> str:
    """Binding-independent identity: the canonical harness text."""

    result, pads = harness_binding(template, 0)
    text = "\n".join((*result.lines, *(line for pad in pads for line in pad.lines()))) + "\n"
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def emit_control_harness(instance: TemplateInstance, context: TemplateContext) -> TemplateResult:
    """Registry generator used by SR-A8 qualification (harness binding)."""

    try:
        template = control_template(instance, context)
    except ControlUnsupported:
        return emit_unsupported_trap(instance, context)
    return harness_binding(template, context.instance_id)[0]


def control_harness_pads(
    instance: TemplateInstance, context: TemplateContext
) -> tuple[SrLandingPad, ...]:
    try:
        template = control_template(instance, context)
    except ControlUnsupported:
        return ()
    return harness_transfer(template)[1]


class ControlHarnessRegistry(TemplateRegistry):
    """Routes decoded control instances to A8 and residual families here."""

    def emit(self, instance: TemplateInstance, context: TemplateContext) -> TemplateResult:
        try:
            control = context.decode(instance).control
        except UnsupportedEncoding:
            control = None
        if control is not None:
            return emit_control_harness(instance, context)
        return super().emit(instance, context)


def control_harness_registry() -> ControlHarnessRegistry:
    registry = ControlHarnessRegistry()
    register_residual_generators(registry)
    return registry


# --------------------------------------------------------------------------
# Residual non-control families
# --------------------------------------------------------------------------


def register_residual_generators(registry: TemplateRegistry) -> None:
    for mnemonic in RESIDUAL_MNEMONICS:
        registry.register(mnemonic, emit_residual)


def emit_guest_undefined(
    instance: TemplateInstance, context: TemplateContext,
) -> TemplateResult | None:
    """Architectural faults only; unknown instructions remain unsupported."""
    try:
        decoded = context.decode(instance)
    except UnsupportedEncoding:
        return None
    if (decoded.mnemonic != instance.form_key.get("base_mnemonic") or
            decoded.control is not None or decoded.unpredictable is not None):
        return None
    if decoded.cond not in (None, "al"):
        # ARM DDI 0406C.d B1.9.2: condition-failed undefined instructions
        # can fault or act as NOP on ARMv7-A. POCO source execution faults.
        # Until the execution contract declares this implementation choice,
        # do not turn a conditional undefined encoding into either behavior.
        return None
    if not (decoded.mnemonic == "udf" or
            (decoded.mnemonic in _COPROCESSOR_MNEMONICS and
             any(isinstance(operand, Coproc) and
                 dict(operand.fields).get("coproc") in _ABSENT_COPROCESSORS
                 for operand in decoded.operands))):
        return None
    for operand in decoded.operands:
        if isinstance(operand, Mem) and operand.wback and operand.base == 15:
            return None
        if isinstance(operand, Coproc) and decoded.mnemonic in {
                "mcrr", "mcrr2", "mrrc", "mrrc2"}:
            fields = dict(operand.fields)
            if fields["rt"] == 15 or fields["rt2"] == 15:
                return None
            if decoded.mnemonic.startswith("mrrc") and fields["rt"] == fields["rt2"]:
                return None
    # No address calculation, load/store, or writeback precedes this fault.
    return TemplateResult(lines=(f"brk #{SR_GUEST_UNDEFINED_BRK}",
                                 f".word 0x{context.guest_pc:08x}"))


def emit_residual(instance: TemplateInstance, context: TemplateContext) -> TemplateResult:
    fault = emit_guest_undefined(instance, context)
    if fault is not None:
        return fault
    try:
        decoded = context.decode(instance)
    except UnsupportedEncoding:
        return emit_unsupported_trap(instance, context)
    if decoded.control is not None or decoded.unpredictable is not None:
        return emit_unsupported_trap(instance, context)
    condition = decoded.cond if decoded.cond not in (None, "al") else None
    try:
        if decoded.mnemonic in {"nop", *_HINT_MNEMONICS} and not decoded.operands:
            result = TemplateResult(lines=(decoded.mnemonic,))
        elif decoded.mnemonic == "it":
            # Each instruction in the block carries its own condition.
            result = TemplateResult(lines=("nop",))
        elif decoded.mnemonic == "mov" and decoded.setflags:
            result = _residual_movs(decoded)
        elif decoded.mnemonic == "mcr" and (barrier := _cp15_barrier(decoded)):
            result = TemplateResult(lines=(barrier,), memory_effects=frozenset({"barrier"}))
        elif decoded.mnemonic in {"fldmiax", "fstmiax"}:
            result = _residual_fldmx(decoded, context)
        else:
            return emit_unsupported_trap(instance, context)
    except ControlUnsupported:
        return emit_unsupported_trap(instance, context)
    return wrap_condition_skip(result, condition, context)


def _cp15_barrier(decoded: Decoded) -> str | None:
    fields = dict(decoded.operands[0].fields)  # type: ignore[union-attr]
    if (fields["coproc"], fields["opc1"], fields["crn"]) != (15, 0, 7) or fields["rt"] == 15:
        return None
    return _CP15_BARRIERS.get((fields["crm"], fields["opc2"]))


def _residual_movs(decoded: Decoded) -> TemplateResult:
    # MOVS Rd, Rm (register, no shift): N and Z from the result; C and V are
    # unchanged, so rebuild NZCV instead of using a host flag-setting form.
    if len(decoded.operands) != 2 or not all(isinstance(item, Reg) for item in decoded.operands):
        raise ControlUnsupported("only register MOVS is residual")
    destination, source = (item.n for item in decoded.operands)  # type: ignore[union-attr]
    if destination > 14 or source > 14:
        raise ControlUnsupported("MOVS with PC or SP roles is not residual")
    return TemplateResult(
        lines=(
            f"mov w4, {GUEST_INDEX_TO_HOST_W[source]}",
            "mrs x5, nzcv",
            "and x5, x5, #0x30000000",
            "cmp w4, #0",
            "mrs x6, nzcv",
            "and x6, x6, #0xc0000000",
            "orr x5, x5, x6",
            "msr nzcv, x5",
            f"mov {GUEST_INDEX_TO_HOST_W[destination]}, w4",
        ),
        reads=frozenset({GUEST_INDEX_TO_HOST_W[source], "nzcv"}),
        writes=frozenset({GUEST_INDEX_TO_HOST_W[destination], "nzcv"}),
    )


def _residual_fldmx(decoded: Decoded, context: TemplateContext) -> TemplateResult:
    # FLDMIAX/FSTMIAX transfer consecutive D registers exactly like VLDMIA/
    # VSTMIA; the FSTMX format word only changes the writeback amount.
    if len(decoded.operands) != 2:
        raise ControlUnsupported("malformed FLDMX/FSTMX")
    base_operand, registers = decoded.operands
    if not isinstance(base_operand, Reg) or not isinstance(registers, VRegList):
        raise ControlUnsupported("malformed FLDMX/FSTMX")
    if registers.kind != "d" or base_operand.n > 14 or decoded.writeback:
        raise ControlUnsupported("only non-writeback D-register FLDMX/FSTMX is residual")
    load = decoded.mnemonic == "fldmiax"
    lines = [f"add x12, x28, {GUEST_INDEX_TO_HOST_W[base_operand.n]}, uxtw", *memory_alignment_guard(4, context)]
    for index in range(registers.count):
        number = registers.first + index
        vector, lane = divmod(number, 2)
        offset = 8 * index
        address = "[x12]" if offset == 0 else f"[x12, #{offset}]"
        if load:
            lines.extend((f"ldr d16, {address}", f"mov v{vector}.d[{lane}], v16.d[0]"))
        elif lane == 0:
            lines.append(f"str d{vector}, {address}")
        else:
            lines.extend((f"mov x13, v{vector}.d[1]", f"str x13, {address}"))
    return TemplateResult(
        lines=tuple(lines),
        reads=frozenset({GUEST_INDEX_TO_HOST_W[base_operand.n]}),
        memory_effects=frozenset({"read" if load else "write"}),
    )


# --------------------------------------------------------------------------
# Value-part rules
# --------------------------------------------------------------------------


def _pc_alu(decoded: Decoded, common: dict[str, object]) -> ControlTemplate:
    if decoded.setflags:
        raise ControlUnsupported("flag-setting PC writes are exception returns")
    operands = decoded.operands
    if not operands or operands[0] != Reg(15):
        raise ControlUnsupported("PC write without a PC destination")
    lines: list[str] = []
    reads: set[str] = set()
    if decoded.mnemonic == "mov" and len(operands) == 2:
        source = operands[1]
        if isinstance(source, Reg) and source.n != 15:
            lines.append(f"mov w16, {GUEST_INDEX_TO_HOST_W[source.n]}")
            reads.add(GUEST_INDEX_TO_HOST_W[source.n])
        elif isinstance(source, Imm):
            lines.extend(_load_u32("w16", source.value))
        else:
            raise ControlUnsupported("unsupported MOV PC source")
    elif decoded.mnemonic in {"add", "sub"} and len(operands) == 3:
        base, operand2 = operands[1], operands[2]
        if not isinstance(base, Reg):
            raise ControlUnsupported("ALU PC write without a register base")
        if base.n == 15:
            lines.extend(_load_u32("w16", _pc_read(decoded)))
            base_name = "w16"
        else:
            base_name = GUEST_INDEX_TO_HOST_W[base.n]
            reads.add(base_name)
        operation = decoded.mnemonic
        if isinstance(operand2, Imm):
            if operand2.value <= 0xFFF:
                lines.append(f"{operation} w16, {base_name}, #{operand2.value}")
            else:
                lines.extend(_load_u32("w17", operand2.value))
                lines.append(f"{operation} w16, {base_name}, w17")
        elif isinstance(operand2, Reg):
            if operand2.n == 15:
                lines.extend(_load_u32("w17", _pc_read(decoded)))
                lines.append(f"{operation} w16, {base_name}, w17")
            else:
                lines.append(f"{operation} w16, {base_name}, {GUEST_INDEX_TO_HOST_W[operand2.n]}")
                reads.add(GUEST_INDEX_TO_HOST_W[operand2.n])
        elif isinstance(operand2, Shifted):
            if (operand2.amount_reg is not None or operand2.reg == 15
                    or operand2.kind not in {"lsl", "lsr", "asr"}
                    or operand2.amount is None or not 0 < operand2.amount < 32):
                raise ControlUnsupported("unsupported shifted ALU PC operand")
            lines.append(
                f"{operation} w16, {base_name}, {GUEST_INDEX_TO_HOST_W[operand2.reg]}, "
                f"{operand2.kind} #{operand2.amount}"
            )
            reads.add(GUEST_INDEX_TO_HOST_W[operand2.reg])
        else:
            raise ControlUnsupported("unsupported ALU PC operand")
    else:
        raise ControlUnsupported(f"unsupported ALU PC write {decoded.mnemonic!r}")
    if decoded.control is not None and decoded.control.pc_write == "branch":
        # Thumb BranchWritePC: stays in Thumb state and ignores bit 0.
        lines.append("orr w16, w16, #1")
    return ControlTemplate(kind="indirect", value=tuple(lines), reads=frozenset(reads),
                           writes=frozenset({"w16"}), **common)  # type: ignore[arg-type]


def _pc_load(decoded: Decoded, common: dict[str, object], context: TemplateContext) -> ControlTemplate:
    operands = decoded.operands
    if decoded.mnemonic == "pop" and len(operands) == 1 and isinstance(operands[0], RegList):
        return _load_multiple(13, operands[0].regs, "ia", True, common, context)
    if (decoded.mnemonic in {"ldm", "ldmib", "ldmda", "ldmdb"} and len(operands) == 2
            and isinstance(operands[0], Reg) and isinstance(operands[1], RegList)):
        mode = "ia" if decoded.mnemonic == "ldm" else decoded.mnemonic[-2:]
        return _load_multiple(operands[0].n, operands[1].regs, mode, decoded.writeback, common, context)
    if (decoded.mnemonic == "ldr" and len(operands) == 2 and operands[0] == Reg(15)
            and isinstance(operands[1], Mem)):
        return _load_single(decoded, operands[1], common, context)
    raise ControlUnsupported(f"unsupported PC load {decoded.mnemonic!r}")


def _load_multiple(
    base: int,
    registers: tuple[int, ...],
    mode: str,
    writeback: bool,
    common: dict[str, object],
    context: TemplateContext,
) -> ControlTemplate:
    if base == 15 or not registers or registers[-1] != 15 or list(registers) != sorted(set(registers)):
        raise ControlUnsupported("malformed PC load-multiple")
    if writeback and base in registers:
        raise ControlUnsupported("writeback base in the register list")
    count = len(registers)
    start = {"ia": 0, "ib": 4, "da": -4 * (count - 1), "db": -4 * count}[mode]
    base_name = GUEST_INDEX_TO_HOST_W[base]
    lines = list(_host_address("x12", base_name, start))
    lines.extend(memory_alignment_guard(4, context))
    for index, register in enumerate(registers):
        offset = 4 * index
        address = "[x12]" if offset == 0 else f"[x12, #{offset}]"
        destination = "w16" if register == 15 else GUEST_INDEX_TO_HOST_W[register]
        lines.append(f"ldr {destination}, {address}")
    writes = {"w16", *(GUEST_INDEX_TO_HOST_W[register] for register in registers if register != 15)}
    if writeback:
        delta = 4 * count
        lines.append(f"{'add' if mode in {'ia', 'ib'} else 'sub'} {base_name}, {base_name}, #{delta}")
        writes.add(base_name)
    return ControlTemplate(
        kind="indirect", value=tuple(lines), reads=frozenset({base_name}),
        writes=frozenset(writes), memory_read=True, **common,  # type: ignore[arg-type]
    )


def _load_single(decoded: Decoded, memory: Mem, common: dict[str, object],
                 context: TemplateContext) -> ControlTemplate:
    if memory.align is not None or memory.reg == 15:
        raise ControlUnsupported("unsupported PC load addressing")
    if memory.base == 15 and memory.reg is not None and decoded.isa == "A32":
        if (memory.wback or not memory.index or not memory.add or memory.reg == 15
                or memory.shift_amount or memory.imm):
            raise ControlUnsupported("PC-relative PC load index form")
        index_name = GUEST_INDEX_TO_HOST_W[memory.reg]
        lines = [*_load_u32("w8", _pc_read(decoded)), f"add w8, w8, {index_name}", "add x12, x28, w8, uxtw"]
        lines.extend(memory_alignment_guard(4, context))
        lines.append("ldr w16, [x12]")
        return ControlTemplate(kind="indirect", value=tuple(lines), reads=frozenset({index_name}),
                               writes=frozenset({"w16"}), memory_read=True, **common)  # type: ignore[arg-type]
    if memory.base == 15:
        if memory.wback or memory.reg is not None or not memory.index:
            raise ControlUnsupported("PC-relative PC load with writeback or index")
        base_value = _pc_read(decoded) if decoded.isa == "A32" else _pc_read(decoded) & ~3
        offset = memory.imm or 0
        address = (base_value + offset if memory.add else base_value - offset) & 0xFFFF_FFFF
        lines = [*_load_u32("w8", address), "add x12, x28, w8, uxtw"]
        if address & 3:
            lines.extend(memory_alignment_guard(4, context))
        lines.append("ldr w16, [x12]")
        return ControlTemplate(kind="indirect", value=tuple(lines), writes=frozenset({"w16"}),
                               memory_read=True, **common)  # type: ignore[arg-type]
    base_name = GUEST_INDEX_TO_HOST_W[memory.base]
    reads = {base_name}
    operation = "add" if memory.add else "sub"
    if memory.reg is not None:
        index_name = GUEST_INDEX_TO_HOST_W[memory.reg]
        reads.add(index_name)
        if memory.shift_kind is None or memory.shift_amount == 0:
            offset_text = index_name
        elif memory.shift_kind in {"lsl", "lsr", "asr"} and 0 < memory.shift_amount < 32:
            offset_text = f"{index_name}, {memory.shift_kind} #{memory.shift_amount}"
        else:
            raise ControlUnsupported("unsupported PC load index shift")
        adjusted = f"{operation} w8, {base_name}, {offset_text}"
        nonzero = True
    else:
        immediate = memory.imm or 0
        if not 0 <= immediate <= 0xFFF:
            raise ControlUnsupported("PC load immediate outside the direct range")
        adjusted = f"{operation} w8, {base_name}, #{immediate}"
        nonzero = immediate != 0
    lines: list[str] = []
    writes = {"w16"}
    if memory.index:
        if nonzero:
            lines.extend((adjusted, "add x12, x28, w8, uxtw"))
        else:
            lines.append(f"add x12, x28, {base_name}, uxtw")
        lines.extend(memory_alignment_guard(4, context))
        lines.append("ldr w16, [x12]")
        if memory.wback and nonzero:
            lines.append(f"mov {base_name}, w8")
            writes.add(base_name)
    else:
        lines.append(f"add x12, x28, {base_name}, uxtw")
        lines.extend(memory_alignment_guard(4, context))
        lines.append("ldr w16, [x12]")
        if nonzero:
            lines.extend((adjusted, f"mov {base_name}, w8"))
            writes.add(base_name)
    return ControlTemplate(kind="indirect", value=tuple(lines), reads=frozenset(reads),
                           writes=frozenset(writes), memory_read=True, **common)  # type: ignore[arg-type]


def _host_address(destination: str, base_name: str, offset: int) -> tuple[str, ...]:
    if offset == 0:
        return (f"add {destination}, x28, {base_name}, uxtw",)
    operation = "add" if offset > 0 else "sub"
    return (f"{operation} w8, {base_name}, #{abs(offset)}", f"add {destination}, x28, w8, uxtw")


def _pc_read(decoded: Decoded) -> int:
    return (decoded.address + (8 if decoded.isa == "A32" else 4)) & 0xFFFF_FFFF


def _load_u32(register: str, value: int) -> tuple[str, ...]:
    value &= 0xFFFF_FFFF
    low, high = value & 0xFFFF, value >> 16
    lines = [f"movz {register}, #0x{low:x}"]
    if high:
        lines.append(f"movk {register}, #0x{high:x}, lsl #16")
    return tuple(lines)
