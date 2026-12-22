"""Memory, exclusive, barrier, and small system templates for SR-A6.

All value-bearing fields are decoded again from the exact instruction bytes.
The census form key selects only the family; malformed and unsupported shapes
fall through to the universal trap.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

from capstone import arm_const

from .sr_decode import Mem, Reg, RegList, SysReg, UnsupportedEncoding
from .sr_template_core import (
    TemplateContext,
    TemplateInstance,
    TemplateRegistry,
    TemplateResult,
    emit_template_error,
    emit_unsupported_trap,
    wrap_condition_skip,
)
from .sr_templates_int import _decode
from .sr_memory_alignment import memory_alignment_guard


_ALIASES = {
    "sb": "r9", "sl": "r10", "fp": "r11", "ip": "r12",
    "sp": "r13", "lr": "r14", "pc": "r15",
}
_SINGLE_LOADS = frozenset({"ldr", "ldrb", "ldrh", "ldrsb", "ldrsh"})
_SINGLE_STORES = frozenset({"str", "strb", "strh"})
_DOUBLE_LOADS = frozenset({"ldrd"})
_DOUBLE_STORES = frozenset({"strd"})
_MULTI_LOADS = frozenset({"ldm", "ldmda", "ldmdb", "ldmib", "pop"})
_MULTI_STORES = frozenset({"stm", "stmda", "stmdb", "stmib", "push"})
_CORE_TRANSFER = re.compile(r'(ldr|str) (w\d+), \[x12(?:, #(\d+))?\]')
_VFP_TRANSFER = re.compile(r'(ldr|str) d16, \[x12, #(\d+)\]')
PAIRED_TRANSFER_RULE = 'paired-block-transfers'
PAIRED_STACK_RULE = "paired-stack-transfers"
_EXCLUSIVE_LOADS = frozenset({"ldrex", "ldrexb", "ldrexh", "ldrexd"})
_EXCLUSIVE_STORES = frozenset({"strex", "strexb", "strexh", "strexd"})
_BARRIERS = frozenset({"dmb", "dsb", "isb"})

MEMORY_MNEMONICS = tuple(sorted(
    _SINGLE_LOADS | _SINGLE_STORES | _DOUBLE_LOADS | _DOUBLE_STORES |
    _MULTI_LOADS | _MULTI_STORES | _EXCLUSIVE_LOADS | _EXCLUSIVE_STORES |
    _BARRIERS | {"clrex", "pld", "mrc", "svc"}
))


@dataclass(frozen=True, slots=True)
class _Address:
    lines: tuple[str, ...]
    guest: str
    host: str
    base_destination: str | None
    writeback: str | None
    reads: frozenset[str]


def register_memory_generators(registry: TemplateRegistry) -> None:
    for mnemonic in MEMORY_MNEMONICS:
        registry.register(mnemonic, emit_memory)


def memory_template_registry() -> TemplateRegistry:
    registry = TemplateRegistry()
    register_memory_generators(registry)
    return registry


def literal_guest_address(
    instance: TemplateInstance, context: TemplateContext
) -> int | None:
    """Return the statically known literal-memory address, if this is one."""

    decoded = _decode(instance, context)
    if decoded is None:
        return None
    operands = list(decoded.instruction.operands)
    memory = next((operand for operand in operands if _is_mem(operand)), None)
    if memory is None or decoded.instruction.reg_name(memory.mem.base).lower() != "pc":
        return None
    if memory.mem.index or operands.index(memory) + 1 < len(operands):
        return None
    pc = context.guest_pc + (8 if instance.isa == "A32" else 4)
    if instance.isa != "A32":
        pc &= ~3
    return (pc + int(memory.mem.disp)) & 0xFFFF_FFFF


def immediate_literal_load_address(decoded) -> int | None:
    """Return the wrapped address of an immediate integer literal load."""
    if (decoded is None or decoded.mnemonic not in _SINGLE_LOADS
            or decoded.control is not None or decoded.unpredictable is not None
            or decoded.writeback or len(decoded.operands) != 2):
        return None
    target, memory = decoded.operands
    if (not isinstance(target, Reg) or not 0 <= target.n < 15
            or not isinstance(memory, Mem) or memory.base != 15
            or memory.reg is not None or not memory.index or memory.wback):
        return None
    pc = decoded.address + (8 if decoded.isa == "A32" else 4)
    if decoded.isa != "A32":
        pc &= ~3
    offset = (memory.imm or 0) * (1 if memory.add else -1)
    return (pc + offset) & 0xFFFF_FFFF


def emit_memory(instance: TemplateInstance, context: TemplateContext) -> TemplateResult:
    family = str(instance.form_key.get("base_mnemonic", "")).lower()
    if family in _SINGLE_LOADS | _SINGLE_STORES:
        try:
            semantic = context.decode(instance)
        except UnsupportedEncoding:
            # The independent Thumb-2 tables do not cover all transfer forms.
            if instance.isa != "T32":
                return emit_unsupported_trap(instance, context)
        else:
            if semantic.unpredictable is not None:
                return emit_unsupported_trap(instance, context)
            if semantic.mnemonic == family and len(semantic.operands) == 2:
                value, memory = semantic.operands
            elif ((family, semantic.mnemonic) in {("str", "push"), ("ldr", "pop")}
                  and (instance.isa, semantic.variant) in {("A32", "imm"), ("T32", "")}
                  and semantic.writeback and semantic.control is None
                  and len(semantic.operands) == 1
                  and isinstance(registers := semantic.operands[0], RegList)
                  and len(registers.regs) == 1 and registers.regs[0] not in (13, 15)):
                # Frozen censuses spell these single-register encodings as
                # LDR/STR. Keep the scalar addressing and fault semantics.
                value = Reg(registers.regs[0])
                load = family == "ldr"
                memory = Mem(13, imm=4, add=load, index=not load, wback=True)
            else:
                return emit_unsupported_trap(instance, context)
            if not isinstance(value, Reg) or not isinstance(memory, Mem):
                return emit_unsupported_trap(instance, context)
            result = _emit_single_transfer(family, f"r{value.n}", instance, context,
                                           _semantic_address(memory, instance, context))
            return (wrap_condition_skip(result, semantic.cond, context) if result is not None
                    else emit_unsupported_trap(instance, context))
    if family in _BARRIERS | {"clrex"}:
        try:
            semantic = context.decode(instance)
        except UnsupportedEncoding:
            return emit_unsupported_trap(instance, context)
        if semantic.mnemonic != family or semantic.unpredictable is not None:
            return emit_unsupported_trap(instance, context)
        result = None
        if family == "clrex" and not semantic.operands:
            result = TemplateResult(
                lines=("clrex", "str wzr, [x15, #60]"),
                memory_effects=frozenset({"exclusive"}),
            )
        elif len(semantic.operands) == 1 and isinstance(semantic.operands[0], SysReg):
            result = _barrier(family, semantic.operands[0].name)
        if result is None:
            return emit_unsupported_trap(instance, context)
        return wrap_condition_skip(result, semantic.cond, context)
    if instance.isa == "T32" and family in _DOUBLE_LOADS | _DOUBLE_STORES:
        try:
            semantic = context.decode(instance)
        except UnsupportedEncoding:
            return emit_unsupported_trap(instance, context)
        if (semantic.mnemonic != family or semantic.unpredictable is not None
                or len(semantic.operands) != 3):
            return emit_unsupported_trap(instance, context)
        first, second, memory = semantic.operands
        if not isinstance(first, Reg) or not isinstance(second, Reg) or not isinstance(memory, Mem):
            return emit_unsupported_trap(instance, context)
        result = _emit_double_transfer(
            family, f"r{first.n}", f"r{second.n}", instance, context,
            _semantic_address(memory, instance, context),
        )
        if result is None:
            return emit_unsupported_trap(instance, context)
        return wrap_condition_skip(result, semantic.cond, context)
    if family == "mrc":
        # CP0/CP1 reads fault architecturally, while CP15 TLS reads retain
        # their existing implementation. Use the semantic decoder even when
        # Capstone gives a vendor-specific alias for an absent coprocessor.
        from .sr_templates_ctl import emit_guest_undefined
        fault = emit_guest_undefined(instance, context)
        if fault is not None:
            return fault
    decoded = _decode(instance, context)
    if decoded is None or decoded.mnemonic != family:
        return emit_unsupported_trap(instance, context)
    try:
        if family in _SINGLE_LOADS | _SINGLE_STORES:
            result = _emit_single(decoded, instance, context)
        elif family in _DOUBLE_LOADS | _DOUBLE_STORES:
            result = _emit_double(decoded, instance, context)
        elif family in _MULTI_LOADS | _MULTI_STORES:
            result = _emit_multiple(decoded, instance, context)
        elif family in _EXCLUSIVE_LOADS:
            result = _emit_ldrex(decoded, instance, context)
        elif family in _EXCLUSIVE_STORES:
            result = _emit_strex(decoded, instance, context)
        elif family == "pld":
            result = TemplateResult(lines=("nop",))
        elif family == "mrc":
            result = _emit_tpidruro(decoded, context)
        elif family == "svc":
            result = _emit_svc(decoded)
        else:
            result = None
    except (AttributeError, IndexError, KeyError, TypeError, ValueError) as error:
        return emit_template_error(instance, context, error)
    if result is None:
        return emit_unsupported_trap(instance, context)
    return wrap_condition_skip(result, decoded.condition, context)


def _emit_single(decoded: Any, instance: TemplateInstance, context: TemplateContext) -> TemplateResult | None:
    ins = decoded.instruction
    operands = list(ins.operands)
    if len(operands) < 2 or not _is_reg(operands[0]) or not _is_mem(operands[1]):
        return None
    return _emit_single_transfer(decoded.mnemonic, ins.reg_name(operands[0].reg), instance, context,
                                 _address(ins, operands[1], operands[2:], instance, context))


def _emit_single_transfer(mnemonic, register, instance, context, address):
    loading = mnemonic in _SINGLE_LOADS
    destination = _guest_destination_name(register, context) if loading else None
    source_lines, source = _guest_source(register, instance, context, "w4")
    if loading and destination is None:
        return None
    if not loading and source is None:
        return None
    if address is None:
        return None
    lines = [*source_lines, *address.lines]
    if loading:
        lines.append(f"{mnemonic} w4, [{address.host}]")
    else:
        lines.append(f"{mnemonic} {source}, [{address.host}]")
    if address.writeback is not None:
        assert address.base_destination is not None
        lines.append(f"mov {address.base_destination}, {address.writeback}")
    if loading:
        assert destination is not None
        lines.append(f"mov {destination}, w4")
    reads = set(address.reads)
    writes: set[str] = set()
    if loading:
        writes.add(str(destination))
    else:
        reads.add(str(source))
    if address.base_destination is not None and address.writeback is not None:
        writes.add(address.base_destination)
    return TemplateResult(
        lines=tuple(lines), reads=frozenset(reads), writes=frozenset(writes),
        memory_effects=frozenset({"read" if loading else "write"}),
    )


def _emit_double(decoded: Any, instance: TemplateInstance, context: TemplateContext) -> TemplateResult | None:
    ins = decoded.instruction
    operands = list(ins.operands)
    if len(operands) < 3 or not _is_reg(operands[0]) or not _is_reg(operands[1]) or not _is_mem(operands[2]):
        return None
    return _emit_double_transfer(
        decoded.mnemonic, ins.reg_name(operands[0].reg), ins.reg_name(operands[1].reg),
        instance, context, _address(ins, operands[2], operands[3:], instance, context),
    )


def _emit_double_transfer(mnemonic, first_name, second_name, instance, context, address):
    loading = mnemonic == "ldrd"
    first_destination = _guest_destination_name(first_name, context) if loading else None
    second_destination = _guest_destination_name(second_name, context) if loading else None
    first_lines, first = _guest_source(first_name, instance, context, "w4")
    second_lines, second = _guest_source(second_name, instance, context, "w5")
    if loading and (first_destination is None or second_destination is None):
        return None
    if not loading and (first is None or second is None):
        return None
    if address is None:
        return None
    lines = [*first_lines, *second_lines, *address.lines, *memory_alignment_guard(4, context)]
    if loading:
        lines.extend((f"ldr w4, [{address.host}]", f"ldr w5, [{address.host}, #4]"))
    else:
        lines.extend((f"str {first}, [{address.host}]", f"str {second}, [{address.host}, #4]"))
    if address.writeback is not None:
        assert address.base_destination is not None
        lines.append(f"mov {address.base_destination}, {address.writeback}")
    if loading:
        lines.extend((f"mov {first_destination}, w4", f"mov {second_destination}, w5"))
    reads = set(address.reads)
    writes: set[str] = set()
    if loading:
        writes.update((str(first_destination), str(second_destination)))
    else:
        reads.update((str(first), str(second)))
    if address.base_destination is not None and address.writeback is not None:
        writes.add(address.base_destination)
    return TemplateResult(
        lines=tuple(lines), reads=frozenset(reads), writes=frozenset(writes),
        memory_effects=frozenset({"read" if loading else "write"}),
    )


def _emit_multiple(decoded: Any, instance: TemplateInstance, context: TemplateContext) -> TemplateResult | None:
    ins = decoded.instruction
    operands = list(ins.operands)
    loading = decoded.mnemonic in _MULTI_LOADS
    alias = decoded.mnemonic in {"push", "pop"}
    if alias:
        registers = operands
        base_name = "sp"
        mode = "db" if decoded.mnemonic == "push" else "ia"
        writeback = True
    else:
        if len(operands) < 2 or not _is_reg(operands[0]):
            return None
        base_name = ins.reg_name(operands[0].reg)
        registers = operands[1:]
        mode = {"ldm": "ia", "stm": "ia"}.get(decoded.mnemonic, decoded.mnemonic[-2:])
        writeback = bool(ins.writeback)
    if not registers or any(not _is_reg(operand) for operand in registers):
        return None
    destinations = [_guest_destination(ins, operand, context) for operand in registers]
    if loading and any(value is None for value in destinations):
        return None
    sources = [_guest_source(ins.reg_name(operand.reg), instance, context, f"w{4 + index % 2}") for index, operand in enumerate(registers)]
    if not loading and any(value is None for _, value in sources):
        return None
    base_lines, base = _guest_source(base_name, instance, context, "w6")
    base_destination = _guest_destination_name(base_name, context)
    if base is None or base_destination is None or mode not in {"ia", "ib", "da", "db"}:
        return None
    count = len(registers)
    delta = count * 4
    if mode == "ia":
        start = 0
    elif mode == "ib":
        start = 4
    elif mode == "da":
        start = -4 * (count - 1)
    else:
        start = -delta
    lines = [*base_lines]
    lines.extend(_add_signed("w8", base, start))
    lines.append("add x12, x28, w8, uxtw")
    lines.extend(memory_alignment_guard(4, context))
    for index, operand in enumerate(registers):
        offset = index * 4
        address = "[x12]" if offset == 0 else f"[x12, #{offset}]"
        if loading:
            lines.append(f"ldr {destinations[index]}, {address}")
        else:
            source_lines, source = sources[index]
            lines.extend(source_lines)
            lines.append(f"str {source}, {address}")
    if writeback:
        lines.extend(_add_signed("w8", base, delta if mode in {"ia", "ib"} else -delta))
        lines.append(f"mov {base_destination}, w8")
    reads = {str(base)}
    writes: set[str] = set()
    if loading:
        writes.update(str(value) for value in destinations)
    else:
        reads.update(str(value) for _, value in sources)
    if writeback:
        writes.add(base_destination)
    return TemplateResult(
        lines=tuple(lines), reads=frozenset(reads), writes=frozenset(writes),
        memory_effects=frozenset({"read" if loading else "write"}),
    )


def pair_block_transfers(result, decoded, context):
    """Keep the scalar order on page crossings and before the alignment trap."""
    from .sr_decode import RegList
    from .sr_decode_types import VRegList

    lines = result.lines
    if (decoded is None or not decoded.operands or decoded.control is not None
            or result.trap_code is not None):
        return lines
    registers = decoded.operands[-1]
    if isinstance(registers, RegList) and decoded.mnemonic in _MULTI_LOADS | _MULTI_STORES:
        load = decoded.mnemonic in _MULTI_LOADS
        count, width = len(registers.regs), 4
        plan = _pair_core_transfers(lines, count, load) if count >= 10 and 15 not in registers.regs else None
    elif (isinstance(registers, VRegList) and registers.kind == 'd'
          and decoded.mnemonic in {'vldmia', 'vldmdb', 'vstmia', 'vstmdb', 'vpush', 'vpop'}):
        load = decoded.mnemonic in {'vldmia', 'vldmdb', 'vpop'}
        count, width = registers.count, 8
        plan = _pair_vfp_transfers(lines, registers, load) if count >= 10 else None
    else:
        return lines
    if plan is None:
        # Four instructions for the page check and skip. Only longer lists
        # can repay that cost on the common path.
        return result.lines
    first, end, paired = plan
    if any(re.search(r'\b[wx]11\b', line) for line in lines[end:]):
        return lines
    slow = f'.Lsr_pair_scalar_{context.guest_pc:08x}'
    done = f'.Lsr_pair_done_{context.guest_pc:08x}'
    return (*lines[:first], 'and x11, x12, #4095', f'add x11, x11, #{count * width - 1}',
            f'tbnz x11, #12, {slow}', *paired, f'b {done}', f'{slow}:',
            *lines[first:end], f'{done}:', *lines[end:])


def _pair_core_transfers(lines, count, load):
    transfers = [(i, match) for i, line in enumerate(lines)
                 if (match := _CORE_TRANSFER.fullmatch(line))]
    if len(transfers) != count:
        return None
    first = transfers[0][0]
    operation = 'ldr' if load else 'str'
    if any(i != first + offset or match[1] != operation or int(match[3] or 0) != 4 * offset
           for offset, (i, match) in enumerate(transfers)):
        return None
    homes = [match[2] for _, match in transfers]
    if len(set(homes)) != count or 'w11' in homes:
        return None

    paired = []
    for at in range(0, count - 1, 2):
        address = f'[x12, #{at * 4}]' if at else '[x12]'
        paired.append(f'{"ldp" if load else "stp"} {homes[at]}, {homes[at+1]}, {address}')
    if count % 2:
        paired.append(lines[first + count - 1])
    return first, first + count, paired


def _pair_vfp_transfers(lines, registers, load):
    transfers = [(i, match) for i, line in enumerate(lines)
                 if (match := _VFP_TRANSFER.fullmatch(line))]
    if len(transfers) != registers.count:
        return None
    first = transfers[0][0] - int(not load)
    end = first + 2 * registers.count
    operation = 'ldr' if load else 'str'

    def lane_move(index, scratch):
        number = registers.first + index
        lane = f'v{number // 2}.d[{number % 2}]'
        return f'mov {lane}, v{scratch}.d[0]' if load else f'mov d{scratch}, {lane}'

    if not 0 <= first < end <= len(lines):
        return None
    for offset, (i, match) in enumerate(transfers):
        if (i != first + 2 * offset + int(not load)
                or match[1] != operation or int(match[2]) != 8 * offset
                or lines[i + (1 if load else -1)] != lane_move(offset, 16)):
            return None
    paired = []
    for at in range(0, registers.count - 1, 2):
        access = f'{"ldp" if load else "stp"} d16, d17, [x12, #{at * 8}]'
        moves = (lane_move(at, 16), lane_move(at + 1, 17))
        paired.extend((access, *moves) if load else (*moves, access))
    if registers.count % 2:
        paired.extend(lines[end - 2:end])
    return first, end, paired


def pair_stack_transfers(result: TemplateResult, decoded, context: TemplateContext) -> tuple[str, ...]:
    """Pair a proved same-page PUSH or POP while retaining the scalar path."""
    lines = result.lines
    if (decoded is None or decoded.conditional or decoded.control is not None
            or decoded.unpredictable is not None or not decoded.writeback
            or result.control_kind != "fallthrough"):
        return lines
    mnemonic = decoded.mnemonic
    if mnemonic in {"push", "pop"} and len(decoded.operands) == 1:
        registers, = decoded.operands
    elif (mnemonic in {"stmdb", "ldm", "ldmia"} and len(decoded.operands) == 2
          and decoded.operands[0] == Reg(13)):
        registers = decoded.operands[1]
    else:
        return lines
    if not isinstance(registers, RegList) or any(reg in (13, 15) for reg in registers.regs):
        return lines
    push = mnemonic in {"push", "stmdb"}
    count = len(registers.regs)
    if count // 2 <= (2 if push else 3):
        return lines

    sp = _guest_destination_name("sp", context)
    homes = tuple(_guest_destination_name(f"r{reg}", context) for reg in registers.regs)
    if sp is None or None in homes or len(set(homes)) != count:
        return lines
    delta = count * 4
    prefix = (*_add_signed("w8", sp, -delta if push else 0), "add x12, x28, w8, uxtw")
    alignment = memory_alignment_guard(4, context)
    if lines[len(prefix):len(prefix) + len(alignment)] == alignment:
        prefix += alignment
    else:
        alignment = ()
    addresses = ("[x12]", *(f"[x12, #{offset}]" for offset in range(4, delta, 4)))
    scalar_op, pair_op = ("str", "stp") if push else ("ldr", "ldp")
    scalar = tuple(f"{scalar_op} {home}, {address}" for home, address in zip(homes, addresses))
    writeback = (*_add_signed("w8", sp, -delta if push else delta), f"mov {sp}, w8")
    if lines != (*prefix, *scalar, *writeback):
        return lines

    if push:
        address = (f"sub w8, {sp}, #{delta}", "add x12, x28, w8, uxtw")
    else:
        address = (f"add x12, x28, {sp}, uxtw",)
    fast = f".Lsr_stack_pair_{context.instance_id:08x}_{context.guest_pc:08x}"
    done = f"{fast}_done"
    # The endpoints differ by less than 4 KiB, so bit 12 flips exactly when
    # they cross a page boundary, including across 32-bit wrap. For PUSH,
    # using the old SP as the upper endpoint is conservative at a boundary.
    # POP includes the final byte, even with no separate alignment guard.
    page_check = ((f"eor w11, {sp}, w8",) if push else
                  (f"add w11, {sp}, #{delta - 1}", f"eor w11, {sp}, w11"))
    pairs = tuple(f"{pair_op} {homes[i]}, {homes[i + 1]}, {addresses[i]}"
                  for i in range(0, count - 1, 2))
    # On a fault, neither path has committed SP. The PUSH already has the
    # exact updated value in w8, which both transfer paths preserve.
    if push:
        writeback = (writeback[-1],)
    return (*address, *alignment, *page_check, f"tbz w11, #12, {fast}", *scalar, f"b {done}",
            f"{fast}:", *pairs, *scalar[count - count % 2:], f"{done}:", *writeback)


def _emit_ldrex(decoded: Any, instance: TemplateInstance, context: TemplateContext) -> TemplateResult | None:
    ins = decoded.instruction
    operands = list(ins.operands)
    width = {"ldrexb": 1, "ldrexh": 2, "ldrex": 4, "ldrexd": 8}[decoded.mnemonic]
    destination_count = 2 if width == 8 else 1
    if len(operands) != destination_count + 1 or not _is_mem(operands[-1]):
        return None
    destinations = [_guest_destination(ins, operand, context) for operand in operands[:-1]]
    if any(value is None for value in destinations):
        return None
    address = _address(ins, operands[-1], (), instance, context, allow_writeback=False)
    if address is None:
        return None
    load = {1: "ldarb w4", 2: "ldarh w4", 4: "ldar w4", 8: "ldar x4"}[width]
    lines = [*address.lines, *memory_alignment_guard(width, context), f"{load}, [{address.host}]".replace(" w4,", " w4,").replace(" x4,", " x4,")]
    # The string above deliberately keeps the width-bearing destination next to
    # the opcode while sharing the remainder of the lowering.
    lines.extend((
        "str w8, [x15, #24]",
        "str x4, [x15, #32]" if width == 8 else "str w4, [x15, #32]",
        *_load_u32("w5", width),
        "str w5, [x15, #56]",
        "mov w5, #1",
        "str w5, [x15, #60]",
        f"mov {destinations[0]}, w4",
    ))
    if width == 8:
        lines.extend(("lsr x5, x4, #32", f"mov {destinations[1]}, w5"))
    return TemplateResult(
        lines=tuple(lines), reads=address.reads,
        writes=frozenset(str(value) for value in destinations),
        memory_effects=frozenset({"exclusive"}),
    )


def _emit_strex(decoded: Any, instance: TemplateInstance, context: TemplateContext) -> TemplateResult | None:
    ins = decoded.instruction
    operands = list(ins.operands)
    width = {"strexb": 1, "strexh": 2, "strex": 4, "strexd": 8}[decoded.mnemonic]
    value_count = 2 if width == 8 else 1
    if len(operands) != value_count + 2 or not all(_is_reg(o) for o in operands[:-1]) or not _is_mem(operands[-1]):
        return None
    status = _guest_destination(ins, operands[0], context)
    if status is None:
        return None
    values = [_guest_source(ins.reg_name(o.reg), instance, context, f"w{5 + i}") for i, o in enumerate(operands[1:-1])]
    if any(value is None for _, value in values):
        return None
    address = _address(ins, operands[-1], (), instance, context, allow_writeback=False)
    if address is None:
        return None
    tag = f"{context.instance_id:08x}"
    retry = f".Lsr_strex_retry_{tag}"
    fail = f".Lsr_strex_fail_{tag}"
    done = f".Lsr_strex_done_{tag}"
    lines = ["mrs x14, nzcv"]
    for source_lines, _ in values:
        lines.extend(source_lines)
    if width == 8:
        lines.extend((f"mov w5, {values[0][1]}", f"mov w6, {values[1][1]}",
                      "bfi x5, x6, #32, #32"))
        new_value = "x5"
    else:
        new_value = str(values[0][1])
    lines.extend(address.lines)
    lines.extend(memory_alignment_guard(width, context))
    # ARMv7 performs address translation and permission checks even when the
    # local monitor cannot authorize the store.  Touch one byte first so an
    # unmapped guest address faults before the logical monitor fast-fail path.
    lines.append(f"ldrb w11, [{address.host}]")
    lines.extend((
        "ldr w11, [x15, #60]",
        f"cbz w11, {fail}",
        "ldr w11, [x15, #56]",
        *_load_u32("w13", width),
        "cmp w11, w13",
        f"b.ne {fail}",
        "ldr x13, [x15, #24]",
        "cmp w8, w13",
        f"b.ne {fail}",
        "ldr x13, [x15, #32]",
        f"{retry}:",
    ))
    load = {1: "ldaxrb w11", 2: "ldaxrh w11", 4: "ldaxr w11", 8: "ldaxr x11"}[width]
    # The address lives in x12.  ST(L)XR always writes its status register,
    # including on a spurious failure, so using w12 for status would destroy
    # the retry address before the next LDAXR.  Keep status in independent
    # contract scratch instead.
    store = {1: "stlxrb w16", 2: "stlxrh w16", 4: "stlxr w16", 8: "stlxr w16"}[width]
    compare = "x11, x13" if width == 8 else "w11, w13"
    lines.extend((
        f"{load}, [{address.host}]",
        f"cmp {compare}",
        f"b.ne {fail}",
        f"{store}, {new_value}, [{address.host}]",
        f"cbnz w16, {retry}",
        "mov w4, #0",
        f"b {done}",
        f"{fail}:",
        "clrex",
        "mov w4, #1",
        f"{done}:",
        "str wzr, [x15, #60]",
        "msr nzcv, x14",
        f"mov {status}, w4",
    ))
    return TemplateResult(
        lines=tuple(lines), reads=address.reads | frozenset(str(v) for _, v in values) | {"nzcv"},
        writes=frozenset({status}), memory_effects=frozenset({"exclusive"}),
    )


def _barrier(mnemonic, option):
    allowed = {"sy", "st", "ld", "ish", "ishst", "ishld", "nsh", "nshst", "nshld", "osh", "oshst", "oshld"}
    if option not in allowed or (mnemonic == "isb" and option != "sy"):
        return None
    return TemplateResult(
        lines=(f"{mnemonic} {option}",),
        memory_effects=frozenset({"barrier"}),
    )


def _emit_tpidruro(decoded: Any, context: TemplateContext) -> TemplateResult | None:
    ins = decoded.instruction
    operands = list(ins.operands)
    if len(operands) != 6:
        return None
    values = tuple(int(getattr(operand, "imm", -1)) for operand in operands)
    if values[0:2] != (15, 0) or values[3:] != (13, 0, 3) or not _is_reg(operands[2]):
        return None
    destination = _guest_destination(ins, operands[2], context)
    if destination is None:
        return None
    return TemplateResult(
        lines=("ldr w4, [x15, #16]", f"mov {destination}, w4"),
        writes=frozenset({destination}),
    )


def _emit_svc(decoded: Any) -> TemplateResult | None:
    operands = list(decoded.instruction.operands)
    if len(operands) != 1 or not _is_imm(operands[0]):
        return None
    immediate = int(operands[0].imm) & 0x00FF_FFFF
    return TemplateResult(
        lines=(*_load_u32("w16", immediate), "bl sr_svc"),
        reads=frozenset({"r7"}), writes=frozenset({"r0"}),
        memory_effects=frozenset({"read_write"}), control_kind="call",
    )


def _address(
    ins: Any,
    memory: Any,
    trailing: list[Any] | tuple[Any, ...],
    instance: TemplateInstance,
    context: TemplateContext,
    *,
    allow_writeback: bool = True,
) -> _Address | None:
    mem = memory.mem
    base_name = ins.reg_name(mem.base)
    base_lines, base = _guest_source(base_name, instance, context, "w6", literal_base=True)
    if base is None:
        return None
    base_destination = _guest_destination_name(base_name, context)
    post_index = bool(trailing)
    writeback = bool(ins.writeback) or post_index
    if not allow_writeback and writeback:
        return None
    if writeback and base_destination is None:
        return None
    offset_lines: tuple[str, ...]
    offset = "w7"
    subtract = False
    reads = {base}
    if post_index:
        if len(trailing) != 1:
            return None
        operand = trailing[0]
        if _is_imm(operand):
            raw = int(operand.imm)
            subtract = bool(getattr(operand, "subtracted", False)) or raw < 0
            offset_lines = _load_u32(offset, abs(raw))
        elif _is_reg(operand):
            offset_lines, value = _guest_source(ins.reg_name(operand.reg), instance, context, offset)
            if value is None:
                return None
            reads.add(value)
            shift_lines = _address_shift(operand, value, offset)
            if shift_lines is None:
                return None
            offset_lines = (*offset_lines, *shift_lines)
            subtract = bool(getattr(operand, "subtracted", False))
        else:
            return None
    elif mem.index:
        index_name = ins.reg_name(mem.index)
        index_lines, value = _guest_source(index_name, instance, context, offset)
        if value is None:
            return None
        reads.add(value)
        shift_lines = _address_shift(memory, value, offset)
        if shift_lines is None:
            return None
        offset_lines = (*index_lines, *shift_lines)
        subtract = bool(getattr(memory, "subtracted", False))
    else:
        raw = int(mem.disp)
        subtract = raw < 0
        offset_lines = _load_u32(offset, abs(raw))
    return _finish_address(base, base_destination, base_lines, offset_lines, reads,
                           subtract=subtract, post_index=post_index, writeback=writeback)


def _semantic_address(memory: Mem, instance: TemplateInstance, context: TemplateContext):
    base_name = f"r{memory.base}"
    base_lines, base = _guest_source(base_name, instance, context, "w6", literal_base=True)
    base_destination = _guest_destination_name(base_name, context)
    post_index = not memory.index
    writeback = memory.wback or post_index
    if base is None or (writeback and base_destination is None):
        return None
    reads = {base}
    amount = memory.imm or 0
    if memory.reg is None:
        offset_lines = _load_u32("w7", amount)
    else:
        index_lines, index = _guest_source(f"r{memory.reg}", instance, context, "w7")
        if index is None:
            return None
        reads.add(index)
        if memory.shift_kind is None:
            shift = () if index == "w7" else (f"mov w7, {index}",)
        elif memory.shift_kind in {"lsl", "lsr", "asr", "ror"} and 0 <= memory.shift_amount <= 31:
            shift = (f"{memory.shift_kind} w7, {index}, #{memory.shift_amount}",)
        else:
            return None
        offset_lines = (*index_lines, *shift)
    subtract = not memory.add and (post_index or memory.reg is not None or amount != 0)
    return _finish_address(base, base_destination, base_lines, offset_lines, reads,
                           subtract=subtract, post_index=post_index, writeback=writeback)


def _finish_address(base, base_destination, base_lines, offset_lines, reads, *,
                    subtract, post_index, writeback):
    lines = [*base_lines, *offset_lines]
    operation = 'sub' if subtract else 'add'
    if post_index:
        lines.append(f"mov w8, {base}")
        lines.append(f"{operation} w11, {base}, w7")
        writeback_value = "w11"
    else:
        lines.append(f"{operation} w8, {base}, w7")
        writeback_value = "w8" if writeback else None
    lines.append("add x12, x28, w8, uxtw")
    return _Address(
        tuple(lines), "w8", "x12", base_destination,
        writeback_value, frozenset(reads),
    )


def _address_shift(memory: Any, source: str, destination: str) -> tuple[str, ...] | None:
    shift_type = int(getattr(memory.shift, "type", 0))
    amount = int(getattr(memory.shift, "value", 0))
    if shift_type == 0:
        return () if source == destination else (f"mov {destination}, {source}",)
    names = {
        int(getattr(arm_const, "ARM_SFT_LSL")): "lsl",
        int(getattr(arm_const, "ARM_SFT_LSR")): "lsr",
        int(getattr(arm_const, "ARM_SFT_ASR")): "asr",
        int(getattr(arm_const, "ARM_SFT_ROR")): "ror",
        int(getattr(arm_const, "ARM_SFT_RRX")): "rrx",
    }
    kind = names.get(shift_type)
    if kind == "rrx":
        return None
    if kind not in {"lsl", "lsr", "asr", "ror"} or not 0 <= amount <= 31:
        return None
    return (f"{kind} {destination}, {source}, #{amount}",)


def _guest_source(
    name: str,
    instance: TemplateInstance,
    context: TemplateContext,
    scratch: str,
    *,
    literal_base: bool = False,
) -> tuple[tuple[str, ...], str | None]:
    normalized = _ALIASES.get(str(name).lower(), str(name).lower())
    if normalized == "r15":
        pc = context.guest_pc + (8 if instance.isa == "A32" else 4)
        if literal_base and instance.isa != "A32":
            pc &= ~3
        return _load_u32(scratch, pc), scratch
    mapped = context.contract["register_map"]["guest_core"].get(normalized)
    return ((), str(mapped)) if mapped is not None else ((), None)


def _guest_destination(ins: Any, operand: Any, context: TemplateContext) -> str | None:
    if not _is_reg(operand):
        return None
    return _guest_destination_name(ins.reg_name(operand.reg), context)


def _guest_destination_name(name: str, context: TemplateContext) -> str | None:
    normalized = _ALIASES.get(str(name).lower(), str(name).lower())
    if normalized == "r15":
        return None
    value = context.contract["register_map"]["guest_core"].get(normalized)
    return str(value) if value is not None else None


def _add_signed(destination: str, source: str, delta: int) -> tuple[str, ...]:
    if delta == 0:
        return (f"mov {destination}, {source}",)
    temporary = "w7" if destination != "w7" else "w6"
    return (*_load_u32(temporary, abs(delta)), f"{'sub' if delta < 0 else 'add'} {destination}, {source}, {temporary}")


def _load_u32(register: str, value: int) -> tuple[str, ...]:
    value &= 0xFFFF_FFFF
    return (
        f"movz {register}, #{value & 0xffff}",
        f"movk {register}, #{value >> 16}, lsl #16",
    )


def _is_reg(operand: Any) -> bool:
    return int(operand.type) == int(arm_const.ARM_OP_REG)


def _is_imm(operand: Any) -> bool:
    return int(operand.type) == int(arm_const.ARM_OP_IMM)


def _is_mem(operand: Any) -> bool:
    return int(operand.type) == int(arm_const.ARM_OP_MEM)
