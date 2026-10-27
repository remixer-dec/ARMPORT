"""Branch, call, and jump-table control rule planning."""

from __future__ import annotations

from typing import Any

from .rule_operands import (
    _CONDITIONS,
    _RuleContext,
    _decline,
    _immediate,
    _local_target_offset,
    _mnemonic,
    _operand_shape,
    _operands,
    _register,
)
from .rule_scalar import _raw_work_register, _shift

def _plan_a32_jump_table_rules(
    packet: dict[str, Any],
    instructions: list[dict[str, Any]],
) -> tuple[
    dict[int, tuple[str, list[str]]],
    frozenset[int],
    dict[int, int],
]:
    """Rebuild exact A32 ADDls-PC tables as symbolic AArch64 veneers."""

    raw_tables = packet.get("extraction_evidence", {}).get("jump_tables", [])
    if not packet.get("has_switch"):
        return {}, frozenset(), {}
    if not isinstance(raw_tables, list) or not raw_tables:
        _decline(
            "RULE_JUMP_TABLE_EVIDENCE_INVALID",
            "switch classification has no extraction table proof",
        )
    by_offset = {int(item.get("offset", -1)): item for item in instructions}
    if len(by_offset) != len(instructions):
        _decline("RULE_PLAN_MISMATCH", "instruction offsets are not unique")
    rules: dict[int, tuple[str, list[str]]] = {}
    skipped: set[int] = set()
    emission_owners: dict[int, int] = {}
    for table in raw_tables:
        if (
            not isinstance(table, dict)
            or table.get("kind") != "a32_add_pc_branch_veneers"
            or table.get("bounds_proof")
            != "adjacent_cmp_and_addls_same_index_register"
            or table.get("target_proof")
            != "complete_in_range_unconditional_a32_branch_veneers"
        ):
            _decline(
                "RULE_JUMP_TABLE_EVIDENCE_INVALID",
                "jump-table proof is outside the exact A32 branch-veneer family",
            )
        dispatch_offset = int(table.get("instruction_offset", -1))
        bound_offset = int(table.get("bound_instruction_offset", -1))
        table_offset = int(table.get("table_offset", -1))
        table_address = int(table.get("table_address", -1))
        entry_count = int(table.get("entry_count", 0))
        maximum = int(table.get("maximum_index", -1))
        index_register = str(table.get("index_register", "")).lower()
        target_offsets = [int(item) for item in table.get("target_offsets", [])]
        resolved_offsets = [
            int(item) for item in table.get("resolved_target_offsets", [])
        ]
        function_start = table_address - table_offset
        default_offset = int(table.get("default_target", -1)) - function_start
        expected_targets = [
            dispatch_offset + 8 + ordinal * 4
            for ordinal in range(entry_count)
        ]
        compare = by_offset.get(bound_offset)
        dispatch = by_offset.get(dispatch_offset)
        default_veneer = by_offset.get(default_offset)
        if (
            entry_count <= 0
            or maximum != entry_count - 1
            or int(table.get("entry_width", 0)) != 4
            or int(table.get("table_size", 0)) != entry_count * 4
            or table_offset != dispatch_offset + 8
            or default_offset != dispatch_offset + 4
            or target_offsets != expected_targets
            or len(resolved_offsets) != entry_count
            or compare is None
            or dispatch is None
            or default_veneer is None
            or bound_offset + int(compare.get("size", 0)) != dispatch_offset
            or _mnemonic(compare) != "cmp"
            or _mnemonic(dispatch) != "addls"
            or _mnemonic(default_veneer) != "b"
        ):
            _decline(
                "RULE_JUMP_TABLE_EVIDENCE_MISMATCH",
                "A32 table shape no longer matches its extraction proof",
            )
        compare_operands = _operands(compare)
        dispatch_operands = _operands(dispatch)
        if (
            len(compare_operands) != 2
            or _register(compare_operands[0]) != index_register
            or _immediate(compare_operands[1]) != maximum
            or len(dispatch_operands) != 3
            or [_register(item) for item in dispatch_operands]
            != ["pc", "pc", index_register]
            or int(dispatch_operands[2].get("shift_type", 0)) != 2
            or int(dispatch_operands[2].get("shift_value", 0)) != 2
        ):
            _decline(
                "RULE_JUMP_TABLE_EVIDENCE_MISMATCH",
                "A32 compare/index/shift facts changed after extraction",
            )
        default_label = _branch_target(
            _operands(default_veneer), "b", default_offset
        )
        if _local_target_offset(default_label) is None:
            _decline(
                "RULE_JUMP_TABLE_TARGET_INVALID",
                "A32 table default veneer is not a local direct branch",
            )
        target_labels: list[str] = []
        for source_offset, resolved_offset in zip(
            target_offsets, resolved_offsets, strict=True
        ):
            veneer = by_offset.get(source_offset)
            if veneer is None or _mnemonic(veneer) != "b":
                _decline(
                    "RULE_JUMP_TABLE_EVIDENCE_MISMATCH",
                    "A32 table veneer is missing from the instruction stream",
                )
            label = _branch_target(_operands(veneer), "b", source_offset)
            if _local_target_offset(label) != resolved_offset:
                _decline(
                    "RULE_JUMP_TABLE_TARGET_INVALID",
                    "A32 table veneer target changed after extraction",
                )
            target_labels.append(label)
        consumed = {default_offset, *target_offsets}
        if skipped & consumed or dispatch_offset in rules:
            _decline(
                "RULE_JUMP_TABLE_EVIDENCE_MISMATCH",
                "A32 table composites overlap",
            )
        index = _raw_work_register(
            index_register, "bounded jump table", dispatch_offset
        )
        native_table = f".Lrule_switch_{dispatch_offset:04x}"
        emitted = [
            f"b.hi {default_label}",
            f"adr x17, {native_table}",
            f"add x17, x17, {index}, uxtw #2",
            "br x17",
            f"{native_table}:",
            *(f"b {label}" for label in target_labels),
        ]
        rules[dispatch_offset] = (
            "control.a32_bounded_jump_table",
            emitted,
        )
        skipped.update(consumed)
        emission_owners.update(
            {source_offset: dispatch_offset for source_offset in consumed}
        )
    return rules, frozenset(skipped), emission_owners

def _pc_link_producer(instruction, kind):
    operands = _operands(instruction)
    if kind == "a32_mov_lr_pc_branch_call":
        return (_mnemonic(instruction) == "mov" and
                [_register(item) for item in operands] == ["lr", "pc"])
    return (_mnemonic(instruction) in {"add", "sub"} and len(operands) == 3
            and [_register(item) for item in operands[:2]] == ["lr", "pc"]
            and operands[2] == {"type": "immediate", "value": 0}
            and instruction.get("registers_written") == ["lr"]
            and instruction.get("registers_read") == ["pc"])


def _plan_a32_mov_lr_pc_call_rules(
    packet: dict[str, Any],
    instructions: list[dict[str, Any]],
    *,
    call_targets: frozenset[str],
    call_lowerings: dict[str, dict[str, str]],
) -> tuple[
    dict[int, tuple[str, list[str]]],
    frozenset[int],
    frozenset[int],
    dict[int, int],
]:
    """Lower an extraction-proved A32 MOV LR,PC / B pair as one BL."""

    raw = packet.get("extraction_evidence", {}).get("direct_call_idioms", [])
    if not isinstance(raw, list):
        _decline(
            "RULE_DIRECT_CALL_EVIDENCE_INVALID",
            "direct-call idiom evidence is malformed",
        )
    if not raw:
        return {}, frozenset(), frozenset(), {}
    by_offset = {
        int(item.get("offset", -1)): item
        for item in instructions
        if isinstance(item, dict)
    }
    rules: dict[int, tuple[str, list[str]]] = {}
    skipped: set[int] = set()
    branches: set[int] = set()
    emission_owners: dict[int, int] = {}
    for evidence in raw:
        if (
            not isinstance(evidence, dict)
            or (evidence.get("kind"), evidence.get("proof")) not in {
                ("a32_mov_lr_pc_branch_call", "adjacent_unconditional_a32_mov_lr_pc_and_branch"),
                ("a32_pc_to_lr_branch_call", "adjacent_unconditional_a32_pc_to_lr_and_branch"),
            }
            or evidence.get("target_mode") not in {"arm", "thumb"}
        ):
            _decline(
                "RULE_DIRECT_CALL_EVIDENCE_INVALID",
                "direct-call idiom is outside the exact A32 family",
            )
        producer_offset = int(evidence.get("producer_instruction_offset", -1))
        branch_offset = int(evidence.get("branch_instruction_offset", -1))
        return_offset = int(evidence.get("return_instruction_offset", -1))
        producer = by_offset.get(producer_offset)
        branch = by_offset.get(branch_offset)
        if (
            producer is None
            or branch is None
            or producer_offset in rules
            or branch_offset in skipped
            or not _pc_link_producer(producer, evidence["kind"])
            or _mnemonic(branch) != "b"
            or int(producer.get("size", 0)) != 4
            or int(branch.get("size", 0)) != 4
            or producer_offset + 4 != branch_offset
            or branch_offset + 4 != return_offset
            or producer.get("writeback")
        ):
            _decline(
                "RULE_DIRECT_CALL_EVIDENCE_MISMATCH",
                "A32 MOV-LR-PC call pair no longer matches extraction evidence",
            )
        operands = _operands(branch)
        if len(operands) != 1 or operands[0].get("type") != "target":
            _decline(
                "RULE_DIRECT_CALL_EVIDENCE_MISMATCH",
                "A32 direct-call branch target is malformed",
            )
        target = str(operands[0].get("label", ""))
        if target not in call_targets or _local_target_offset(target) is not None:
            _decline(
                "RULE_DIRECT_CALL_EVIDENCE_MISMATCH",
                "A32 direct-call target disagrees with packet call evidence",
            )
        family, emitted = _emit_call_target(
            target,
            call_lowerings.get(target),
            tail=False,
        )
        rules[producer_offset] = (
            f"call.{'a32_mov_lr_pc' if evidence['kind'] == 'a32_mov_lr_pc_branch_call' else 'a32_pc_to_lr'}.{family}",
            emitted,
        )
        skipped.add(branch_offset)
        branches.add(branch_offset)
        emission_owners[branch_offset] = producer_offset
    return (
        rules,
        frozenset(skipped),
        frozenset(branches),
        emission_owners,
    )

def _translate_call(
    instruction: dict[str, Any], context: _RuleContext
) -> tuple[str, list[str]]:
    mnemonic = _mnemonic(instruction)
    offset = int(instruction.get("offset", 0))
    operands = _operands(instruction)
    if len(operands) != 1 or operands[0].get("type") != "target":
        _operand_shape(mnemonic, offset)
    source_target = str(operands[0].get("label", ""))
    if source_target not in context.call_targets:
        _decline(
            "RULE_CALL_EVIDENCE_MISMATCH",
            f"call target {source_target!r} is absent from packet evidence",
        )
    lowering = context.call_lowerings.get(source_target)
    tail = mnemonic not in {"bl", "blx"}
    family, emitted = _emit_call_target(source_target, lowering, tail=tail)
    suffix = ".tail" if tail else ""
    return f"call.{family}{suffix}", emitted

def _emit_call_target(
    source_target: str,
    lowering: dict[str, str] | None,
    *,
    tail: bool,
) -> tuple[str, list[str]]:
    target = lowering["target"] if lowering else source_target
    setup: list[str] = []
    if lowering:
        kind = lowering["kind"]
        if kind == "tail_call" and source_target.startswith(
            ("__aeabi_memcpy", "__aeabi_memmove")
        ):
            setup.append("uxtw x2, w2")
        elif kind == "tail_call" and source_target.startswith(("_Znwj", "_Znaj")):
            setup.append("uxtw x0, w0")
        elif kind == "aeabi_memset":
            setup.extend(("mov w3, w1", "mov w1, w2", "uxtw x2, w3"))
        elif kind == "aeabi_memclr":
            setup.extend(("uxtw x2, w1", "mov w1, wzr"))
        elif kind == "aeabi_atexit":
            pass
        elif kind != "tail_call":
            _decline(
                "RULE_HELPER_LOWERING_UNSUPPORTED",
                f"compiler-helper lowering {kind!r} is not implemented",
            )
    target_mnemonic = "b" if tail else "bl"
    family = "helper" if lowering else "direct"
    return family, [*setup, f"{target_mnemonic} {target}"]

def _translate_branch(
    instruction: dict[str, Any], context: _RuleContext
) -> tuple[str, list[str]]:
    mnemonic = _mnemonic(instruction)
    operands = _operands(instruction)
    offset = int(instruction.get("offset", 0))
    target = _branch_target(operands, mnemonic, offset)
    target_offset = _local_target_offset(target)
    if mnemonic == "b" and target in context.call_targets and target_offset is None:
        return _translate_call(instruction, context)
    if target_offset not in context.instruction_offsets:
        _decline(
            "RULE_BRANCH_TARGET_UNSUPPORTED",
            f"branch at source offset {offset} does not target an instruction",
        )
    if mnemonic == "b":
        return "control.branch", [f"b {target}"]
    if mnemonic in _CONDITIONS:
        return f"control.branch.{_CONDITIONS[mnemonic]}", [
            f"b.{_CONDITIONS[mnemonic]} {target}"
        ]
    if mnemonic in {"cbz", "cbnz"}:
        if len(operands) != 2:
            _operand_shape(mnemonic, offset)
        register = _branch_register(operands[0], mnemonic, offset, context)
        return f"control.{mnemonic}", [f"{mnemonic} {register}, {target}"]
    _decline(
        "RULE_BRANCH_UNSUPPORTED",
        f"branch {mnemonic!r} at source offset {offset} has no exact rule",
    )

def _branch_register(
    operand: dict[str, Any],
    mnemonic: str,
    offset: int,
    context: _RuleContext,
) -> str:
    name = _register(operand)
    if name is None or _shift(operand, mnemonic, offset) is not None:
        _operand_shape(mnemonic, offset)
    if name in context.pointer_registers_at_offset.get(offset, frozenset()):
        if name.startswith("r") and name[1:].isdigit() and 0 <= int(name[1:]) <= 3:
            return f"x{int(name[1:])}"
    return _raw_work_register(name, mnemonic, offset)

def _branch_target(
    operands: list[dict[str, Any]], mnemonic: str, offset: int
) -> str:
    expected = 2 if mnemonic in {"cbz", "cbnz"} else 1
    if len(operands) != expected:
        _operand_shape(mnemonic, offset)
    target = operands[-1]
    if target.get("type") != "target" or not isinstance(target.get("label"), str):
        _operand_shape(mnemonic, offset)
    return str(target["label"])
