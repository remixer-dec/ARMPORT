"""Stack envelope planning and exact return lowering."""

from __future__ import annotations

from typing import Any

from .rule_operands import (
    _INVERSE_CONDITION,
    _conditional_pop_condition,
    _decline,
    _is_branch_mnemonic,
    _is_call_mnemonic,
    _is_return,
    _local_target_offset,
    _mnemonic,
    _operands,
    _register,
    _written_registers,
)

def _plan_stack_rules(
    packet: dict[str, Any],
    instructions: list[dict[str, Any]],
) -> tuple[dict[int, tuple[str, list[str]]], dict[int, int]]:
    """Recognize one balanced source save/restore envelope.

    Source stack slots are deliberately excluded here.  The rule regenerates an
    aligned AAPCS64 frame; it does not pretend ARM's word offsets survived.
    """

    stack_users = [
        item
        for item in instructions
        if _mnemonic(item) in {"push", "pop"}
        or "sp" in {
            *(str(value).lower() for value in item.get("registers_read", [])),
            *(str(value).lower() for value in item.get("registers_written", [])),
        }
    ]
    if not stack_users:
        return {}, {}
    post_indexed_return = _plan_post_indexed_stack_return(
        packet, instructions, stack_users
    )
    if post_indexed_return is not None:
        return post_indexed_return, {}
    pushes = [item for item in instructions if _mnemonic(item) == "push"]
    pops = [
        item
        for item in instructions
        if _mnemonic(item) == "pop"
        or _conditional_pop_condition(_mnemonic(item)) is not None
    ]
    if len(pushes) != 1 or not pops:
        _decline(
            "RULE_STACK_SHAPE_UNSUPPORTED",
            "stack rules require one dominating push and matching exit pops",
        )
    push = pushes[0]
    push_index = instructions.index(push)
    push_offset = int(push["offset"])
    local_targets = {
        target
        for item in instructions
        if _is_branch_mnemonic(_mnemonic(item))
        for target in [
            _local_target_offset(
                str(_operands(item)[-1].get("label", ""))
            )
        ]
        if target is not None
    }
    if any(
        _is_call_mnemonic(_mnemonic(item))
        or _is_branch_mnemonic(_mnemonic(item))
        or _is_return(item)
        or "sp" in {
            *(str(value).lower() for value in item.get("registers_read", [])),
            *(str(value).lower() for value in item.get("registers_written", [])),
        }
        for item in instructions[:push_index]
    ) or any(target <= push_offset for target in local_targets):
        _decline(
            "RULE_STACK_SHAPE_UNSUPPORTED",
            "the source push does not dominate one acyclic frame entry",
        )
    push_names = [_register(item) for item in _operands(push)]
    pop_names = [[_register(item) for item in _operands(pop)] for pop in pops]
    if None in push_names or any(None in names for names in pop_names):
        _decline("RULE_STACK_SHAPE_UNSUPPORTED", "stack register list is malformed")
    saved = [str(item) for item in push_names if item != "lr"]
    if any(
        _written_registers(item) & set(saved)
        for item in instructions[:push_index]
    ):
        _decline(
            "RULE_STACK_SHAPE_UNSUPPORTED",
            "the pre-frame sequence overwrites a register before saving it",
        )
    if (
        "lr" not in push_names
        or any(item not in {f"r{number}" for number in range(4, 12)} for item in saved)
        or any(
            ["lr" if item == "pc" else item for item in names] != push_names
            for names in pop_names
        )
    ):
        _decline(
            "RULE_STACK_SHAPE_UNSUPPORTED",
            "exit restores must match callee-saved registers plus LR/PC",
        )
    if not any(_mnemonic(pop) == "pop" for pop in pops):
        _decline(
            "RULE_STACK_SHAPE_UNSUPPORTED",
            "conditional frame exits need one final unconditional restore",
        )
    for pop, names in zip(pops, pop_names):
        condition = _conditional_pop_condition(_mnemonic(pop))
        if condition is not None:
            if "pc" not in names:
                _decline(
                    "RULE_STACK_SHAPE_UNSUPPORTED",
                    "a conditional pop may only be an exact PC-return exit",
                )
            continue
        if "pc" in names:
            continue
        next_index = instructions.index(pop) + 1
        if next_index >= len(instructions):
            _decline(
                "RULE_STACK_SHAPE_UNSUPPORTED",
                "an LR-restoring pop needs an immediately terminal successor",
            )
        successor = instructions[next_index]
        successor_mnemonic = _mnemonic(successor)
        successor_operands = _operands(successor)
        terminal_tail = bool(
            successor_mnemonic == "b"
            and successor_operands
            and successor_operands[-1].get("type") == "target"
            and _local_target_offset(
                str(successor_operands[-1].get("label", ""))
            ) is None
        )
        if not terminal_tail and not _is_return(successor):
            _decline(
                "RULE_STACK_SHAPE_UNSUPPORTED",
                "an LR-restoring pop needs an immediately terminal successor",
            )
    allowed_sp_offsets = {
        int(push["offset"]),
        *(int(pop["offset"]) for pop in pops),
    }
    ignored_frame_moves: list[dict[str, Any]] = []
    for item in stack_users:
        offset = int(item.get("offset", 0))
        if offset in allowed_sp_offsets:
            continue
        operands = _operands(item)
        if (
            _mnemonic(item) == "mov"
            and len(operands) == 2
            and _register(operands[0]) == "r7"
            and _register(operands[1]) == "sp"
            and not any(
                "r7" in {
                    str(register).lower()
                    for register in later.get("registers_read", [])
                }
                for later in instructions[instructions.index(item) + 1 :]
            )
        ):
            ignored_frame_moves.append(item)
            continue
        _decline(
            "RULE_STACK_DATA_UNSUPPORTED",
            f"source stack data at offset {offset} needs an explicit slot plan",
        )

    target_saved = [_saved_target_register(item) for item in saved]
    stored = [*target_saved, "x30"]
    frame_size = ((len(stored) * 8 + 15) // 16) * 16
    prologue = [f"sub sp, sp, #{frame_size}"] + [
        f"str {register}, [sp, #{index * 8}]"
        for index, register in enumerate(stored)
    ]
    restore = [
        f"ldr {register}, [sp, #{index * 8}]"
        for index, register in enumerate(stored)
    ] + [f"add sp, sp, #{frame_size}"]
    rules: dict[int, tuple[str, list[str]]] = {
        int(push["offset"]): ("stack.frame.prologue", prologue),
    }
    for pop, names in zip(pops, pop_names):
        returns = "pc" in names
        condition = _conditional_pop_condition(_mnemonic(pop))
        emitted = [*restore, *(["ret"] if returns else [])]
        if condition is not None:
            continuation = f".Lstack_pop_continue_{int(pop['offset']):x}"
            emitted = [
                f"b.{_INVERSE_CONDITION[condition]} {continuation}",
                *emitted,
                f"{continuation}:",
            ]
        rules[int(pop["offset"])] = (
            (
                f"return.stack.frame.{condition}"
                if condition is not None
                else "return.stack.frame"
                if returns
                else "stack.frame.restore"
            ),
            emitted,
        )
    for item in ignored_frame_moves:
        rules[int(item["offset"])] = ("stack.frame_pointer.unused", [])
    return rules, {
        int(item["offset"]): push_offset for item in ignored_frame_moves
    }

def _plan_post_indexed_stack_return(
    packet: dict[str, Any],
    instructions: list[dict[str, Any]],
    stack_users: list[dict[str, Any]],
) -> dict[int, tuple[str, list[str]]] | None:
    returns = packet.get("extraction_evidence", {}).get("stack_returns", [])
    if not isinstance(returns, list):
        _decline(
            "RULE_STACK_RETURN_EVIDENCE_INVALID",
            "stack-return extraction evidence is malformed",
        )
    loads = [
        item
        for item in stack_users
        if _is_stack_load_return_instruction(item)
    ]
    stores = [
        item
        for item in stack_users
        if _mnemonic(item) == "str"
        and _operands(item)
        and _register(_operands(item)[0]) == "lr"
    ]
    if not loads and not returns:
        return None
    if not loads or len(stores) != 1 or len(returns) != len(loads):
        _decline(
            "RULE_STACK_RETURN_SHAPE_UNSUPPORTED",
            "post-indexed returns need one LR store and one proof per PC load",
        )
    store = stores[0]
    store_operands = _operands(store)
    store_memory = store_operands[1] if len(store_operands) == 2 else {}
    store_delta = -int(store_memory.get("displacement", 0))
    exact_store = bool(
        store.get("writeback")
        and store_memory.get("type") == "memory"
        and store_memory.get("base") == "sp"
        and not store_memory.get("index")
        and store_delta > 0
        and store_delta % 4 == 0
    )
    if not exact_store:
        _decline(
            "RULE_STACK_RETURN_EVIDENCE_MISMATCH",
            "post-indexed stack return does not match its exact frame proof",
        )
    evidence_by_offset = {
        int(item.get("instruction_offset", -1)): item
        for item in returns
        if isinstance(item, dict)
    }
    if len(evidence_by_offset) != len(returns):
        _decline(
            "RULE_STACK_RETURN_EVIDENCE_INVALID",
            "stack-return proofs do not have unique instruction offsets",
        )
    rules: dict[int, tuple[str, list[str]]] = {
        int(store["offset"]): (
            "stack.lr_store.prologue",
            ["sub sp, sp, #16", "str x30, [sp]"],
        )
    }
    saw_unconditional = False
    load_offsets: set[int] = set()
    for load in loads:
        load_offset = int(load.get("offset", -1))
        load_offsets.add(load_offset)
        load_operands = _operands(load)
        load_memory = load_operands[1] if len(load_operands) == 3 else {}
        update = (
            int(load_operands[2].get("value"))
            if len(load_operands) == 3
            and load_operands[2].get("type") == "immediate"
            else 0
        )
        condition = _stack_load_return_condition(load)
        evidence = evidence_by_offset.get(load_offset)
        evidence_condition = (
            str(evidence.get("condition"))
            if isinstance(evidence, dict) and evidence.get("condition")
            else "al"
        )
        load_kind = (
            "load_multiple_stack_return"
            if _mnemonic(load).startswith("ldm")
            else "post_indexed_stack_return"
        )
        if load_kind == "load_multiple_stack_return":
            update = 4
        exact_evidence = bool(
            isinstance(evidence, dict)
            and evidence.get("kind") == load_kind
            and evidence.get("return_address_source") == "stack_pointer"
            and evidence.get("source_load_width") == 4
            and evidence.get("stack_delta") == update
            and evidence_condition == condition
            and (
                load_kind != "load_multiple_stack_return"
                or (
                    evidence.get("registers_restored") == ["pc"]
                    and evidence.get("addressing_mode") == "increment_after"
                )
            )
            and (
                condition == "al"
                or evidence.get("fallthrough_preserves_stack") is True
            )
        )
        common_shape = bool(
            int(store.get("offset", -1)) < load_offset
            and load.get("writeback")
            and update == store_delta
        )
        if load_kind == "load_multiple_stack_return":
            exact_shape = bool(
                common_shape
                and len(load_operands) == 2
                and _register(load_operands[0]) == "sp"
                and _register(load_operands[1]) == "pc"
            )
        else:
            exact_shape = bool(
                common_shape
                and load_memory.get("type") == "memory"
                and load_memory.get("base") == "sp"
                and not load_memory.get("index")
                and int(load_memory.get("displacement", 0)) == 0
            )
        if not exact_evidence or not exact_shape:
            _decline(
                "RULE_STACK_RETURN_EVIDENCE_MISMATCH",
                "post-indexed stack return does not match its exact frame proof",
            )
        epilogue = ["ldr x30, [sp]", "add sp, sp, #16", "ret"]
        if condition == "al":
            saw_unconditional = True
        else:
            inverse = _INVERSE_CONDITION.get(condition)
            if inverse is None:
                _decline(
                    "RULE_STACK_RETURN_SHAPE_UNSUPPORTED",
                    f"conditional stack return uses unsupported condition {condition!r}",
                )
            continuation = f".Lstack_return_continue_{load_offset:x}"
            epilogue = [f"b.{inverse} {continuation}", *epilogue, f"{continuation}:"]
        rules[load_offset] = (
            (
                (
                    "return.stack.ldm"
                    if load_kind == "load_multiple_stack_return"
                    else "return.stack.post_indexed"
                )
                if condition == "al"
                else (
                    f"return.stack.ldm.{condition}"
                    if load_kind == "load_multiple_stack_return"
                    else f"return.stack.post_indexed.{condition}"
                )
            ),
            epilogue,
        )
    stack_user_offsets = {int(item.get("offset", -1)) for item in stack_users}
    if (
        not saw_unconditional
        or len(stack_users) != 1 + len(loads)
        or stack_user_offsets != {int(store["offset"]), *load_offsets}
    ):
        _decline(
            "RULE_STACK_RETURN_EVIDENCE_MISMATCH",
            "conditional stack-return paths need one final unconditional restore",
        )
    return rules

def _stack_load_return_condition(instruction: dict[str, Any]) -> str | None:
    mnemonic = _mnemonic(instruction)
    for base in ("ldr", "ldm"):
        if mnemonic == base:
            return "al"
        if mnemonic.startswith(base) and mnemonic[len(base):] in _INVERSE_CONDITION:
            return mnemonic[len(base):]
    return None

def _is_stack_load_return_instruction(instruction: dict[str, Any]) -> bool:
    if _stack_load_return_condition(instruction) is None:
        return False
    operands = _operands(instruction)
    if _mnemonic(instruction).startswith("ldm"):
        return bool(
            len(operands) == 2
            and _register(operands[0]) == "sp"
            and _register(operands[1]) == "pc"
        )
    return bool(operands and _register(operands[0]) == "pc")

def _saved_target_register(source: str) -> str:
    number = int(source[1:])
    return f"x{number + 15}"

def _translate_return(instruction: dict[str, Any]) -> tuple[str, list[str]]:
    mnemonic = _mnemonic(instruction)
    operands = _operands(instruction)
    if (
        mnemonic == "bx"
        and len(operands) == 1
        and _register(operands[0]) == "lr"
        and not instruction.get("writeback")
    ):
        return "return.bx_lr", ["ret"]
    if (
        mnemonic == "mov"
        and len(operands) == 2
        and _register(operands[0]) == "pc"
        and _register(operands[1]) == "lr"
        and not instruction.get("writeback")
    ):
        return "return.mov_pc_lr", ["ret"]
    _decline(
        "RULE_RETURN_UNSUPPORTED",
        f"return form {mnemonic!r} is not an ordinary LR return",
    )
