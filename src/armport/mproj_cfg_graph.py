"""CFG graph construction and pairing helpers for Mproj verification."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from .io import stable_digest
from .mproj_cfg_models import (
    MPROJ_CFG_VERSION,
    MprojCfgEdge,
    MprojCfgNode,
    MprojCfgRegion,
    MprojPairedCfgProof,
)
from .mproj_verification_ir import (
    MprojSourceInstruction,
    mproj_cache_path_outcome,
    mproj_source_path_outcome,
)


def source_control_descriptor(
    *,
    regions: tuple[Any, ...],
    guest_pc: int,
    isa_state: Any,
    size: int,
    decoder: Any | None = None,
) -> dict[str, Any]:
    """Decode one ARM32 PC write into a target-bearing CFG operation."""

    import capstone

    from .mproj_dispatcher import MprojIsaState

    region = next(
        (
            item
            for item in regions
            if item.start <= guest_pc
            and guest_pc + size <= item.start + len(item.data)
        ),
        None,
    )
    if region is None:
        return {"kind": "undecoded", "target_guest_pc": None}
    offset = guest_pc - region.start
    if decoder is None:
        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM,
            (
                capstone.CS_MODE_THUMB
                if isa_state is MprojIsaState.THUMB
                else capstone.CS_MODE_ARM
            )
            | capstone.CS_MODE_LITTLE_ENDIAN,
        )
        decoder.detail = True
    instruction = next(
        decoder.disasm(region.data[offset:offset + size], guest_pc), None
    )
    if instruction is None or instruction.size != size:
        return {"kind": "undecoded", "target_guest_pc": None}
    try:
        groups = {
            instruction.group_name(group)
            for group in instruction.groups
            if instruction.group_name(group)
        }
        targets = [
            int(operand.imm) & 0xFFFF_FFFF
            for operand in instruction.operands
            if operand.type == capstone.CS_OP_IMM
        ]
        registers = tuple(
            instruction.reg_name(operand.reg).lower()
            for operand in instruction.operands
            if operand.type == capstone.CS_OP_REG
        )
    except (AttributeError, capstone.CsError):
        return {"kind": "undecoded", "target_guest_pc": None}
    mnemonic = instruction.mnemonic.lower()
    predicate = _predicated_effect_condition(mnemonic)
    operation = _unpredicated_mnemonic(mnemonic, predicate)
    if "call" in groups:
        kind = "direct_call" if len(targets) == 1 else "indirect_call"
    elif "jump" in groups and len(targets) == 1:
        kind = (
            "unconditional_direct_branch"
            if mnemonic == "b"
            else "conditional_direct_branch"
        )
    elif (
        operation == "pop" and "pc" in registers
        or operation == "bx" and registers == ("lr",)
        or bool(groups & {"ret", "return"})
        and (
            operation in {"ret", "eret", "rfe"}
            or "pc" in registers
        )
    ):
        kind = "indirect_return"
    elif "jump" in groups:
        kind = "indirect_branch"
    else:
        kind = "unsupported_pc_write"
    return {
        "kind": kind,
        "mnemonic": mnemonic,
        "target_guest_pc": targets[0] if len(targets) == 1 else None,
    }


def source_control_flow_region(
    *,
    instructions: tuple[MprojSourceInstruction, ...],
    effects: tuple[dict[str, Any], ...],
    exit_guest_pc: int,
) -> dict[str, Any] | None:
    """Build the exact V8 acyclic intraregion source CFG or fail closed."""

    if len(instructions) != len(effects) or not instructions:
        return None
    if any(
        left.guest_pc + left.size != right.guest_pc
        for left, right in zip(instructions, instructions[1:])
    ):
        return None
    nodes = {item.guest_pc for item in instructions}
    if instructions[-1].guest_pc + instructions[-1].size != exit_guest_pc:
        return None
    successors: dict[int, tuple[int, ...]] = {}
    outcomes: list[dict[str, Any]] = []
    control_nodes = 0
    for instruction, effect in zip(instructions, effects, strict=True):
        pc = instruction.guest_pc
        fallthrough = pc + instruction.size
        writes_pc = "pc" in effect.get("register_writes", ())
        if not writes_pc:
            targets = (fallthrough,)
        else:
            control = effect.get("control_flow") or {}
            kind = control.get("kind")
            target = control.get("target_guest_pc")
            if kind == "conditional_direct_branch" and isinstance(target, int):
                targets = (fallthrough, target)
                control_nodes += 1
                for outcome, destination in (
                    ("fallthrough", fallthrough),
                    ("taken", target),
                ):
                    outcomes.append(
                        mproj_source_path_outcome(
                            instruction_guest_pc=pc,
                            outcome=outcome,
                            target_guest_pc=destination,
                            target_scope=(
                                "local" if destination in nodes else "boundary"
                            ),
                        )
                    )
            elif kind == "unconditional_direct_branch" and isinstance(target, int):
                targets = (target,)
                control_nodes += 1
            else:
                return None
        if any(
            target not in nodes | {exit_guest_pc} or target <= pc
            for target in targets
        ):
            return None
        successors[pc] = tuple(dict.fromkeys(targets))
    if not acyclic_region_is_complete(
        entry=instructions[0].guest_pc,
        exit_value=exit_guest_pc,
        nodes=nodes,
        successors=successors,
    ):
        return None
    return {
        "linear": control_nodes == 0,
        "cfg_version": "source-acyclic-direct-v1",
        "successors": [
            {
                "guest_pc": f"0x{pc:x}",
                "target_guest_pcs": [f"0x{value:x}" for value in successors[pc]],
            }
            for pc in sorted(successors)
        ],
        "required_path_outcomes": outcomes,
        "required_path_outcome_ids": tuple(
            item["outcome_id"] for item in outcomes
        ),
    }


def cache_control_flow_region(
    *,
    cache_code: bytes,
    cache_start: int,
    cache_end: int,
    trace_start: int | None = None,
    trace_end: int | None = None,
) -> dict[str, Any] | None:
    """Build the exact V8 acyclic direct AArch64 CFG or fail closed."""

    import capstone

    trace_start = cache_start if trace_start is None else trace_start
    trace_end = cache_end if trace_end is None else trace_end
    if not 0 <= trace_start <= cache_start < cache_end <= trace_end:
        return None
    decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    decoder.detail = True
    decoder.skipdata = False
    instructions = tuple(decoder.disasm(cache_code, cache_start))
    if (
        not instructions
        or instructions[0].address != cache_start
        or instructions[-1].address + instructions[-1].size != cache_end
        or len(instructions) * 4 != len(cache_code)
    ):
        return None
    nodes = {int(item.address) for item in instructions}
    successors: dict[int, tuple[int, ...]] = {}
    outcomes: list[dict[str, Any]] = []
    control_nodes = 0
    for instruction in instructions:
        pc = int(instruction.address)
        fallthrough = pc + int(instruction.size)
        try:
            groups = {
                instruction.group_name(group)
                for group in instruction.groups
                if instruction.group_name(group)
            }
            targets = [
                int(operand.imm)
                for operand in instruction.operands
                if operand.type == capstone.CS_OP_IMM
            ]
        except (AttributeError, capstone.CsError):
            return None
        is_control = bool(groups & {"jump", "call", "ret", "return"})
        if not is_control:
            destinations = (fallthrough,)
        elif is_conditional_direct_instruction(instruction) and len(targets) == 1:
            destinations = (fallthrough, targets[0])
            control_nodes += 1
            for outcome, destination in (
                ("fallthrough", fallthrough),
                ("taken", targets[0]),
            ):
                outcomes.append(
                    mproj_cache_path_outcome(
                        instruction_offset=pc - trace_start,
                        outcome=outcome,
                        target_code_offset=destination,
                        target_scope=(
                            "local"
                            if trace_start <= destination < trace_end
                            else "boundary"
                        ),
                    )
                )
        elif (
            instruction.mnemonic.lower() == "b"
            and "jump" in groups
            and len(targets) == 1
        ):
            destinations = (targets[0],)
            control_nodes += 1
        else:
            return None
        if any(
            target not in nodes | {cache_end} or target <= pc
            for target in destinations
        ):
            return None
        successors[pc] = tuple(dict.fromkeys(destinations))
    if not acyclic_region_is_complete(
        entry=cache_start,
        exit_value=cache_end,
        nodes=nodes,
        successors=successors,
    ):
        return None
    return {
        "linear": control_nodes == 0,
        "cfg_version": "cache-acyclic-direct-v1",
        "successors": [
            {
                "cache_code_offset": pc,
                "target_code_offsets": list(successors[pc]),
            }
            for pc in sorted(successors)
        ],
        "required_path_outcomes": outcomes,
        "required_path_outcome_ids": tuple(
            item["outcome_id"] for item in outcomes
        ),
    }


def is_conditional_direct_instruction(instruction: Any) -> bool:
    try:
        import capstone

        groups = {
            instruction.group_name(group)
            for group in instruction.groups
            if instruction.group_name(group)
        }
        has_immediate = any(
            operand.type == capstone.CS_OP_IMM
            for operand in instruction.operands
        )
    except (AttributeError, capstone.CsError):
        return False
    return (
        has_immediate
        and "jump" in groups
        and "call" not in groups
        and instruction.mnemonic.lower() != "b"
    )


def acyclic_region_is_complete(
    *,
    entry: int,
    exit_value: int,
    nodes: set[int],
    successors: Mapping[int, tuple[int, ...]],
) -> bool:
    """Require every credited node to be reachable and postdominated by exit."""

    reachable = {entry}
    pending = [entry]
    while pending:
        node = pending.pop()
        for successor in successors.get(node, ()):
            if successor not in reachable:
                reachable.add(successor)
                if successor != exit_value:
                    pending.append(successor)
    if reachable != nodes | {exit_value}:
        return False
    reaches_exit = {exit_value}
    for node in sorted(nodes, reverse=True):
        if successors.get(node) and all(
            successor in reaches_exit for successor in successors[node]
        ):
            reaches_exit.add(node)
    return reaches_exit == nodes | {exit_value}


def build_source_cfg_region(
    *,
    instructions: tuple[MprojSourceInstruction, ...],
    effects: tuple[Mapping[str, Any], ...],
    entry_guest_pc: int,
    materialized_boundaries: Iterable[int],
    declared_exit_guest_pcs: Iterable[int],
    finite_indirect_targets: Mapping[int, tuple[int, ...]] | None = None,
    return_targets: Mapping[int, tuple[int, ...]] | None = None,
) -> tuple[MprojCfgRegion | None, str | None]:
    """Construct one exact ARM32 region including V9 control kinds.

    Backedges are represented as boundary edges only when the loop header has
    independent materialization.  This function describes them but does not
    manufacture recursive unit dependencies.
    """

    if len(instructions) != len(effects) or not instructions:
        return None, "SOURCE_INSTRUCTION_EFFECT_MISMATCH"
    by_pc = {item.guest_pc: item for item in instructions}
    if len(by_pc) != len(instructions) or entry_guest_pc not in by_pc:
        return None, "SOURCE_ENTRY_UNDECLARED"
    materialized = set(int(value) for value in materialized_boundaries)
    declared_exits = set(int(value) for value in declared_exit_guest_pcs)
    finite = dict(finite_indirect_targets or {})
    returns = dict(return_targets or {})
    nodes: list[MprojCfgNode] = []
    edges: list[MprojCfgEdge] = []
    for instruction, effect in zip(instructions, effects, strict=True):
        pc = instruction.guest_pc
        fallthrough = pc + instruction.size
        control = effect.get("control_flow") or {}
        kind = str(control.get("kind") or "fallthrough")
        target = control.get("target_guest_pc")
        nodes.append(
            MprojCfgNode.create(
                side="arm32_source",
                origin=pc,
                size=instruction.size,
                instruction_kind=kind,
            )
        )

        def add_edge(
            destination: int | None,
            edge_kind: str,
            *,
            outcome: str | None = None,
            target_kind: str | None = None,
        ) -> str | None:
            scope = (
                "local"
                if destination in by_pc and destination > pc
                else "boundary"
                if destination in declared_exits or destination in materialized
                else "unknown"
            )
            if destination is not None and destination <= pc:
                if destination not in materialized:
                    return "LOOP_ENTRY_UNMATERIALIZED"
                scope = "boundary"
                edge_kind = "backedge"
            edges.append(
                MprojCfgEdge.create(
                    side="arm32_source",
                    origin=pc,
                    destination=destination,
                    kind=edge_kind,
                    condition=(str(control.get("mnemonic")) if outcome else None),
                    outcome=outcome,
                    target_scope=scope,
                    target_kind=target_kind,
                )
            )
            return None if scope != "unknown" else "SOURCE_EXIT_UNDECLARED"

        failures: list[str | None] = []
        if kind == "fallthrough":
            failures.append(add_edge(fallthrough, "fallthrough"))
        elif kind == "conditional_direct_branch" and isinstance(target, int):
            failures.extend(
                (
                    add_edge(
                        fallthrough,
                        "conditional_fallthrough",
                        outcome="fallthrough",
                    ),
                    add_edge(target, "conditional_taken", outcome="taken"),
                )
            )
        elif kind == "unconditional_direct_branch" and isinstance(target, int):
            failures.append(add_edge(target, "direct_branch"))
        elif kind == "direct_call" and isinstance(target, int):
            failures.append(add_edge(target, "direct_call", target_kind="call"))
        elif kind == "indirect_return":
            targets = tuple(sorted(set(returns.get(pc, ()))))
            if len(targets) != 1:
                return None, "RETURN_ARCHITECTURAL_KEY_AMBIGUOUS"
            predicate = _predicated_effect_condition(
                str(control.get("mnemonic") or effect.get("mnemonic") or "").lower()
            )
            if predicate is not None:
                failures.extend(
                    (
                        add_edge(
                            fallthrough,
                            "conditional_fallthrough",
                            outcome="fallthrough",
                        ),
                        add_edge(
                            targets[0],
                            "return",
                            outcome="taken",
                            target_kind="return",
                        ),
                    )
                )
            else:
                failures.append(
                    add_edge(targets[0], "return", target_kind="return")
                )
        elif kind in {"indirect_branch", "indirect_call"}:
            targets = tuple(sorted(set(finite.get(pc, ()))))
            if not targets:
                edges.append(
                    MprojCfgEdge.create(
                        side="arm32_source",
                        origin=pc,
                        destination=None,
                        kind="opaque_indirect",
                        target_scope="unknown",
                        target_kind=kind,
                    )
                )
                return None, "INDIRECT_TARGET_OPAQUE"
            failures.extend(
                add_edge(value, "finite_indirect", target_kind=kind)
                for value in targets
            )
        else:
            return None, "SOURCE_CONTROL_UNSUPPORTED"
        failure = next((value for value in failures if value is not None), None)
        if failure is not None:
            return None, failure
    region = MprojCfgRegion.create(
        side="arm32_source",
        entry=entry_guest_pc,
        nodes=nodes,
        edges=edges,
        boundary_values=materialized | declared_exits,
    )
    reachable = _reachable_local_nodes(region)
    if reachable != {item.origin for item in region.nodes}:
        return None, "SOURCE_CREDITED_NODE_UNREACHABLE"
    if any(item.target_scope == "unknown" for item in region.edges):
        return None, "SOURCE_EXIT_UNDECLARED"
    return region, None


def build_cache_cfg_region(
    *,
    cache_code: bytes,
    cache_start: int,
    entry_code_offset: int,
    materialized_boundaries: Iterable[int],
    declared_exit_code_offsets: Iterable[int],
    finite_indirect_targets: Mapping[int, tuple[int, ...]] | None = None,
    return_targets: Mapping[int, tuple[int, ...]] | None = None,
    state_bound_outcomes: Mapping[int, str] | None = None,
    allow_unreachable_padding: bool = False,
) -> tuple[MprojCfgRegion | None, str | None]:
    """Construct the corresponding exact AArch64 V9 region."""

    import capstone

    decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    decoder.detail = True
    instructions = tuple(decoder.disasm(cache_code, cache_start))
    if (
        not instructions
        or len(instructions) * 4 != len(cache_code)
        or entry_code_offset not in {int(item.address) for item in instructions}
    ):
        return None, "CACHE_DECODE_INCOMPLETE"
    by_pc = {int(item.address): item for item in instructions}
    materialized = set(int(value) for value in materialized_boundaries)
    declared_exits = set(int(value) for value in declared_exit_code_offsets)
    finite = dict(finite_indirect_targets or {})
    returns = dict(return_targets or {})
    bound_outcomes = dict(state_bound_outcomes or {})
    if any(
        origin not in by_pc or outcome not in {"fallthrough", "taken"}
        for origin, outcome in bound_outcomes.items()
    ):
        return None, "CACHE_STATE_BOUND_OUTCOME_INVALID"
    used_bound_outcomes: set[int] = set()
    nodes: list[MprojCfgNode] = []
    edges: list[MprojCfgEdge] = []
    credited_origins: set[int] = set()
    pending = [entry_code_offset]
    while pending:
        pending_pc = pending.pop()
        if pending_pc in credited_origins:
            continue
        instruction = by_pc.get(pending_pc)
        if instruction is None:
            return None, "CACHE_EXIT_UNDECLARED"
        credited_origins.add(pending_pc)
        pc = int(instruction.address)
        fallthrough = pc + int(instruction.size)
        mnemonic = instruction.mnemonic.lower()
        try:
            groups = {
                instruction.group_name(group)
                for group in instruction.groups
                if instruction.group_name(group)
            }
            immediates = [
                int(operand.imm)
                for operand in instruction.operands
                if operand.type == capstone.CS_OP_IMM
            ]
        except (AttributeError, capstone.CsError):
            return None, "CACHE_DECODE_INCOMPLETE"
        control = bool(groups & {"jump", "call", "ret", "return"})
        instruction_kind = "fallthrough"
        if "call" in groups:
            instruction_kind = "direct_call" if len(immediates) == 1 else "indirect_call"
        elif mnemonic.startswith("ret") or groups & {"ret", "return"}:
            instruction_kind = "return"
        elif "jump" in groups:
            instruction_kind = (
                "conditional_direct_branch"
                if is_conditional_direct_instruction(instruction)
                else "direct_branch"
                if len(immediates) == 1
                else "indirect_branch"
            )
        nodes.append(
            MprojCfgNode.create(
                side="aarch64_cache",
                origin=pc,
                size=int(instruction.size),
                instruction_kind=instruction_kind,
            )
        )

        def add_edge(
            destination: int | None,
            edge_kind: str,
            *,
            outcome: str | None = None,
            target_kind: str | None = None,
        ) -> str | None:
            scope = (
                "local"
                if destination in by_pc and destination > pc
                else "boundary"
                if destination in declared_exits or destination in materialized
                else "unknown"
            )
            if destination is not None and destination <= pc:
                if destination not in materialized:
                    return "LOOP_ENTRY_UNMATERIALIZED"
                scope = "boundary"
                edge_kind = "backedge"
            if (
                destination is not None
                and scope == "local"
                and destination not in credited_origins
            ):
                pending.append(destination)
            edges.append(
                MprojCfgEdge.create(
                    side="aarch64_cache",
                    origin=pc,
                    destination=destination,
                    kind=edge_kind,
                    condition=mnemonic if outcome else None,
                    outcome=outcome,
                    target_scope=scope,
                    target_kind=target_kind,
                )
            )
            return None if scope != "unknown" else "CACHE_EXIT_UNDECLARED"

        failures: list[str | None] = []
        if not control:
            failures.append(add_edge(fallthrough, "fallthrough"))
        elif instruction_kind == "conditional_direct_branch" and len(immediates) == 1:
            bound_outcome = bound_outcomes.get(pc)
            if bound_outcome is not None:
                used_bound_outcomes.add(pc)
            if bound_outcome in {None, "fallthrough"}:
                failures.append(
                    add_edge(
                        fallthrough,
                        "conditional_fallthrough",
                        outcome="fallthrough",
                    )
                )
            if bound_outcome in {None, "taken"}:
                failures.append(
                    add_edge(immediates[0], "conditional_taken", outcome="taken")
                )
        elif instruction_kind == "direct_branch" and len(immediates) == 1:
            failures.append(add_edge(immediates[0], "direct_branch"))
        elif instruction_kind == "direct_call" and len(immediates) == 1:
            failures.append(add_edge(immediates[0], "direct_call", target_kind="call"))
        elif instruction_kind == "return":
            targets = tuple(sorted(set(returns.get(pc, ()))))
            if len(targets) != 1:
                return None, "RETURN_ARCHITECTURAL_KEY_AMBIGUOUS"
            failures.append(add_edge(targets[0], "return", target_kind="return"))
        else:
            targets = tuple(sorted(set(finite.get(pc, ()))))
            if not targets:
                return None, "INDIRECT_TARGET_OPAQUE"
            failures.extend(
                add_edge(value, "finite_indirect", target_kind=instruction_kind)
                for value in targets
            )
        failure = next((value for value in failures if value is not None), None)
        if failure is not None:
            return None, failure
    region = MprojCfgRegion.create(
        side="aarch64_cache",
        entry=entry_code_offset,
        nodes=nodes,
        edges=edges,
        boundary_values=materialized | declared_exits,
    )
    if (
        not allow_unreachable_padding
        and credited_origins != set(by_pc)
    ):
        return None, "CACHE_CREDITED_NODE_UNREACHABLE"
    if used_bound_outcomes != set(bound_outcomes):
        return None, "CACHE_STATE_BOUND_OUTCOME_UNREACHABLE"
    if _reachable_local_nodes(region) != {item.origin for item in region.nodes}:
        return None, "CACHE_CREDITED_NODE_UNREACHABLE"
    return region, None


def pair_cfg_regions(
    *,
    source_region: MprojCfgRegion,
    cache_region: MprojCfgRegion,
    entry_key: Mapping[str, Any],
    binding_identity: int,
    source_effects_digest: str,
    cache_effects_digest: str,
    endpoint_identity_pairs: Iterable[tuple[str, str]] = (),
) -> MprojPairedCfgProof | None:
    """Pair only exact normalized structure/effects; never mnemonics or proximity."""

    if source_region.side != "arm32_source" or cache_region.side != "aarch64_cache":
        return None
    source_shape, source_nodes = _normalized_cfg_shape(source_region)
    cache_shape, cache_nodes = _normalized_cfg_shape(cache_region)
    if (
        source_shape is None
        or cache_shape is None
        or source_shape != cache_shape
        or source_effects_digest != cache_effects_digest
    ):
        return None
    edge_pairs = _pair_normalized_cfg_edges(
        source_region=source_region,
        cache_region=cache_region,
        source_nodes=source_nodes,
        cache_nodes=cache_nodes,
    )
    if edge_pairs is None:
        return None
    endpoint_pairs = tuple(sorted(endpoint_identity_pairs))
    if endpoint_pairs and (
        len(endpoint_pairs) != len(source_region.exits)
        or len(source_region.exits) != len(cache_region.exits)
    ):
        return None
    return MprojPairedCfgProof.create(
        source_region=source_region,
        cache_region=cache_region,
        entry_key=entry_key,
        binding_identity=binding_identity,
        edge_pairs=edge_pairs,
        endpoint_identity_ids=(
            stable_digest({"source": left, "cache": right})
            for left, right in endpoint_pairs
        ),
    )


def pair_state_bound_return_cfg_regions(
    *,
    source_region: MprojCfgRegion,
    cache_region: MprojCfgRegion,
    entry_key: Mapping[str, Any],
    binding_identity: int,
    architectural_guest_pc: int,
    native_target_code_offset: int,
    resolver_target_code_offset: int,
    endpoint_identity_pairs: Iterable[tuple[str, str]],
    architectural_fallthrough_guest_pc: int | None = None,
    normal_target_code_offset: int | None = None,
) -> MprojPairedCfgProof | None:
    """Pair Mproj's exact private RAS hit/miss split to one ARM return.

    This is intentionally separate from general CFG equivalence.  It accepts
    one architectural source return and exactly two cache-private endpoints:
    a native ``ret`` hit and one resolver miss.  A predicated source return
    additionally has one suppressed fallthrough paired to the inverse native
    guard.  No other one-to-many shape is admitted.
    """

    if source_region.side != "arm32_source" or cache_region.side != "aarch64_cache":
        return None
    conditional = (
        architectural_fallthrough_guest_pc is not None
        and normal_target_code_offset is not None
    )
    if (
        (architectural_fallthrough_guest_pc is None)
        != (normal_target_code_offset is None)
        or len(source_region.exits) != (2 if conditional else 1)
        or len(cache_region.exits) != (3 if conditional else 2)
    ):
        return None
    source_nodes = {item.origin: item for item in source_region.nodes}
    cache_nodes = {item.origin: item for item in cache_region.nodes}
    source_returns = tuple(
        item
        for item in source_region.exits
        if item.target_kind == "return"
        and source_nodes.get(item.origin) is not None
        and source_nodes[item.origin].instruction_kind == "indirect_return"
        and item.destination == architectural_guest_pc
        and item.target_scope == "boundary"
    )
    if (
        len(source_returns) != 1
        or conditional
        and source_returns[0].outcome != "taken"
    ):
        return None
    source_exit = source_returns[0]
    native = tuple(
        item
        for item in cache_region.exits
        if item.target_kind == "return"
        and cache_nodes.get(item.origin) is not None
        and cache_nodes[item.origin].instruction_kind == "return"
        and item.destination == native_target_code_offset
        and item.target_scope == "boundary"
    )
    resolver = tuple(
        item
        for item in cache_region.exits
        if item is not (native[0] if len(native) == 1 else None)
        and item.destination == resolver_target_code_offset
        and item.target_scope == "boundary"
        and cache_nodes.get(item.origin) is not None
        and cache_nodes[item.origin].instruction_kind in {
            "conditional_direct_branch",
            "direct_branch",
            "indirect_branch",
        }
    )
    if len(native) != 1 or len(resolver) != 1:
        return None
    normal: tuple[MprojCfgEdge, ...] = ()
    source_normal: tuple[MprojCfgEdge, ...] = ()
    if conditional:
        source_normal = tuple(
            item
            for item in source_region.exits
            if item is not source_exit
            and item.destination == architectural_fallthrough_guest_pc
            and item.target_scope == "boundary"
            and item.kind == "conditional_fallthrough"
            and item.outcome == "fallthrough"
        )
        normal = tuple(
            item
            for item in cache_region.exits
            if item not in {*native, *resolver}
            and item.destination == normal_target_code_offset
            and item.target_scope == "boundary"
            and cache_nodes.get(item.origin) is not None
            and cache_nodes[item.origin].instruction_kind
            == "conditional_direct_branch"
        )
        if len(source_normal) != 1 or len(normal) != 1:
            return None
    if _reachable_local_nodes(source_region) != {
        item.origin for item in source_region.nodes
    } or _reachable_local_nodes(cache_region) != {
        item.origin for item in cache_region.nodes
    }:
        return None
    endpoint_pairs = tuple(sorted(endpoint_identity_pairs))
    if len(endpoint_pairs) != (3 if conditional else 2) or len(
        set(endpoint_pairs)
    ) != len(endpoint_pairs):
        return None
    edge_pairs = [
        (source_exit.edge_id, native[0].edge_id),
        (source_exit.edge_id, resolver[0].edge_id),
    ]
    if conditional:
        edge_pairs.append((source_normal[0].edge_id, normal[0].edge_id))
    return MprojPairedCfgProof.create(
        source_region=source_region,
        cache_region=cache_region,
        entry_key=entry_key,
        binding_identity=binding_identity,
        edge_pairs=edge_pairs,
        endpoint_identity_ids=(
            stable_digest({"source": left, "cache": right})
            for left, right in endpoint_pairs
        ),
    )


def pair_state_bound_resolver_cfg_regions(
    *,
    source_region: MprojCfgRegion,
    cache_region: MprojCfgRegion,
    entry_key: Mapping[str, Any],
    binding_identity: int,
    architectural_guest_pc: int,
    cached_target_code_offset: int,
    resolver_target_code_offset: int,
    endpoint_identity_pairs: Iterable[tuple[str, str]],
) -> MprojPairedCfgProof | None:
    """Pair one ARM indirect transfer with Mproj's cached hit/miss paths."""

    if source_region.side != "arm32_source" or cache_region.side != "aarch64_cache":
        return None
    if len(source_region.exits) != 1 or len(cache_region.exits) != 2:
        return None
    source_exit = source_region.exits[0]
    source_nodes = {item.origin: item for item in source_region.nodes}
    cache_nodes = {item.origin: item for item in cache_region.nodes}
    if (
        source_nodes.get(source_exit.origin) is None
        or source_nodes[source_exit.origin].instruction_kind
        not in {"indirect_branch", "indirect_call"}
        or source_exit.destination != architectural_guest_pc
        or source_exit.target_scope != "boundary"
    ):
        return None
    cached = tuple(
        item
        for item in cache_region.exits
        if item.destination == cached_target_code_offset
        and item.target_scope == "boundary"
        and cache_nodes.get(item.origin) is not None
        and cache_nodes[item.origin].instruction_kind
        in {"indirect_branch", "indirect_call"}
    )
    miss = tuple(
        item
        for item in cache_region.exits
        if item is not (cached[0] if len(cached) == 1 else None)
        and item.destination == resolver_target_code_offset
        and item.target_scope == "boundary"
        and cache_nodes.get(item.origin) is not None
        and cache_nodes[item.origin].instruction_kind
        in {"conditional_direct_branch", "direct_branch"}
    )
    if len(cached) != 1 or len(miss) != 1:
        return None
    if _reachable_local_nodes(source_region) != {
        item.origin for item in source_region.nodes
    } or _reachable_local_nodes(cache_region) != {
        item.origin for item in cache_region.nodes
    }:
        return None
    endpoint_pairs = tuple(sorted(endpoint_identity_pairs))
    if len(endpoint_pairs) != 2 or len(set(endpoint_pairs)) != 2:
        return None
    return MprojPairedCfgProof.create(
        source_region=source_region,
        cache_region=cache_region,
        entry_key=entry_key,
        binding_identity=binding_identity,
        edge_pairs=(
            (source_exit.edge_id, cached[0].edge_id),
            (source_exit.edge_id, miss[0].edge_id),
        ),
        endpoint_identity_ids=(
            stable_digest({"source": left, "cache": right})
            for left, right in endpoint_pairs
        ),
    )


def pair_cfg_edge_identities(
    *, source_region: MprojCfgRegion, cache_region: MprojCfgRegion
) -> tuple[tuple[str, str], ...] | None:
    """Recover exact edge pairs from two already identity-bound CFG regions."""

    if source_region.side != "arm32_source" or cache_region.side != "aarch64_cache":
        return None
    source_shape, source_nodes = _normalized_cfg_shape(source_region)
    cache_shape, cache_nodes = _normalized_cfg_shape(cache_region)
    if source_shape is None or cache_shape is None or source_shape != cache_shape:
        return None
    return _pair_normalized_cfg_edges(
        source_region=source_region,
        cache_region=cache_region,
        source_nodes=source_nodes,
        cache_nodes=cache_nodes,
    )


def _normalized_cfg_shape(
    region: MprojCfgRegion,
) -> tuple[tuple[Any, ...] | None, dict[int, tuple[Any, ...]]]:
    """Canonicalize the reachable basic-block DAG without ISA addresses."""

    edge_lists: dict[int, list[MprojCfgEdge]] = {}
    for edge in region.edges:
        edge_lists.setdefault(edge.origin, []).append(edge)
    outgoing: dict[int, tuple[MprojCfgEdge, ...]] = {}
    for node in region.nodes:
        outgoing[node.origin] = tuple(edge_lists.get(node.origin, ()))
    memo: dict[int, tuple[Any, ...]] = {}
    visiting: set[int] = set()

    def collapse(origin: int) -> int | None:
        seen: set[int] = set()
        while True:
            if origin in seen:
                return None
            seen.add(origin)
            edges = outgoing.get(origin, ())
            if (
                len(edges) != 1
                or edges[0].kind != "fallthrough"
                or edges[0].target_scope != "local"
                or edges[0].destination is None
            ):
                return origin
            origin = int(edges[0].destination)

    def visit(raw_origin: int) -> tuple[Any, ...] | None:
        origin = collapse(raw_origin)
        if origin is None:
            return None
        if origin in memo:
            return memo[origin]
        if origin in visiting:
            return None
        visiting.add(origin)
        descriptors: list[tuple[Any, ...]] = []
        for edge in outgoing.get(origin, ()):
            if edge.target_scope == "local":
                if edge.destination is None:
                    return None
                child = visit(int(edge.destination))
                if child is None:
                    return None
                target = ("local", child)
            else:
                target = ("boundary", _normalized_boundary_kind(edge))
            descriptors.append(
                (
                    _normalized_edge_kind(edge),
                    edge.outcome,
                    edge.target_kind,
                    target,
                )
            )
        visiting.remove(origin)
        value = tuple(sorted(descriptors, key=repr))
        memo[origin] = value
        return value

    entry = collapse(region.entry)
    shape = visit(region.entry)
    if entry is None or shape is None:
        return None, {}
    return shape, memo


def _normalized_edge_kind(edge: MprojCfgEdge) -> str:
    if edge.kind in {"conditional_taken", "conditional_fallthrough"}:
        return "conditional"
    if edge.target_scope != "local" and edge.kind in {
        "fallthrough",
        "direct_branch",
    }:
        return "ordinary_exit"
    return edge.kind


def _normalized_boundary_kind(edge: MprojCfgEdge) -> str:
    if edge.kind in {"conditional_taken", "conditional_fallthrough"}:
        return "conditional_exit"
    if edge.kind in {"fallthrough", "direct_branch"}:
        return "ordinary_exit"
    return edge.kind


def _pair_normalized_cfg_edges(
    *,
    source_region: MprojCfgRegion,
    cache_region: MprojCfgRegion,
    source_nodes: Mapping[int, tuple[Any, ...]],
    cache_nodes: Mapping[int, tuple[Any, ...]],
) -> tuple[tuple[str, str], ...] | None:
    """Pair canonical block edges; ties remain ambiguous and fail closed."""

    source_outgoing: dict[int, list[MprojCfgEdge]] = {}
    cache_outgoing: dict[int, list[MprojCfgEdge]] = {}
    for edge in source_region.edges:
        source_outgoing.setdefault(edge.origin, []).append(edge)
    for edge in cache_region.edges:
        cache_outgoing.setdefault(edge.origin, []).append(edge)

    def outgoing(region: MprojCfgRegion, origin: int) -> tuple[MprojCfgEdge, ...]:
        values = source_outgoing if region is source_region else cache_outgoing
        return tuple(values.get(origin, ()))

    def collapse(region: MprojCfgRegion, origin: int) -> int | None:
        seen: set[int] = set()
        while True:
            if origin in seen:
                return None
            seen.add(origin)
            edges = outgoing(region, origin)
            if (
                len(edges) != 1
                or edges[0].kind != "fallthrough"
                or edges[0].target_scope != "local"
                or edges[0].destination is None
            ):
                return origin
            origin = int(edges[0].destination)

    def descriptor(
        region: MprojCfgRegion,
        edge: MprojCfgEdge,
        nodes: Mapping[int, tuple[Any, ...]],
    ) -> tuple[Any, ...] | None:
        if edge.target_scope == "local":
            if edge.destination is None:
                return None
            child_origin = collapse(region, int(edge.destination))
            if child_origin is None or child_origin not in nodes:
                return None
            target: tuple[Any, ...] = ("local", nodes[child_origin])
        else:
            target = ("boundary", _normalized_boundary_kind(edge))
        return (
            _normalized_edge_kind(edge),
            edge.outcome,
            edge.target_kind,
            target,
        )

    pairs: list[tuple[str, str]] = []
    visited: set[tuple[int, int]] = set()

    def pair_nodes(source_origin: int, cache_origin: int) -> bool:
        source_origin = collapse(source_region, source_origin)  # type: ignore[assignment]
        cache_origin = collapse(cache_region, cache_origin)  # type: ignore[assignment]
        if source_origin is None or cache_origin is None:
            return False
        key = (source_origin, cache_origin)
        if key in visited:
            return True
        visited.add(key)
        source_values = [
            (descriptor(source_region, edge, source_nodes), edge)
            for edge in outgoing(source_region, source_origin)
        ]
        cache_values = [
            (descriptor(cache_region, edge, cache_nodes), edge)
            for edge in outgoing(cache_region, cache_origin)
        ]
        if any(value is None for value, _ in (*source_values, *cache_values)):
            return False
        source_values.sort(key=lambda item: repr(item[0]))
        cache_values.sort(key=lambda item: repr(item[0]))
        if [item[0] for item in source_values] != [item[0] for item in cache_values]:
            return False
        descriptors = [item[0] for item in source_values]
        if len(descriptors) != len(set(descriptors)):
            return False
        for (_, source_edge), (_, cache_edge) in zip(
            source_values, cache_values, strict=True
        ):
            pairs.append((source_edge.edge_id, cache_edge.edge_id))
            if source_edge.target_scope == "local":
                if (
                    source_edge.destination is None
                    or cache_edge.destination is None
                    or not pair_nodes(
                        int(source_edge.destination), int(cache_edge.destination)
                    )
                ):
                    return False
        return True

    if not pair_nodes(source_region.entry, cache_region.entry):
        return None
    return tuple(sorted(set(pairs)))


def _reachable_local_nodes(region: MprojCfgRegion) -> set[int]:
    successors: dict[int, list[int]] = {}
    node_values = {item.origin for item in region.nodes}
    for edge in region.edges:
        if edge.target_scope == "local" and edge.destination in node_values:
            successors.setdefault(edge.origin, []).append(int(edge.destination))
    reachable = {region.entry}
    pending = [region.entry]
    while pending:
        node = pending.pop()
        for successor in successors.get(node, ()):
            if successor not in reachable:
                reachable.add(successor)
                pending.append(successor)
    return reachable


def _predicated_effect_condition(mnemonic: str) -> str | None:
    aliases = {"hs": "cs", "lo": "cc"}
    conditions = {
        "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc",
        "hi", "ls", "ge", "lt", "gt", "le",
    }
    excluded = {
        "adcs", "adds", "ands", "asrs", "bics", "ble", "blt", "bgt", "bge",
        "bhi", "bls", "beq", "bne", "eors", "lsls", "lsrs", "movs", "muls",
        "mvns", "orrs", "rors", "rrxs", "rsbs", "rscs", "sbcs", "subs", "teq",
    }
    conditional_mnemonic = mnemonic.split(".", 1)[0]
    suffix = conditional_mnemonic[-2:]
    return (
        aliases.get(suffix, suffix)
        if len(conditional_mnemonic) > 2
        and conditional_mnemonic not in excluded
        and suffix in conditions
        else None
    )


def _unpredicated_mnemonic(mnemonic: str, condition: str | None) -> str:
    if condition is None:
        return mnemonic
    stem, separator, suffix = mnemonic.partition(".")
    stem = stem[:-2]
    return stem + (separator + suffix if separator else "")


def _predicated_effect_outcome(
    *,
    effect: Mapping[str, Any],
    guest_pc: int,
    condition: str,
    outcome: str,
) -> dict[str, Any]:
    semantic_effect = {
        key: value
        for key, value in effect.items()
        if not str(key).startswith("directed_")
    }
    body = {
        "cfg_version": MPROJ_CFG_VERSION,
        "kind": "source_predicated_instruction",
        "effect_id": str(effect.get("effect_id") or stable_digest(semantic_effect)),
        "guest_pc": f"0x{guest_pc:x}",
        "condition": condition,
        "outcome": outcome,
    }
    return {**body, "outcome_id": stable_digest(body)}


def _arm_branch_condition(mnemonic: str) -> str | None:
    aliases = {"hs": "cs", "lo": "cc"}
    if mnemonic in {"cbz", "cbnz", "tbz", "tbnz"}:
        return mnemonic
    suffix = mnemonic[1:] if mnemonic.startswith("b") else ""
    valid = {
        "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc",
        "hi", "ls", "ge", "lt", "gt", "le",
    }
    return aliases.get(suffix, suffix) if suffix in valid else None


def _arm_condition_holds_for_cfg(condition: str, nzcv: int) -> bool:
    from .mproj_memory_events import arm_condition_holds

    return arm_condition_holds(condition, nzcv)
