"""Exact, architecture-neutral CFG records for Mproj verification units.

The compatibility builder uses this module for two purposes: preserving the
V8 acyclic-region decision byte-for-byte, and describing the larger V9
frontier (calls, returns, indirect exits, and loop backedges) without guessing
an executable contract.  Admission remains fail closed unless every outgoing
edge has an independently named boundary.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .io import stable_digest
from .mproj_bridge import MprojCacheError
from .mproj_verification_ir import (
    MprojSourceInstruction,
    mproj_cache_path_outcome,
    mproj_source_path_outcome,
)


MPROJ_CFG_SCHEMA_VERSION = 1
MPROJ_CFG_VERSION = "paired-exact-cfg-v2-directed-predicates"


@dataclass(frozen=True, slots=True)
class MprojDirectedPathRecipe:
    target_outcome_id: str
    branch_guest_pc: int
    desired_outcome: str
    gpr_overrides: tuple[tuple[int, int], ...]
    nzcv_override: int | None
    fpscr_nzcv_override: int | None
    derivation: str
    recipe_id: str

    @classmethod
    def create(
        cls,
        *,
        target_outcome_id: str,
        branch_guest_pc: int,
        desired_outcome: str,
        gpr_overrides: Mapping[int, int],
        nzcv_override: int | None,
        fpscr_nzcv_override: int | None = None,
        derivation: str,
    ) -> "MprojDirectedPathRecipe":
        overrides = tuple(
            sorted((int(index), int(value) & 0xFFFF_FFFF) for index, value in gpr_overrides.items())
        )
        if (
            len(target_outcome_id) != 64
            or desired_outcome not in {"taken", "fallthrough"}
            or any(not 0 <= index <= 12 for index, _ in overrides)
            or nzcv_override is not None and not 0 <= nzcv_override <= 0xF
            or fpscr_nzcv_override is not None
            and not 0 <= fpscr_nzcv_override <= 0xF
        ):
            raise MprojCacheError("MPROJ_CFG_RECIPE: invalid directed path recipe")
        body = {
            "cfg_version": MPROJ_CFG_VERSION,
            "target_outcome_id": target_outcome_id,
            "branch_guest_pc": f"0x{branch_guest_pc:x}",
            "desired_outcome": desired_outcome,
            "gpr_overrides": [[index, value] for index, value in overrides],
            "nzcv_override": nzcv_override,
            "fpscr_nzcv_override": fpscr_nzcv_override,
            "derivation": derivation,
        }
        return cls(
            target_outcome_id,
            branch_guest_pc,
            desired_outcome,
            overrides,
            nzcv_override,
            fpscr_nzcv_override,
            derivation,
            stable_digest(body),
        )


@dataclass(frozen=True, slots=True)
class MprojCfgNode:
    side: str
    origin: int
    size: int
    instruction_kind: str
    node_id: str

    @classmethod
    def create(
        cls, *, side: str, origin: int, size: int, instruction_kind: str
    ) -> "MprojCfgNode":
        body = {
            "schema_version": MPROJ_CFG_SCHEMA_VERSION,
            "cfg_version": MPROJ_CFG_VERSION,
            "side": side,
            "origin": origin,
            "size": size,
            "instruction_kind": instruction_kind,
        }
        return cls(side, origin, size, instruction_kind, stable_digest(body))

    def as_record(self) -> dict[str, Any]:
        return {
            "side": self.side,
            "origin": self.origin,
            "size": self.size,
            "instruction_kind": self.instruction_kind,
            "node_id": self.node_id,
        }


@dataclass(frozen=True, slots=True)
class MprojCfgEdge:
    side: str
    origin: int
    destination: int | None
    kind: str
    condition: str | None
    outcome: str | None
    target_scope: str
    target_kind: str | None
    edge_id: str

    @classmethod
    def create(
        cls,
        *,
        side: str,
        origin: int,
        destination: int | None,
        kind: str,
        condition: str | None = None,
        outcome: str | None = None,
        target_scope: str,
        target_kind: str | None = None,
    ) -> "MprojCfgEdge":
        if target_scope not in {"local", "boundary", "unknown"}:
            raise MprojCacheError("MPROJ_CFG_EDGE: invalid target scope")
        body = {
            "schema_version": MPROJ_CFG_SCHEMA_VERSION,
            "cfg_version": MPROJ_CFG_VERSION,
            "side": side,
            "origin": origin,
            "destination": destination,
            "kind": kind,
            "condition": condition,
            "outcome": outcome,
            "target_scope": target_scope,
            "target_kind": target_kind,
        }
        return cls(
            side,
            origin,
            destination,
            kind,
            condition,
            outcome,
            target_scope,
            target_kind,
            stable_digest(body),
        )

    def as_record(self) -> dict[str, Any]:
        return {
            "side": self.side,
            "origin": self.origin,
            "destination": self.destination,
            "kind": self.kind,
            "condition": self.condition,
            "outcome": self.outcome,
            "target_scope": self.target_scope,
            "target_kind": self.target_kind,
            "edge_id": self.edge_id,
        }


@dataclass(frozen=True, slots=True)
class MprojCfgRegion:
    side: str
    entry: int
    nodes: tuple[MprojCfgNode, ...]
    edges: tuple[MprojCfgEdge, ...]
    exits: tuple[MprojCfgEdge, ...]
    boundary_values: tuple[int, ...]
    region_id: str

    @classmethod
    def create(
        cls,
        *,
        side: str,
        entry: int,
        nodes: Iterable[MprojCfgNode],
        edges: Iterable[MprojCfgEdge],
        boundary_values: Iterable[int] = (),
    ) -> "MprojCfgRegion":
        node_values = tuple(sorted(nodes, key=lambda item: item.origin))
        edge_values = tuple(
            sorted(edges, key=lambda item: (item.origin, item.kind, item.edge_id))
        )
        exits = tuple(item for item in edge_values if item.target_scope != "local")
        boundaries = tuple(sorted(set(int(value) for value in boundary_values)))
        body = {
            "schema_version": MPROJ_CFG_SCHEMA_VERSION,
            "cfg_version": MPROJ_CFG_VERSION,
            "side": side,
            "entry": entry,
            "node_ids": [item.node_id for item in node_values],
            "edge_ids": [item.edge_id for item in edge_values],
            "boundary_values": list(boundaries),
        }
        return cls(
            side,
            entry,
            node_values,
            edge_values,
            exits,
            boundaries,
            stable_digest(body),
        )


@dataclass(frozen=True, slots=True)
class MprojPairedCfgProof:
    source_region_id: str
    cache_region_id: str
    entry_key: dict[str, Any]
    binding_identity: int
    edge_pairs: tuple[tuple[str, str], ...]
    endpoint_identity_ids: tuple[str, ...]
    proof_id: str

    @classmethod
    def create(
        cls,
        *,
        source_region: MprojCfgRegion,
        cache_region: MprojCfgRegion,
        entry_key: Mapping[str, Any],
        binding_identity: int,
        edge_pairs: Iterable[tuple[str, str]],
        endpoint_identity_ids: Iterable[str] = (),
    ) -> "MprojPairedCfgProof":
        pairs = tuple(sorted((str(left), str(right)) for left, right in edge_pairs))
        endpoints = tuple(sorted(set(str(value) for value in endpoint_identity_ids)))
        body = {
            "schema_version": MPROJ_CFG_SCHEMA_VERSION,
            "cfg_version": MPROJ_CFG_VERSION,
            "source_region_id": source_region.region_id,
            "cache_region_id": cache_region.region_id,
            "entry_key": dict(entry_key),
            "binding_identity": binding_identity,
            "edge_pairs": [list(item) for item in pairs],
            "endpoint_identity_ids": list(endpoints),
        }
        return cls(
            source_region.region_id,
            cache_region.region_id,
            dict(entry_key),
            binding_identity,
            pairs,
            endpoints,
            stable_digest(body),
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
    except (AttributeError, capstone.CsError):
        return {"kind": "undecoded", "target_guest_pc": None}
    mnemonic = instruction.mnemonic.lower()
    if "call" in groups:
        kind = "direct_call" if len(targets) == 1 else "indirect_call"
    elif "jump" in groups and len(targets) == 1:
        kind = (
            "unconditional_direct_branch"
            if mnemonic == "b"
            else "conditional_direct_branch"
        )
    elif groups & {"ret", "return"} or mnemonic in {"bx", "pop"}:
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
            failures.append(add_edge(targets[0], "return", target_kind="return"))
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
    nodes: list[MprojCfgNode] = []
    edges: list[MprojCfgEdge] = []
    for instruction in instructions:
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
            failures.extend(
                (
                    add_edge(
                        fallthrough,
                        "conditional_fallthrough",
                        outcome="fallthrough",
                    ),
                    add_edge(immediates[0], "conditional_taken", outcome="taken"),
                )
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


def normalized_cfg_effect_digest(
    region: MprojCfgRegion, *, memory_contract: str = "absent"
) -> str | None:
    """Return a side-neutral control/effect digest for a bounded CFG region.

    Linear lowering instructions are deliberately collapsed.  The digest is
    independently derived on each ISA side and describes only the part that
    static construction can prove: control shape, typed exits, and the memory
    contract class.  Register/value equivalence remains an execution proof.
    """

    shape, _ = _normalized_cfg_shape(region)
    if shape is None:
        return None
    return stable_digest(
        {
            "cfg_effect_contract": "side-neutral-basic-block-v1",
            "shape": shape,
            "memory_contract": memory_contract,
        }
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


def build_directed_path_recipes(
    *,
    source_instructions: Iterable[MprojSourceInstruction],
    effects: Iterable[Mapping[str, Any]],
) -> tuple[tuple[MprojDirectedPathRecipe, ...], tuple[dict[str, Any], ...]]:
    """Back-solve small ARM comparisons into one state per required edge."""

    instructions = tuple(source_instructions)
    values = tuple(
        dict(item) for item in effects if item.get("side") == "arm32_source"
    )
    if len(instructions) != len(values):
        return (), ({"reason": "source_effect_alignment_missing"},)
    nodes = {item.guest_pc for item in instructions}
    recipes: list[MprojDirectedPathRecipe] = []
    rejected: list[dict[str, Any]] = []
    reachability_prefix: list[MprojDirectedPathRecipe] = []
    for branch_index, (instruction, effect) in enumerate(
        zip(instructions, values, strict=True)
    ):
        control = effect.get("control_flow") or {}
        direct_branch = control.get("kind") == "conditional_direct_branch"
        mnemonic = str(
            control.get("mnemonic") or effect.get("mnemonic") or ""
        ).lower()
        condition = (
            _arm_branch_condition(mnemonic)
            if direct_branch
            else _predicated_effect_condition(mnemonic)
        )
        if condition is None:
            continue
        target = control.get("target_guest_pc") if direct_branch else None
        if direct_branch and not isinstance(target, int):
            rejected.append(
                {"guest_pc": instruction.guest_pc, "reason": "branch_target_missing"}
            )
            continue
        decision_recipes: list[MprojDirectedPathRecipe] = []
        for desired, destination in (
            ("fallthrough", instruction.guest_pc + instruction.size),
            ("taken", int(target) if direct_branch else instruction.guest_pc),
        ):
            outcome = (
                mproj_source_path_outcome(
                    instruction_guest_pc=instruction.guest_pc,
                    outcome=desired,
                    target_guest_pc=destination,
                    target_scope="local" if destination in nodes else "boundary",
                )
                if direct_branch
                else _predicated_effect_outcome(
                    effect=effect,
                    guest_pc=instruction.guest_pc,
                    condition=condition,
                    outcome=("suppressed" if desired == "fallthrough" else "executed"),
                )
            )
            solved = _solve_branch_input(
                effects=values,
                branch_index=branch_index,
                mnemonic=mnemonic if direct_branch else f"b{condition}",
                condition=condition,
                desired_taken=desired == "taken",
            )
            if solved is None:
                rejected.append(
                    {
                        "guest_pc": instruction.guest_pc,
                        "outcome_id": outcome["outcome_id"],
                        "reason": "comparison_expression_unsupported",
                    }
                )
                continue
            overrides, nzcv, fpscr_nzcv, derivation = solved
            merged = _merge_directed_recipe_inputs(
                (*reachability_prefix,),
                overrides=overrides,
                nzcv=nzcv,
                fpscr_nzcv=fpscr_nzcv,
            )
            if merged is None:
                rejected.append(
                    {
                        "guest_pc": instruction.guest_pc,
                        "outcome_id": outcome["outcome_id"],
                        "reason": "path_prefix_constraints_conflict",
                    }
                )
                continue
            merged_overrides, merged_nzcv, merged_fpscr = merged
            recipe = MprojDirectedPathRecipe.create(
                    target_outcome_id=str(outcome["outcome_id"]),
                    branch_guest_pc=instruction.guest_pc,
                    desired_outcome=desired,
                    gpr_overrides=merged_overrides,
                    nzcv_override=merged_nzcv,
                    fpscr_nzcv_override=merged_fpscr,
                    derivation=(
                        derivation
                        if not reachability_prefix
                        else f"{derivation}:with_{len(reachability_prefix)}_prefix_edges"
                    ),
            )
            recipes.append(recipe)
            decision_recipes.append(recipe)
        if direct_branch:
            fallthrough = next(
                (
                    item
                    for item in decision_recipes
                    if item.desired_outcome == "fallthrough"
                ),
                None,
            )
            if fallthrough is not None:
                reachability_prefix.append(fallthrough)
    return tuple(recipes), tuple(rejected)


def _merge_directed_recipe_inputs(
    prefix: tuple[MprojDirectedPathRecipe, ...],
    *,
    overrides: Mapping[int, int],
    nzcv: int | None,
    fpscr_nzcv: int | None,
) -> tuple[dict[int, int], int | None, int | None] | None:
    merged = {int(index): int(value) for index, value in overrides.items()}
    merged_nzcv = nzcv
    merged_fpscr = fpscr_nzcv
    for recipe in prefix:
        for index, value in recipe.gpr_overrides:
            prior = merged.setdefault(index, value)
            if prior != value:
                return None
        if recipe.nzcv_override is not None:
            if merged_nzcv is not None and merged_nzcv != recipe.nzcv_override:
                return None
            merged_nzcv = recipe.nzcv_override
        if recipe.fpscr_nzcv_override is not None:
            if (
                merged_fpscr is not None
                and merged_fpscr != recipe.fpscr_nzcv_override
            ):
                return None
            merged_fpscr = recipe.fpscr_nzcv_override
    return merged, merged_nzcv, merged_fpscr


def _predicated_effect_condition(mnemonic: str) -> str | None:
    aliases = {"hs": "cs", "lo": "cc"}
    conditions = {
        "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc",
        "hi", "ls", "ge", "lt", "gt", "le",
    }
    excluded = {"teq", "ble", "blt", "bgt", "bge", "bhi", "bls", "beq", "bne"}
    suffix = mnemonic[-2:]
    return (
        aliases.get(suffix, suffix)
        if len(mnemonic) > 2 and mnemonic not in excluded and suffix in conditions
        else None
    )


def _predicated_effect_outcome(
    *,
    effect: Mapping[str, Any],
    guest_pc: int,
    condition: str,
    outcome: str,
) -> dict[str, Any]:
    body = {
        "cfg_version": MPROJ_CFG_VERSION,
        "kind": "source_predicated_instruction",
        "effect_id": str(effect.get("effect_id") or stable_digest(dict(effect))),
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


def _solve_branch_input(
    *,
    effects: tuple[dict[str, Any], ...],
    branch_index: int,
    mnemonic: str,
    condition: str | None,
    desired_taken: bool,
) -> tuple[dict[int, int], int | None, int | None, str] | None:
    from .mproj_memory_events import arm_condition_holds

    branch_operands = tuple(effects[branch_index].get("operands") or ())
    if mnemonic in {"cbz", "cbnz"}:
        register = _operand_register(branch_operands, 0)
        if register is None:
            return None
        zero = desired_taken == (mnemonic == "cbz")
        overrides: dict[int, int] = {}
        if not _assign_register_value(
            effects, branch_index, register, 0 if zero else 1, overrides, set()
        ):
            return None
        return overrides, None, None, "backward_cbz_live_input"
    if mnemonic in {"tbz", "tbnz"}:
        register = _operand_register(branch_operands, 0)
        bit = _operand_immediate(branch_operands, 1)
        if register is None or bit is None or not 0 <= bit < 32:
            return None
        bit_set = desired_taken == (mnemonic == "tbnz")
        overrides = {}
        if not _assign_register_value(
            effects,
            branch_index,
            register,
            (1 << bit) if bit_set else 0,
            overrides,
            set(),
        ):
            return None
        return overrides, None, None, "backward_tbz_live_input"
    if condition is None:
        return None
    writer_index = next(
        (
            index
            for index in range(branch_index - 1, -1, -1)
            if _effect_writes_flags(effects[index])
        ),
        None,
    )
    if writer_index is None:
        nzcv = next(
            (
                value
                for value in range(16)
                if arm_condition_holds(condition, value) == desired_taken
            ),
            None,
        )
        return ({}, nzcv, None, "direct_guest_nzcv") if nzcv is not None else None
    writer = effects[writer_index]
    operation = str(writer.get("mnemonic", "")).lower()
    operands = tuple(writer.get("operands") or ())
    if operation == "vmrs" and any(
        str(item.get("name", "")).lower() == "fpscr"
        for item in operands
        if isinstance(item, Mapping)
    ):
        fpscr_nzcv = next(
            (
                value
                for value in range(16)
                if arm_condition_holds(condition, value) == desired_taken
            ),
            None,
        )
        return (
            ({}, None, fpscr_nzcv, "direct_fpscr_nzcv_via_vmrs")
            if fpscr_nzcv is not None
            else None
        )
    left_register = _operand_register(operands, 0)
    if left_register is None or operation not in {"cmp", "cmn", "tst", "teq"}:
        return None
    right_register = _operand_register(operands, 1)
    right_immediate = _operand_immediate(operands, 1)
    if right_register is None and right_immediate is None:
        return None
    boundary = {0, 1, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF}
    if right_immediate is not None:
        boundary.update(
            {
                right_immediate & 0xFFFF_FFFF,
                (right_immediate - 1) & 0xFFFF_FFFF,
                (right_immediate + 1) & 0xFFFF_FFFF,
            }
        )
        pairs = ((left, right_immediate & 0xFFFF_FFFF) for left in sorted(boundary))
    else:
        pairs = (
            (left, right)
            for left in sorted(boundary)
            for right in sorted(boundary)
        )
    for left, right in pairs:
        nzcv = _nzcv_for_compare(operation, left, right)
        if arm_condition_holds(condition, nzcv) != desired_taken:
            continue
        overrides: dict[int, int] = {}
        if not _assign_register_value(
            effects, writer_index, left_register, left, overrides, set()
        ):
            continue
        if right_register is not None and not _assign_register_value(
            effects, writer_index, right_register, right, overrides, set()
        ):
            continue
        return overrides, None, None, f"backward_{operation}_live_inputs"
    return None


def _effect_writes_flags(effect: Mapping[str, Any]) -> bool:
    mnemonic = str(effect.get("mnemonic", "")).lower()
    return bool(
        mnemonic in {"cmp", "cmn", "tst", "teq"}
        or (effect.get("flags") or {}).get("writes_nzcv")
        or "cpsr" in {str(item).lower() for item in effect.get("register_writes", ())}
    )


def _assign_register_value(
    effects: tuple[dict[str, Any], ...],
    before: int,
    register: str,
    value: int,
    overrides: dict[int, int],
    seen: set[tuple[int, str]],
) -> bool:
    index = _arm_gpr_index(register)
    if index is None or (before, register) in seen:
        return False
    writer_index = next(
        (
            candidate
            for candidate in range(before - 1, -1, -1)
            if register.lower()
            in {str(item).lower() for item in effects[candidate].get("register_writes", ())}
        ),
        None,
    )
    if writer_index is None:
        prior = overrides.setdefault(index, value & 0xFFFF_FFFF)
        return prior == (value & 0xFFFF_FFFF)
    writer = effects[writer_index]
    operands = tuple(writer.get("operands") or ())
    mnemonic = str(writer.get("mnemonic", "")).lower()
    if mnemonic.startswith("mov"):
        immediate = _operand_immediate(operands, 1)
        source = _operand_register(operands, 1)
        if immediate is not None:
            return (immediate & 0xFFFF_FFFF) == (value & 0xFFFF_FFFF)
        if source is not None:
            return _assign_register_value(
                effects,
                writer_index,
                source,
                value,
                overrides,
                seen | {(before, register)},
            )
    if mnemonic.startswith(("add", "sub")):
        source = _operand_register(operands, 1)
        immediate = _operand_immediate(operands, 2)
        if source is not None and immediate is not None:
            prior = (
                value - immediate
                if mnemonic.startswith("add")
                else value + immediate
            ) & 0xFFFF_FFFF
            return _assign_register_value(
                effects,
                writer_index,
                source,
                prior,
                overrides,
                seen | {(before, register)},
            )
    return False


def _operand_register(operands: tuple[Any, ...], index: int) -> str | None:
    if index >= len(operands) or not isinstance(operands[index], Mapping):
        return None
    item = operands[index]
    return str(item.get("name", "")).lower() if item.get("type") == "register" else None


def _operand_immediate(operands: tuple[Any, ...], index: int) -> int | None:
    if index >= len(operands) or not isinstance(operands[index], Mapping):
        return None
    item = operands[index]
    return int(item.get("value", 0)) if item.get("type") == "immediate" else None


def _arm_gpr_index(name: str) -> int | None:
    normalized = {"sb": "r9", "sl": "r10", "fp": "r11", "ip": "r12"}.get(
        name.lower(), name.lower()
    )
    if normalized.startswith("r") and normalized[1:].isdigit():
        value = int(normalized[1:])
        return value if 0 <= value <= 12 else None
    return None


def _nzcv_for_compare(operation: str, left: int, right: int) -> int:
    mask = 0xFFFF_FFFF
    left &= mask
    right &= mask
    if operation in {"tst", "teq"}:
        result = left & right if operation == "tst" else left ^ right
        return ((result >> 31) << 3) | (int(result == 0) << 2)
    if operation == "cmn":
        wide = left + right
        result = wide & mask
        carry = int(wide > mask)
        overflow = int((~(left ^ right) & (left ^ result) & 0x8000_0000) != 0)
    else:
        result = (left - right) & mask
        carry = int(left >= right)
        overflow = int(((left ^ right) & (left ^ result) & 0x8000_0000) != 0)
    return ((result >> 31) << 3) | (int(result == 0) << 2) | (carry << 1) | overflow


# Compatibility aliases keep existing callers and V8 tests stable while the
# implementation lives in this dedicated module.
_source_control_flow_region = source_control_flow_region
_cache_control_flow_region = cache_control_flow_region
_is_conditional_direct_instruction = is_conditional_direct_instruction
_acyclic_region_is_complete = acyclic_region_is_complete
_source_control_descriptor = source_control_descriptor
