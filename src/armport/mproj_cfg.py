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
from itertools import product
import math
import struct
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
MPROJ_DIRECTED_RECIPE_VERSION = (
    "exact-backward-solver-v7-integer-expression-closure"
)
_DIRECTED_GUEST_DATA_BASE = 0x3000_0000
_DIRECTED_GUEST_DATA_SIZE = 0x1_0000
_DIRECTED_GUEST_STACK_BASE = 0x3FF0_0000
_DIRECTED_GUEST_STACK_POINTER = _DIRECTED_GUEST_STACK_BASE + 0x8000
_DIRECTED_GUEST_STACK_TAG = _DIRECTED_GUEST_DATA_SIZE
_DIRECTED_VLDR_BASE_OFFSET = 0x2000
_DIRECTED_GPR_LOAD_SLOT_STRIDE = 0x1000


@dataclass(frozen=True, slots=True)
class MprojDirectedPathRecipe:
    target_outcome_id: str
    branch_guest_pc: int
    desired_outcome: str
    gpr_overrides: tuple[tuple[int, int], ...]
    vector_u32_overrides: tuple[tuple[int, int], ...]
    guest_data_u32_overrides: tuple[tuple[int, int], ...]
    guest_stack_u32_overrides: tuple[tuple[int, int], ...]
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
        vector_u32_overrides: Mapping[int, int],
        guest_data_u32_overrides: Mapping[int, int],
        nzcv_override: int | None,
        fpscr_nzcv_override: int | None = None,
        derivation: str,
        guest_stack_u32_overrides: Mapping[int, int] | None = None,
    ) -> "MprojDirectedPathRecipe":
        overrides = tuple(
            sorted((int(index), int(value) & 0xFFFF_FFFF) for index, value in gpr_overrides.items())
        )
        vector_overrides = tuple(
            sorted(
                (int(index), int(value) & 0xFFFF_FFFF)
                for index, value in vector_u32_overrides.items()
            )
        )
        memory_overrides = tuple(
            sorted(
                (int(offset), int(value) & 0xFFFF_FFFF)
                for offset, value in guest_data_u32_overrides.items()
            )
        )
        stack_overrides = tuple(
            sorted(
                (int(offset), int(value) & 0xFFFF_FFFF)
                for offset, value in (guest_stack_u32_overrides or {}).items()
            )
        )
        if (
            len(target_outcome_id) != 64
            or desired_outcome not in {"taken", "fallthrough"}
            or any(not 0 <= index <= 12 for index, _ in overrides)
            or any(not 0 <= index < 64 for index, _ in vector_overrides)
            or any(
                offset < 0
                or offset + 4 > _DIRECTED_GUEST_DATA_SIZE
                or offset % 4
                for offset, _ in memory_overrides
            )
            or any(
                offset < 0
                or offset + 4 > _DIRECTED_GUEST_DATA_SIZE
                or offset % 4
                for offset, _ in stack_overrides
            )
            or nzcv_override is not None and not 0 <= nzcv_override <= 0xF
            or fpscr_nzcv_override is not None
            and not 0 <= fpscr_nzcv_override <= 0xF
        ):
            raise MprojCacheError("MPROJ_CFG_RECIPE: invalid directed path recipe")
        body = {
            "cfg_version": MPROJ_CFG_VERSION,
            "directed_recipe_version": MPROJ_DIRECTED_RECIPE_VERSION,
            "target_outcome_id": target_outcome_id,
            "branch_guest_pc": f"0x{branch_guest_pc:x}",
            "desired_outcome": desired_outcome,
            "gpr_overrides": [[index, value] for index, value in overrides],
            "vector_u32_overrides": [
                [index, value] for index, value in vector_overrides
            ],
            "guest_data_u32_overrides": [
                [offset, value] for offset, value in memory_overrides
            ],
            "guest_stack_u32_overrides": [
                [offset, value] for offset, value in stack_overrides
            ],
            "nzcv_override": nzcv_override,
            "fpscr_nzcv_override": fpscr_nzcv_override,
            "derivation": derivation,
        }
        return cls(
            target_outcome_id,
            branch_guest_pc,
            desired_outcome,
            overrides,
            vector_overrides,
            memory_overrides,
            stack_overrides,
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
) -> MprojPairedCfgProof | None:
    """Pair Mproj's exact private RAS hit/miss split to one ARM return.

    This is intentionally separate from general CFG equivalence.  It accepts
    one architectural source return and exactly two cache-private endpoints:
    a native ``ret`` hit and one resolver miss.  No other one-to-many shape is
    admitted.
    """

    if source_region.side != "arm32_source" or cache_region.side != "aarch64_cache":
        return None
    if len(source_region.exits) != 1 or len(cache_region.exits) != 2:
        return None
    source_exit = source_region.exits[0]
    source_nodes = {item.origin: item for item in source_region.nodes}
    cache_nodes = {item.origin: item for item in cache_region.nodes}
    if (
        source_exit.target_kind != "return"
        or source_nodes.get(source_exit.origin) is None
        or source_nodes[source_exit.origin].instruction_kind != "indirect_return"
        or source_exit.destination != architectural_guest_pc
        or source_exit.target_scope != "boundary"
    ):
        return None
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
            (source_exit.edge_id, native[0].edge_id),
            (source_exit.edge_id, resolver[0].edge_id),
        ),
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
                reachability_prefix=tuple(reachability_prefix),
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
            (
                overrides,
                vector_overrides,
                memory_overrides,
                nzcv,
                fpscr_nzcv,
                derivation,
            ) = solved
            prefix_to_merge = (
                ()
                if derivation == "forward_exact_f32_path_inputs"
                else tuple(reachability_prefix)
            )
            merged = _merge_directed_recipe_inputs(
                prefix_to_merge,
                overrides=overrides,
                vector_overrides=vector_overrides,
                memory_overrides=memory_overrides,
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
            (
                merged_overrides,
                merged_vector_overrides,
                merged_memory_overrides,
                merged_nzcv,
                merged_fpscr,
            ) = merged
            recipe = MprojDirectedPathRecipe.create(
                    target_outcome_id=str(outcome["outcome_id"]),
                    branch_guest_pc=instruction.guest_pc,
                    desired_outcome=desired,
                    gpr_overrides=merged_overrides,
                    vector_u32_overrides=merged_vector_overrides,
                    guest_data_u32_overrides={
                        offset: value
                        for offset, value in merged_memory_overrides.items()
                        if offset < _DIRECTED_GUEST_STACK_TAG
                    },
                    guest_stack_u32_overrides={
                        offset - _DIRECTED_GUEST_STACK_TAG: value
                        for offset, value in merged_memory_overrides.items()
                        if offset >= _DIRECTED_GUEST_STACK_TAG
                    },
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
    vector_overrides: Mapping[int, int],
    memory_overrides: Mapping[int, int],
    nzcv: int | None,
    fpscr_nzcv: int | None,
) -> tuple[
    dict[int, int],
    dict[int, int],
    dict[int, int],
    int | None,
    int | None,
] | None:
    merged = {int(index): int(value) for index, value in overrides.items()}
    merged_vector = {
        int(index): int(value) for index, value in vector_overrides.items()
    }
    merged_memory = {
        int(offset): int(value) for offset, value in memory_overrides.items()
    }
    merged_nzcv = nzcv
    merged_fpscr = fpscr_nzcv
    for recipe in prefix:
        for index, value in recipe.gpr_overrides:
            prior = merged.setdefault(index, value)
            if prior != value:
                return None
        for index, value in recipe.vector_u32_overrides:
            prior = merged_vector.setdefault(index, value)
            if prior != value:
                return None
        for offset, value in recipe.guest_data_u32_overrides:
            prior = merged_memory.setdefault(offset, value)
            if prior != value:
                return None
        for offset, value in recipe.guest_stack_u32_overrides:
            tagged_offset = _DIRECTED_GUEST_STACK_TAG + offset
            prior = merged_memory.setdefault(tagged_offset, value)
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
    return merged, merged_vector, merged_memory, merged_nzcv, merged_fpscr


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
    reachability_prefix: tuple[MprojDirectedPathRecipe, ...] = (),
) -> tuple[
    dict[int, int],
    dict[int, int],
    dict[int, int],
    int | None,
    int | None,
    str,
] | None:
    from .mproj_memory_events import arm_condition_holds

    branch_operands = tuple(effects[branch_index].get("operands") or ())
    if mnemonic in {"cbz", "cbnz"}:
        register = _operand_register(branch_operands, 0)
        if register is None:
            return None
        zero = desired_taken == (mnemonic == "cbz")
        overrides: dict[int, int] = {}
        memory_overrides: dict[int, int] = {}
        if not _assign_register_value(
            effects,
            branch_index,
            register,
            0 if zero else 1,
            overrides,
            set(),
            memory_overrides,
        ):
            return None
        return (
            overrides,
            {},
            memory_overrides,
            None,
            None,
            "backward_cbz_live_input",
        )
    if mnemonic in {"tbz", "tbnz"}:
        register = _operand_register(branch_operands, 0)
        bit = _operand_immediate(branch_operands, 1)
        if register is None or bit is None or not 0 <= bit < 32:
            return None
        bit_set = desired_taken == (mnemonic == "tbnz")
        overrides = {}
        memory_overrides = {}
        if not _assign_register_value(
            effects,
            branch_index,
            register,
            (1 << bit) if bit_set else 0,
            overrides,
            set(),
            memory_overrides,
        ):
            return None
        return (
            overrides,
            {},
            memory_overrides,
            None,
            None,
            "backward_tbz_live_input",
        )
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
        return ({}, {}, {}, nzcv, None, "direct_guest_nzcv") if nzcv is not None else None
    writer = effects[writer_index]
    operation = str(writer.get("mnemonic", "")).lower()
    operands = tuple(writer.get("operands") or ())
    if operation == "vmrs" and any(
        str(item.get("name", "")).lower() == "fpscr"
        for item in operands
        if isinstance(item, Mapping)
    ):
        fpscr_writer_index = next(
            (
                index
                for index in range(writer_index - 1, -1, -1)
                if {str(item).lower() for item in effects[index].get("register_writes", ())}
                & {"fpscr", "fpscr_nzcv"}
            ),
            None,
        )
        if fpscr_writer_index is not None:
            fp_path_solved = _solve_f32_path_input(
                effects=effects,
                branch_index=branch_index,
                condition=condition,
                desired_taken=desired_taken,
            )
            if fp_path_solved is not None:
                gpr, vector, memory = fp_path_solved
                return (
                    gpr,
                    vector,
                    memory,
                    None,
                    None,
                    "forward_exact_f32_path_inputs",
                )
            fp_solved = _solve_f32_compare_input(
                effects=effects,
                compare_index=fpscr_writer_index,
                condition=condition,
                desired_taken=desired_taken,
                initial_gpr_overrides={
                    index: value
                    for recipe in reachability_prefix
                    for index, value in recipe.gpr_overrides
                },
                initial_vector_overrides={
                    index: value
                    for recipe in reachability_prefix
                    for index, value in recipe.vector_u32_overrides
                },
                initial_memory_overrides={
                    offset: value
                    for recipe in reachability_prefix
                    for offset, value in recipe.guest_data_u32_overrides
                }
                | {
                    _DIRECTED_GUEST_STACK_TAG + offset: value
                    for recipe in reachability_prefix
                    for offset, value in recipe.guest_stack_u32_overrides
                },
            )
            if fp_solved is None:
                return None
            gpr, vector, memory = fp_solved
            return (
                gpr,
                vector,
                memory,
                None,
                None,
                "backward_vcmpe_exact_f32_inputs",
            )
        fpscr_nzcv = next(
            (
                value
                for value in range(16)
                if arm_condition_holds(condition, value) == desired_taken
            ),
            None,
        )
        return (
            ({}, {}, {}, None, fpscr_nzcv, "direct_fpscr_nzcv_via_vmrs")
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
    for register in (left_register, right_register):
        if register is None:
            continue
        constant = _constant_register_value(
            effects, writer_index, register, set()
        )
        if constant is not None:
            boundary.update(
                {
                    constant,
                    (constant - 1) & 0xFFFF_FFFF,
                    (constant + 1) & 0xFFFF_FFFF,
                }
            )
    preferred_register_values = {
        register: value
        for register in (left_register, right_register)
        if register is not None
        and (
            value := _future_memory_base_value(
                effects=effects,
                after=branch_index,
                register=register,
            )
        )
        is not None
    }
    boundary.update(preferred_register_values.values())
    if right_immediate is not None:
        boundary.update(
            {
                right_immediate & 0xFFFF_FFFF,
                (right_immediate - 1) & 0xFFFF_FFFF,
                (right_immediate + 1) & 0xFFFF_FFFF,
            }
        )
        pairs = [
            (left, right_immediate & 0xFFFF_FFFF)
            for left in sorted(boundary)
        ]
    else:
        pairs = [
            (left, right)
            for left in sorted(boundary)
            for right in sorted(boundary)
        ]
    pairs.sort(
        key=lambda pair: (
            sum(
                pair[ordinal] != preferred_register_values[register]
                for ordinal, register in enumerate(
                    (left_register, right_register)
                )
                if register in preferred_register_values
            ),
            pair,
        )
    )
    for left, right in pairs:
        nzcv = _nzcv_for_compare(operation, left, right)
        if arm_condition_holds(condition, nzcv) != desired_taken:
            continue
        overrides = {
            index: value
            for recipe in reachability_prefix
            for index, value in recipe.gpr_overrides
        }
        memory_overrides = {
            offset: value
            for recipe in reachability_prefix
            for offset, value in recipe.guest_data_u32_overrides
        } | {
            _DIRECTED_GUEST_STACK_TAG + offset: value
            for recipe in reachability_prefix
            for offset, value in recipe.guest_stack_u32_overrides
        }
        if not _assign_register_value(
            effects,
            writer_index,
            left_register,
            left,
            overrides,
            set(),
            memory_overrides,
        ):
            continue
        if right_register is not None and not _assign_register_value(
            effects,
            writer_index,
            right_register,
            right,
            overrides,
            set(),
            memory_overrides,
        ):
            continue
        return (
            overrides,
            {},
            memory_overrides,
            None,
            None,
            f"backward_{operation}_live_inputs",
        )
    return None


def _solve_f32_path_input(
    *,
    effects: tuple[dict[str, Any], ...],
    branch_index: int,
    condition: str,
    desired_taken: bool,
) -> tuple[dict[int, int], dict[int, int], dict[int, int]] | None:
    """Enumerate a small exact F32 entry domain for the whole path prefix."""

    written_lanes: set[int] = set()
    entry_lanes: list[int] = []
    dynamic_loads: list[int] = []
    candidate_bits = [
        0x0000_0000,
        0x3F80_0000,
        0xBF80_0000,
        0x4000_0000,
        0xC000_0000,
        0x7FC0_0001,
    ]
    for index, effect in enumerate(effects[:branch_index + 1]):
        operands = tuple(effect.get("operands") or ())
        for name in effect.get("register_reads") or ():
            lane = _arm_s_register_index(str(name))
            if lane is not None and lane not in written_lanes and lane not in entry_lanes:
                entry_lanes.append(lane)
        mnemonic = str(effect.get("mnemonic", "")).lower()
        destination = _arm_s_register_index(_operand_register(operands, 0) or "")
        if mnemonic == "vldr" and destination is not None:
            address = operands[1] if len(operands) > 1 else None
            if (
                isinstance(address, Mapping)
                and address.get("type") == "memory"
                and _arm_gpr_index(str(address.get("base", ""))) is not None
            ):
                dynamic_loads.append(index)
        if mnemonic == "vmov.f32":
            immediate = _operand_floating_point(operands, 1)
            encoded = _f32_bits(immediate) if immediate is not None else None
            if encoded is not None and encoded not in candidate_bits:
                candidate_bits.append(encoded)
        for name in effect.get("register_writes") or ():
            lane = _arm_s_register_index(str(name))
            if lane is not None:
                written_lanes.add(lane)
    variables = [*(('lane', lane) for lane in entry_lanes), *(('load', index) for index in dynamic_loads)]
    if len(variables) > 7:
        return None
    for values in product(candidate_bits, repeat=len(variables)):
        assignment = dict(zip(variables, values, strict=True))
        lanes = {
            int(key): int(value)
            for (kind, key), value in assignment.items()
            if kind == "lane"
        }
        fp_nzcv: int | None = None
        guest_nzcv: int | None = None
        valid = True
        for index, effect in enumerate(effects[:branch_index + 1]):
            mnemonic = str(effect.get("mnemonic", "")).lower()
            operands = tuple(effect.get("operands") or ())
            destination = _arm_s_register_index(_operand_register(operands, 0) or "")
            if mnemonic == "vldr" and destination is not None:
                lanes[destination] = assignment.get(("load", index))
            elif mnemonic == "vmov.f32" and destination is not None:
                immediate = _operand_floating_point(operands, 1)
                source = _arm_s_register_index(_operand_register(operands, 1) or "")
                lanes[destination] = (
                    _f32_bits(immediate)
                    if immediate is not None
                    else lanes.get(source) if source is not None else None
                )
            elif mnemonic in {"vadd.f32", "vsub.f32"} and destination is not None:
                left = _arm_s_register_index(_operand_register(operands, 1) or "")
                right = _arm_s_register_index(_operand_register(operands, 2) or "")
                left_value = lanes.get(left) if left is not None else None
                right_value = lanes.get(right) if right is not None else None
                lanes[destination] = (
                    _f32_arithmetic_bits(mnemonic, left_value, right_value)
                    if left_value is not None and right_value is not None
                    else None
                )
            elif mnemonic in {"vcmp.f32", "vcmpe.f32"}:
                left = _arm_s_register_index(_operand_register(operands, 0) or "")
                left_value = lanes.get(left) if left is not None else None
                right_lane = _arm_s_register_index(_operand_register(operands, 1) or "")
                immediate = _operand_floating_point(operands, 1)
                right_value = (
                    lanes.get(right_lane)
                    if right_lane is not None
                    else _f32_bits(immediate) if immediate is not None else None
                )
                fp_nzcv = _f32_compare_nzcv(left_value, right_value)
            elif mnemonic == "vmrs":
                guest_nzcv = fp_nzcv
            direct_condition = _arm_branch_condition(mnemonic)
            predicated_condition = _predicated_effect_condition(mnemonic)
            decision_condition = direct_condition or predicated_condition
            if decision_condition is None:
                continue
            expected = desired_taken if index == branch_index else False
            if (
                guest_nzcv is None
                or _condition_holds(decision_condition, guest_nzcv) != expected
            ):
                valid = False
                break
        if not valid:
            continue
        vector_overrides = {
            lane: assignment[("lane", lane)] for lane in entry_lanes
        }
        gpr_overrides: dict[int, int] = {}
        memory_overrides: dict[int, int] = {}
        for load_index in dynamic_loads:
            writer = effects[load_index]
            if not _assign_f32_vldr_value(
                effects=effects,
                writer_index=load_index,
                writer=writer,
                operands=tuple(writer.get("operands") or ()),
                value=assignment[("load", load_index)],
                gpr_overrides=gpr_overrides,
                memory_overrides=memory_overrides,
            ):
                valid = False
                break
        if valid:
            return gpr_overrides, vector_overrides, memory_overrides
    return None


def _condition_holds(condition: str, nzcv: int) -> bool:
    from .mproj_memory_events import arm_condition_holds

    return arm_condition_holds(condition, nzcv)


def _f32_compare_nzcv(left: int | None, right: int | None) -> int | None:
    if left is None or right is None:
        return None
    left_value = _f32_value(left)
    right_value = _f32_value(right)
    if math.isnan(left_value) or math.isnan(right_value):
        return 0x3
    if left_value == right_value:
        return 0x6
    return 0x8 if left_value < right_value else 0x2


def _solve_f32_compare_input(
    *,
    effects: tuple[dict[str, Any], ...],
    compare_index: int,
    condition: str,
    desired_taken: bool,
    initial_gpr_overrides: Mapping[int, int] | None = None,
    initial_vector_overrides: Mapping[int, int] | None = None,
    initial_memory_overrides: Mapping[int, int] | None = None,
) -> tuple[dict[int, int], dict[int, int], dict[int, int]] | None:
    """Back-solve exact scalar F32 producers into replayable entry state."""

    from .mproj_memory_events import arm_condition_holds

    effect = effects[compare_index]
    if str(effect.get("mnemonic", "")).lower() not in {"vcmp.f32", "vcmpe.f32"}:
        return None
    operands = tuple(effect.get("operands") or ())
    if len(operands) < 2:
        return None
    lanes: list[int] = []
    operand_specs: list[tuple[str, int | float]] = []
    for operand in operands[:2]:
        if not isinstance(operand, Mapping):
            return None
        if operand.get("type") in {"immediate", "floating_point"}:
            try:
                operand_specs.append(("constant", float(operand["value"])))
            except (KeyError, TypeError, ValueError):
                return None
            continue
        name = str(operand.get("name", "")).lower()
        if operand.get("type") != "register" or not name.startswith("s"):
            return None
        try:
            lane = int(name[1:])
        except ValueError:
            return None
        if not 0 <= lane < 64:
            return None
        operand_specs.append(("lane", lane))
        if lane not in lanes:
            lanes.append(lane)
    candidates = [
        (0x0000_0000, 0.0),
        (0x3F80_0000, 1.0),
        (0xBF80_0000, -1.0),
        (0x7FC0_0001, None),
    ]
    for prior in effects[:compare_index]:
        if str(prior.get("mnemonic", "")).lower() != "vmov.f32":
            continue
        immediate = _operand_floating_point(tuple(prior.get("operands") or ()), 1)
        if immediate is None:
            continue
        encoded = _f32_bits(immediate)
        if encoded is not None and all(bits != encoded for bits, _ in candidates):
            candidates.append((encoded, _f32_value(encoded)))
    for values in product(candidates, repeat=len(lanes)):
        assignment = {
            lane: value for lane, (value, _) in zip(lanes, values, strict=True)
        }
        decoded = {
            lane: numeric for lane, (_, numeric) in zip(lanes, values, strict=True)
        }
        resolved: list[float | None] = []
        for kind, value in operand_specs:
            resolved.append(float(value) if kind == "constant" else decoded[int(value)])
        left, right = resolved
        nzcv = (
            0x3
            if left is None or right is None
            else 0x6
            if left == right
            else 0x8
            if left < right
            else 0x2
        )
        if arm_condition_holds(condition, nzcv) != desired_taken:
            continue
        gpr_overrides = dict(initial_gpr_overrides or {})
        vector_overrides = dict(initial_vector_overrides or {})
        memory_overrides = dict(initial_memory_overrides or {})
        if all(
            _assign_f32_lane_value(
                effects=effects,
                before=compare_index,
                lane=lane,
                value=assignment[lane],
                gpr_overrides=gpr_overrides,
                vector_overrides=vector_overrides,
                memory_overrides=memory_overrides,
                seen=set(),
            )
            for lane in lanes
        ):
            return gpr_overrides, vector_overrides, memory_overrides
    return None


def _assign_f32_lane_value(
    *,
    effects: tuple[dict[str, Any], ...],
    before: int,
    lane: int,
    value: int,
    gpr_overrides: dict[int, int],
    vector_overrides: dict[int, int],
    memory_overrides: dict[int, int],
    seen: set[tuple[int, int]],
) -> bool:
    """Assign one exact S lane through supported local scalar-F32 producers."""

    marker = (before, lane)
    if marker in seen:
        return False
    register = f"s{lane}"
    writer_index = next(
        (
            index
            for index in range(before - 1, -1, -1)
            if _effect_writes_register(effects[index], register)
        ),
        None,
    )
    if writer_index is None:
        prior = vector_overrides.setdefault(lane, value & 0xFFFF_FFFF)
        return prior == (value & 0xFFFF_FFFF)
    writer = effects[writer_index]
    operands = tuple(writer.get("operands") or ())
    mnemonic = str(writer.get("mnemonic", "")).lower()
    destination = _operand_register(operands, 0)
    if destination != register:
        return False
    next_seen = seen | {marker}
    if mnemonic == "vldr":
        return _assign_f32_vldr_value(
            effects=effects,
            writer_index=writer_index,
            writer=writer,
            operands=operands,
            value=value,
            gpr_overrides=gpr_overrides,
            memory_overrides=memory_overrides,
        )
    if mnemonic == "vmov.f32":
        immediate = _operand_floating_point(operands, 1)
        if immediate is not None:
            encoded = _f32_bits(immediate)
            return encoded is not None and encoded == (value & 0xFFFF_FFFF)
        source = _operand_register(operands, 1)
        source_lane = _arm_s_register_index(source or "")
        return source_lane is not None and _assign_f32_lane_value(
            effects=effects,
            before=writer_index,
            lane=source_lane,
            value=value,
            gpr_overrides=gpr_overrides,
            vector_overrides=vector_overrides,
            memory_overrides=memory_overrides,
            seen=next_seen,
        )
    if mnemonic not in {"vadd.f32", "vsub.f32"}:
        return False
    left_lane = _arm_s_register_index(_operand_register(operands, 1) or "")
    right_lane = _arm_s_register_index(_operand_register(operands, 2) or "")
    if left_lane is None or right_lane is None:
        return False
    candidates = [0x0000_0000, 0x3F80_0000, 0xBF80_0000, value & 0xFFFF_FFFF]
    pairs = list(product(candidates, repeat=2))
    for left, right in pairs:
        if _f32_arithmetic_bits(mnemonic, left, right) != (value & 0xFFFF_FFFF):
            continue
        candidate_gpr = dict(gpr_overrides)
        candidate_vector = dict(vector_overrides)
        candidate_memory = dict(memory_overrides)
        if not _assign_f32_lane_value(
            effects=effects,
            before=writer_index,
            lane=left_lane,
            value=left,
            gpr_overrides=candidate_gpr,
            vector_overrides=candidate_vector,
            memory_overrides=candidate_memory,
            seen=next_seen,
        ):
            continue
        if not _assign_f32_lane_value(
            effects=effects,
            before=writer_index,
            lane=right_lane,
            value=right,
            gpr_overrides=candidate_gpr,
            vector_overrides=candidate_vector,
            memory_overrides=candidate_memory,
            seen=next_seen,
        ):
            continue
        gpr_overrides.clear()
        gpr_overrides.update(candidate_gpr)
        vector_overrides.clear()
        vector_overrides.update(candidate_vector)
        memory_overrides.clear()
        memory_overrides.update(candidate_memory)
        return True
    return False


def _assign_f32_vldr_value(
    *,
    effects: tuple[dict[str, Any], ...],
    writer_index: int,
    writer: Mapping[str, Any],
    operands: tuple[Any, ...],
    value: int,
    gpr_overrides: dict[int, int],
    memory_overrides: dict[int, int],
) -> bool:
    """Place one dynamic scalar VLDR input in bounded guest data."""

    if len(operands) < 2 or not isinstance(operands[1], Mapping):
        return False
    address = operands[1]
    if (
        address.get("type") != "memory"
        or address.get("index") is not None
        or int(address.get("scale", 1)) != 1
        or int(address.get("shift_type", 0)) != 0
        or int(address.get("shift_value", 0)) != 0
        or bool(writer.get("writeback"))
    ):
        return False
    base_name = str(address.get("base", "")).lower()
    base_index = _arm_gpr_index(base_name)
    displacement = int(address.get("displacement", 0))
    if base_name == "sp":
        offset = 0x8000 + displacement
        tagged_offset = _DIRECTED_GUEST_STACK_TAG + offset
        if (
            offset < 0
            or offset + 4 > _DIRECTED_GUEST_DATA_SIZE
            or offset % 4
        ):
            return False
        prior = memory_overrides.setdefault(tagged_offset, value & 0xFFFF_FFFF)
        return prior == (value & 0xFFFF_FFFF)
    if base_index is None or not _directed_vldr_base_is_bounded(effects, base_index):
        return False
    offset = _DIRECTED_VLDR_BASE_OFFSET + displacement
    if offset < 0 or offset + 4 > _DIRECTED_GUEST_DATA_SIZE or offset % 4:
        return False
    base_value = _DIRECTED_GUEST_DATA_BASE + _DIRECTED_VLDR_BASE_OFFSET
    candidate_gpr = dict(gpr_overrides)
    if not _assign_register_value(
        effects,
        writer_index,
        base_name,
        base_value,
        candidate_gpr,
        set(),
    ):
        return False
    prior = memory_overrides.setdefault(offset, value & 0xFFFF_FFFF)
    if prior != (value & 0xFFFF_FFFF):
        return False
    gpr_overrides.clear()
    gpr_overrides.update(candidate_gpr)
    return True


def _directed_vldr_base_is_bounded(
    effects: tuple[dict[str, Any], ...], base_index: int
) -> bool:
    """Ensure every use of a retargeted memory base stays in guest data."""

    for effect in effects:
        for operand in effect.get("operands") or ():
            if not isinstance(operand, Mapping) or operand.get("type") != "memory":
                continue
            if _arm_gpr_index(str(operand.get("base", ""))) != base_index:
                continue
            if (
                operand.get("index") is not None
                or int(operand.get("scale", 1)) != 1
                or int(operand.get("shift_type", 0)) != 0
                or int(operand.get("shift_value", 0)) != 0
                or bool(effect.get("writeback"))
            ):
                return False
            offset = _DIRECTED_VLDR_BASE_OFFSET + int(
                operand.get("displacement", 0)
            )
            if offset < 0 or offset + 4 > _DIRECTED_GUEST_DATA_SIZE:
                return False
    return True


def _operand_floating_point(
    operands: tuple[Any, ...], index: int
) -> float | None:
    if index >= len(operands) or not isinstance(operands[index], Mapping):
        return None
    item = operands[index]
    if item.get("type") not in {"immediate", "floating_point"}:
        return None
    try:
        return float(item["value"])
    except (KeyError, TypeError, ValueError):
        return None


def _arm_s_register_index(name: str) -> int | None:
    normalized = name.lower()
    if normalized.startswith("s") and normalized[1:].isdigit():
        value = int(normalized[1:])
        return value if 0 <= value < 64 else None
    return None


def _f32_bits(value: float) -> int | None:
    try:
        return int.from_bytes(struct.pack("<f", value), "little")
    except (OverflowError, struct.error):
        return None


def _f32_value(bits: int) -> float:
    return struct.unpack("<f", int(bits).to_bytes(4, "little"))[0]


def _f32_arithmetic_bits(operation: str, left: int, right: int) -> int | None:
    left_value = _f32_value(left)
    right_value = _f32_value(right)
    if not math.isfinite(left_value) or not math.isfinite(right_value):
        return None
    result = (
        left_value + right_value
        if operation == "vadd.f32"
        else left_value - right_value
    )
    return _f32_bits(result)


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
    memory_overrides: dict[int, int] | None = None,
) -> bool:
    index = _arm_gpr_index(register)
    if register.lower() == "sp":
        return (value & 0xFFFF_FFFF) == _DIRECTED_GUEST_STACK_POINTER
    if index is None or (before, register) in seen:
        return False
    writer_index = next(
        (
            candidate
            for candidate in range(before - 1, -1, -1)
            if _effect_writes_register(effects[candidate], register)
        ),
        None,
    )
    if writer_index is None:
        prior = overrides.setdefault(index, value & 0xFFFF_FFFF)
        return prior == (value & 0xFFFF_FFFF)
    writer = effects[writer_index]
    operands = tuple(writer.get("operands") or ())
    mnemonic = str(writer.get("mnemonic", "")).lower()
    if mnemonic in {"mov", "movs"}:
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
                memory_overrides,
            )
    if mnemonic == "movw":
        immediate = _operand_immediate(operands, 1)
        return (
            immediate is not None
            and (immediate & 0xFFFF) == (value & 0xFFFF_FFFF)
        )
    if mnemonic == "movt":
        immediate = _operand_immediate(operands, 1)
        if immediate is None or ((value >> 16) & 0xFFFF) != (immediate & 0xFFFF):
            return False
        return _assign_register_value(
            effects,
            writer_index,
            register,
            value & 0xFFFF,
            overrides,
            seen | {(before, register)},
            memory_overrides,
        )
    if mnemonic in {"lsl", "lsr", "asr", "ror"}:
        source = _operand_register(operands, 1)
        if source is None:
            return False
        shift_type, shift_value = _operand_shift(operands, 1)
        if not shift_value:
            shift_type = {"asr": 1, "lsl": 2, "lsr": 3, "ror": 4}[mnemonic]
            shift_value = _operand_immediate(operands, 2) or 0
        prior = _invert_shifted_u32(value, shift_type, shift_value)
        return prior is not None and _assign_register_value(
            effects,
            writer_index,
            source,
            prior,
            overrides,
            seen | {(before, register)},
            memory_overrides,
        )
    if mnemonic.startswith(("add", "sub", "rsb")):
        source = _operand_register(operands, 1)
        immediate = _operand_immediate(operands, 2)
        if source is not None and immediate is not None:
            prior = (
                value - immediate
                if mnemonic.startswith("add")
                else immediate - value
                if mnemonic.startswith("rsb")
                else value + immediate
            ) & 0xFFFF_FFFF
            return _assign_register_value(
                effects,
                writer_index,
                source,
                prior,
                overrides,
                seen | {(before, register)},
                memory_overrides,
            )
        right = _operand_register(operands, 2)
        if source is not None and right is not None:
            shift_type, shift_value = _operand_shift(operands, 2)
            if shift_type not in {0, 1, 2, 3, 4} or not 0 <= shift_value < 32:
                return False
            left_fixed = _constrained_register_value(
                effects, writer_index, source, overrides
            )
            right_fixed = _constrained_register_value(
                effects, writer_index, right, overrides
            )
            shifted_right = _shift_u32(right_fixed, shift_type, shift_value)
            candidates: list[tuple[int, int]] = []
            if shifted_right is not None:
                candidates.append(
                    (
                        (
                            value - shifted_right
                            if mnemonic.startswith("add")
                            else shifted_right - value
                            if mnemonic.startswith("rsb")
                            else value + shifted_right
                        )
                        & 0xFFFF_FFFF,
                        right_fixed,
                    )
                )
            if left_fixed is not None:
                shifted = (
                    value - left_fixed
                    if mnemonic.startswith("add")
                    else value + left_fixed
                    if mnemonic.startswith("rsb")
                    else left_fixed - value
                ) & 0xFFFF_FFFF
                right_value = _invert_shifted_u32(
                    shifted, shift_type, shift_value
                )
                if right_value is not None:
                    candidates.append((left_fixed, right_value))
            if left_fixed is None and right_fixed is None:
                candidates.append((value & 0xFFFF_FFFF, 0))
            for left_value, right_value in candidates:
                candidate_overrides = dict(overrides)
                candidate_memory = dict(memory_overrides or {})
                if not _assign_register_value(
                    effects,
                    writer_index,
                    source,
                    left_value,
                    candidate_overrides,
                    seen | {(before, register)},
                    candidate_memory,
                ):
                    continue
                if not _assign_register_value(
                    effects,
                    writer_index,
                    right,
                    right_value,
                    candidate_overrides,
                    seen | {(before, register)},
                    candidate_memory,
                ):
                    continue
                overrides.clear()
                overrides.update(candidate_overrides)
                if memory_overrides is not None:
                    memory_overrides.clear()
                    memory_overrides.update(candidate_memory)
                return True
    if mnemonic in {"and", "orr", "eor", "bic"}:
        left = _operand_register(operands, 1)
        right = _operand_register(operands, 2)
        immediate = _operand_immediate(operands, 2)
        candidates: list[tuple[int, int | None]] = []
        if left is None:
            return False
        if immediate is not None:
            mask = immediate & 0xFFFF_FFFF
            prior = (
                value
                if mnemonic == "and" and value & ~mask == 0
                else value & ~mask
                if mnemonic == "orr" and value & mask == mask
                else value ^ mask
                if mnemonic == "eor"
                else value
                if mnemonic == "bic" and value & mask == 0
                else None
            )
            if prior is not None:
                candidates.append((prior, None))
        elif right is not None:
            if mnemonic == "and":
                candidates.extend(((value, 0xFFFF_FFFF), (0xFFFF_FFFF, value)))
            elif mnemonic == "orr":
                candidates.extend(((value, 0), (0, value)))
            elif mnemonic == "eor":
                candidates.extend(((value, 0), (0, value)))
            else:
                candidates.append((value, 0))
        for left_value, right_value in candidates:
            candidate_overrides = dict(overrides)
            candidate_memory = dict(memory_overrides or {})
            if not _assign_register_value(
                effects, writer_index, left, left_value, candidate_overrides,
                seen | {(before, register)}, candidate_memory,
            ):
                continue
            if right is not None and right_value is not None:
                shift_type, shift_value = _operand_shift(operands, 2)
                unshifted = _invert_shifted_u32(
                    right_value, shift_type, shift_value
                )
                if unshifted is None or not _assign_register_value(
                    effects, writer_index, right, unshifted,
                    candidate_overrides, seen | {(before, register)},
                    candidate_memory,
                ):
                    continue
            overrides.clear()
            overrides.update(candidate_overrides)
            if memory_overrides is not None:
                memory_overrides.clear()
                memory_overrides.update(candidate_memory)
            return True
    if mnemonic == "mvn":
        source = _operand_register(operands, 1)
        immediate = _operand_immediate(operands, 1)
        if immediate is not None:
            return ((~immediate) & 0xFFFF_FFFF) == (value & 0xFFFF_FFFF)
        return source is not None and _assign_register_value(
            effects, writer_index, source, (~value) & 0xFFFF_FFFF,
            overrides, seen | {(before, register)}, memory_overrides,
        )
    if mnemonic == "mul":
        left = _operand_register(operands, 1)
        right = _operand_register(operands, 2)
        if left is not None and right is not None:
            left_fixed = _constrained_register_value(
                effects, writer_index, left, overrides
            )
            right_fixed = _constrained_register_value(
                effects, writer_index, right, overrides
            )
            candidates: list[tuple[int, int]] = []
            if left_fixed is not None:
                solved = _solve_u32_product_factor(left_fixed, value)
                if solved is not None:
                    candidates.append((left_fixed, solved))
            if right_fixed is not None:
                solved = _solve_u32_product_factor(right_fixed, value)
                if solved is not None:
                    candidates.append((solved, right_fixed))
            if left_fixed is None and right_fixed is None:
                candidates.extend(((value & 0xFFFF_FFFF, 1), (1, value & 0xFFFF_FFFF)))
            for left_value, right_value in candidates:
                candidate_overrides = dict(overrides)
                candidate_memory = dict(memory_overrides or {})
                if not _assign_register_value(
                    effects, writer_index, left, left_value,
                    candidate_overrides, seen | {(before, register)},
                    candidate_memory,
                ) or not _assign_register_value(
                    effects, writer_index, right, right_value,
                    candidate_overrides, seen | {(before, register)},
                    candidate_memory,
                ):
                    continue
                overrides.clear()
                overrides.update(candidate_overrides)
                if memory_overrides is not None:
                    memory_overrides.clear()
                    memory_overrides.update(candidate_memory)
                return True
    if mnemonic in {"mla", "mls", "smlabb"}:
        left = _operand_register(operands, 1)
        right = _operand_register(operands, 2)
        addend = _operand_register(operands, 3)
        if left is not None and right is not None and addend is not None:
            candidate_overrides = dict(overrides)
            candidate_memory = dict(memory_overrides or {})
            if all((
                _assign_register_value(
                    effects, writer_index, left, 0, candidate_overrides,
                    seen | {(before, register)}, candidate_memory,
                ),
                _assign_register_value(
                    effects, writer_index, right, 0, candidate_overrides,
                    seen | {(before, register)}, candidate_memory,
                ),
                _assign_register_value(
                    effects, writer_index, addend, value, candidate_overrides,
                    seen | {(before, register)}, candidate_memory,
                ),
            )):
                overrides.clear()
                overrides.update(candidate_overrides)
                if memory_overrides is not None:
                    memory_overrides.clear()
                    memory_overrides.update(candidate_memory)
                return True
    if mnemonic in {"ubfx", "uxtb", "uxth", "sxtb", "sxth"}:
        source = _operand_register(operands, 1)
        if source is None:
            return False
        if mnemonic == "ubfx":
            lsb = _operand_immediate(operands, 2)
            width = _operand_immediate(operands, 3)
            if lsb is None or width is None or value >= 1 << width:
                return False
            prior = (value << lsb) & 0xFFFF_FFFF
        else:
            width = 8 if mnemonic.endswith("b") else 16
            mask = (1 << width) - 1
            prior = value & mask
            if mnemonic.startswith("s"):
                sign_extended = prior | (~mask if prior & (1 << (width - 1)) else 0)
                if sign_extended & 0xFFFF_FFFF != value & 0xFFFF_FFFF:
                    return False
            elif value & ~mask:
                return False
        return _assign_register_value(
            effects, writer_index, source, prior, overrides,
            seen | {(before, register)}, memory_overrides,
        )
    if mnemonic in {"ldr", "ldrb", "ldrh"} and memory_overrides is not None:
        return _assign_gpr_load_value(
            effects=effects,
            writer_index=writer_index,
            writer=writer,
            operands=operands,
            value=value,
            gpr_overrides=overrides,
            memory_overrides=memory_overrides,
            seen=seen | {(before, register)},
        )
    return False


def _assign_gpr_load_value(
    *,
    effects: tuple[dict[str, Any], ...],
    writer_index: int,
    writer: Mapping[str, Any],
    operands: tuple[Any, ...],
    value: int,
    gpr_overrides: dict[int, int],
    memory_overrides: dict[int, int],
    seen: set[tuple[int, str]],
) -> bool:
    """Place one scalar integer load result in bounded guest data."""

    mnemonic = str(writer.get("mnemonic", "")).lower()
    width = {"ldrb": 1, "ldrh": 2, "ldr": 4}.get(mnemonic)
    if (
        width is None
        or value & ~((1 << (width * 8)) - 1)
        or len(operands) < 2
        or not isinstance(operands[1], Mapping)
    ):
        return False
    address = operands[1]
    if (
        address.get("type") != "memory"
        or int(address.get("scale", 1)) != 1
        or int(address.get("shift_type", 0)) != 0
        or int(address.get("shift_value", 0)) != 0
        or bool(writer.get("writeback"))
    ):
        return False
    base_name = str(address.get("base", "")).lower()
    base_index = _arm_gpr_index(base_name)
    displacement = int(address.get("displacement", 0))
    if base_name == "sp" and address.get("index") is None:
        stack_offset = 0x8000 + displacement
        candidate_memory = dict(memory_overrides)
        if (
            stack_offset < 0
            or stack_offset + width > _DIRECTED_GUEST_DATA_SIZE
            or not _set_guest_data_scalar(
                candidate_memory,
                offset=_DIRECTED_GUEST_STACK_TAG + stack_offset,
                width=width,
                value=value,
            )
        ):
            return False
        memory_overrides.clear()
        memory_overrides.update(candidate_memory)
        return True
    if base_index is None:
        return False
    index_name = str(address.get("index") or "").lower()
    index_index = _arm_gpr_index(index_name) if index_name else None
    if index_name and index_index is None:
        return False
    base_offset = (base_index + 1) * _DIRECTED_GPR_LOAD_SLOT_STRIDE
    target_offset = base_offset + displacement
    base_value = _DIRECTED_GUEST_DATA_BASE + base_offset
    if target_offset < 0 or target_offset + width > _DIRECTED_GUEST_DATA_SIZE:
        return False
    if not _directed_load_base_is_bounded(
        effects=effects,
        base_index=base_index,
        base_value=base_value,
        index_index=index_index,
        before=writer_index,
    ):
        return False
    candidate_gpr = dict(gpr_overrides)
    candidate_memory = dict(memory_overrides)
    if not _assign_register_value(
        effects,
        writer_index,
        base_name,
        base_value,
        candidate_gpr,
        seen,
        candidate_memory,
    ):
        return False
    if index_index is not None and not _assign_register_value(
        effects,
        writer_index,
        index_name,
        0,
        candidate_gpr,
        seen,
        candidate_memory,
    ):
        return False
    if not _set_guest_data_scalar(
        candidate_memory,
        offset=target_offset,
        width=width,
        value=value,
    ):
        return False
    gpr_overrides.clear()
    gpr_overrides.update(candidate_gpr)
    memory_overrides.clear()
    memory_overrides.update(candidate_memory)
    return True


def _set_guest_data_scalar(
    memory_overrides: dict[int, int],
    *,
    offset: int,
    width: int,
    value: int,
) -> bool:
    """Merge a 1/2/4-byte little-endian value into aligned recipe words."""

    if width not in {1, 2, 4}:
        return False
    wanted = int(value).to_bytes(width, "little")
    updates: dict[int, tuple[int, int]] = {}
    for ordinal, byte in enumerate(wanted):
        byte_offset = offset + ordinal
        word_offset = byte_offset & ~3
        shift = (byte_offset & 3) * 8
        mask = 0xFF << shift
        prior_mask, prior_bits = updates.get(word_offset, (0, 0))
        updates[word_offset] = (
            prior_mask | mask,
            (prior_bits & ~mask) | (byte << shift),
        )
    for word_offset, (mask, bits) in updates.items():
        if (
            word_offset in memory_overrides
            and memory_overrides[word_offset] & mask != bits
        ):
            return False
    for word_offset, (_, bits) in updates.items():
        memory_overrides.setdefault(word_offset, bits)
    return True


def _shift_u32(value: int | None, shift_type: int, shift_value: int) -> int | None:
    if value is None or not 0 <= shift_value < 32:
        return None
    value &= 0xFFFF_FFFF
    if shift_value == 0 or shift_type == 0:
        return value
    if shift_type == 1:
        signed = value - (1 << 32) if value & 0x8000_0000 else value
        return (signed >> shift_value) & 0xFFFF_FFFF
    if shift_type == 2:
        return (value << shift_value) & 0xFFFF_FFFF
    if shift_type == 3:
        return value >> shift_value
    if shift_type == 4:
        return ((value >> shift_value) | (value << (32 - shift_value))) & 0xFFFF_FFFF
    return None


def _invert_shifted_u32(value: int, shift_type: int, shift_value: int) -> int | None:
    value &= 0xFFFF_FFFF
    if shift_value == 0 or shift_type == 0:
        return value
    if not 0 < shift_value < 32:
        return None
    if shift_type == 1:
        sign = bool(value & 0x8000_0000)
        top = value >> (32 - shift_value)
        if top != ((1 << shift_value) - 1 if sign else 0):
            return None
        return ((value << shift_value) & 0xFFFF_FFFF) | (0x8000_0000 if sign else 0)
    if shift_type == 2:
        return None if value & ((1 << shift_value) - 1) else value >> shift_value
    if shift_type == 3:
        return None if value >> (32 - shift_value) else (value << shift_value) & 0xFFFF_FFFF
    if shift_type == 4:
        return ((value << shift_value) | (value >> (32 - shift_value))) & 0xFFFF_FFFF
    return None


def _solve_u32_product_factor(factor: int, product: int) -> int | None:
    """Solve factor*x modulo 2^32 when the congruence has a solution."""

    modulus = 1 << 32
    factor &= 0xFFFF_FFFF
    product &= 0xFFFF_FFFF
    divisor = math.gcd(factor, modulus)
    if product % divisor:
        return None
    reduced_factor = factor // divisor
    reduced_product = product // divisor
    reduced_modulus = modulus // divisor
    return (reduced_product * pow(reduced_factor, -1, reduced_modulus)) % reduced_modulus


def _future_memory_base_value(
    *,
    effects: tuple[dict[str, Any], ...],
    after: int,
    register: str,
) -> int | None:
    """Prefer a bounded pointer when a prefix compare input feeds a load."""

    base_index = _arm_gpr_index(register)
    if base_index is None:
        return None
    for effect in effects[after + 1:]:
        for operand in effect.get("operands") or ():
            if (
                not isinstance(operand, Mapping)
                or operand.get("type") != "memory"
                or _arm_gpr_index(str(operand.get("base", ""))) != base_index
            ):
                continue
            if (
                operand.get("index") is not None
                or int(operand.get("scale", 1)) != 1
                or int(operand.get("shift_type", 0)) != 0
                or int(operand.get("shift_value", 0)) != 0
                or bool(effect.get("writeback"))
            ):
                return None
            base_offset = (base_index + 1) * _DIRECTED_GPR_LOAD_SLOT_STRIDE
            base_value = _DIRECTED_GUEST_DATA_BASE + base_offset
            return (
                base_value
                if _directed_load_base_is_bounded(
                    effects=effects,
                    base_index=base_index,
                    base_value=base_value,
                )
                else None
            )
        if _effect_writes_register(effect, register):
            return None
    return None


def _directed_load_base_is_bounded(
    *,
    effects: tuple[dict[str, Any], ...],
    base_index: int,
    base_value: int,
    index_index: int | None = None,
    before: int | None = None,
) -> bool:
    """Require every memory use of a retargeted GPR to remain guest-local."""

    end = len(effects) if before is None else before + 1
    start = 0
    if before is not None:
        base_name = f"r{base_index}"
        prior_writer = next(
            (
                candidate
                for candidate in range(before - 1, -1, -1)
                if _effect_writes_register(effects[candidate], base_name)
            ),
            None,
        )
        start = 0 if prior_writer is None else prior_writer + 1
    for effect in effects[start:end]:
        mnemonic = str(effect.get("mnemonic", "")).lower()
        access_size = {"ldrb": 1, "strb": 1, "ldrh": 2, "strh": 2}.get(
            mnemonic,
            4,
        )
        for operand in effect.get("operands") or ():
            if not isinstance(operand, Mapping) or operand.get("type") != "memory":
                continue
            operand_base = _arm_gpr_index(str(operand.get("base", "")))
            operand_index = _arm_gpr_index(str(operand.get("index") or ""))
            if operand_base != base_index:
                if index_index is not None and (
                    operand_base == index_index or operand_index == index_index
                ):
                    return False
                continue
            if (
                operand_index not in {None, index_index}
                or int(operand.get("scale", 1)) != 1
                or int(operand.get("shift_type", 0)) != 0
                or int(operand.get("shift_value", 0)) != 0
                or bool(effect.get("writeback"))
            ):
                return False
            offset = (
                base_value
                - _DIRECTED_GUEST_DATA_BASE
                + int(operand.get("displacement", 0))
            )
            if offset < 0 or offset + access_size > _DIRECTED_GUEST_DATA_SIZE:
                return False
    return True


def _constant_register_value(
    effects: tuple[dict[str, Any], ...],
    before: int,
    register: str,
    seen: set[tuple[int, str]],
) -> int | None:
    """Return a register's exact value when its local writer proves one."""

    normalized = register.lower()
    if (before, normalized) in seen:
        return None
    writer_index = next(
        (
            candidate
            for candidate in range(before - 1, -1, -1)
            if _effect_writes_register(effects[candidate], normalized)
        ),
        None,
    )
    if writer_index is None:
        return None
    writer = effects[writer_index]
    operands = tuple(writer.get("operands") or ())
    mnemonic = str(writer.get("mnemonic", "")).lower()
    immediate = _operand_immediate(operands, 1)
    if mnemonic in {"mov", "movs", "movw"} and immediate is not None:
        return immediate & (0xFFFF if mnemonic == "movw" else 0xFFFF_FFFF)
    if mnemonic in {"mov", "movs"}:
        source = _operand_register(operands, 1)
        return (
            _constant_register_value(
                effects,
                writer_index,
                source,
                seen | {(before, normalized)},
            )
            if source is not None
            else None
        )
    if mnemonic == "movt" and immediate is not None:
        prior = _constant_register_value(
            effects,
            writer_index,
            normalized,
            seen | {(before, normalized)},
        )
        return (
            ((prior & 0xFFFF) | ((immediate & 0xFFFF) << 16))
            if prior is not None
            else None
        )
    return None


def _constrained_register_value(
    effects: tuple[dict[str, Any], ...],
    before: int,
    register: str,
    overrides: Mapping[int, int],
) -> int | None:
    """Return a local constant or an already-bound live-in register value."""

    constant = _constant_register_value(effects, before, register, set())
    if constant is not None:
        return constant
    has_local_writer = any(
        _effect_writes_register(effects[index], register)
        for index in range(before - 1, -1, -1)
    )
    index = _arm_gpr_index(register)
    return None if has_local_writer or index is None else overrides.get(index)


def _effect_writes_register(effect: Mapping[str, Any], register: str) -> bool:
    target_index = _arm_gpr_index(register)
    for item in effect.get("register_writes", ()):
        name = str(item).lower()
        if name == register.lower():
            return True
        if target_index is not None and _arm_gpr_index(name) == target_index:
            return True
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


def _operand_shift(operands: tuple[Any, ...], index: int) -> tuple[int, int]:
    if index >= len(operands) or not isinstance(operands[index], Mapping):
        return 0, 0
    item = operands[index]
    return int(item.get("shift_type", 0)), int(item.get("shift_value", 0))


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
