"""Exact, architecture-neutral CFG records for Mproj verification units.

The compatibility builder uses this module for two purposes: preserving the
V8 acyclic-region decision byte-for-byte, and describing the larger V9
frontier (calls, returns, indirect exits, and loop backedges) without guessing
an executable contract.  Admission remains fail closed unless every outgoing
edge has an independently named boundary.
"""

from __future__ import annotations

from bisect import bisect_left
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from itertools import product
import math
import struct
from typing import Any

from .mproj_address_equations import source_entry_address_equation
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
    "exact-backward-solver-v15-complete-comparison-expressions"
)
_DIRECTED_GUEST_DATA_BASE = 0x3000_0000
_DIRECTED_GUEST_DATA_SIZE = 0x1_0000
_DIRECTED_GUEST_STACK_BASE = 0x3FF0_0000
_DIRECTED_GUEST_STACK_POINTER = _DIRECTED_GUEST_STACK_BASE + 0x8000
_DIRECTED_GUEST_STACK_TAG = _DIRECTED_GUEST_DATA_SIZE
_DIRECTED_ELF_MEMORY_TAG = 0x1_0000_0000
_DIRECTED_VLDR_BASE_OFFSET = 0x2000
_DIRECTED_GPR_LOAD_SLOT_STRIDE = 0x1000


class _DirectedEffects(tuple):
    """Per-solve effects with an index for repeated backward writer queries."""

    def __new__(cls, values: Iterable[dict[str, Any]]):
        instance = super().__new__(cls, values)
        writers: dict[str, list[int]] = defaultdict(list)
        lane_writers: dict[int, list[int]] = defaultdict(list)
        for effect_index, effect in enumerate(instance):
            for raw_name in effect.get("register_writes", ()):
                name = str(raw_name).lower()
                writers[name].append(effect_index)
                gpr_index = _arm_gpr_index(name)
                if gpr_index is not None and name != f"r{gpr_index}":
                    writers[f"r{gpr_index}"].append(effect_index)
                if name.startswith("s") and name[1:].isdigit():
                    lanes = (int(name[1:]),)
                elif name.startswith("d") and name[1:].isdigit():
                    lanes = (int(name[1:]) * 2, int(name[1:]) * 2 + 1)
                elif name.startswith("q") and name[1:].isdigit():
                    first = int(name[1:]) * 4
                    lanes = tuple(range(first, first + 4))
                else:
                    lanes = ()
                for lane in lanes:
                    if 0 <= lane < 64:
                        lane_writers[lane].append(effect_index)
        instance.writer_indices = {
            name: tuple(dict.fromkeys(indices))
            for name, indices in writers.items()
        }
        instance.flag_writer_indices = tuple(
            effect_index
            for effect_index, effect in enumerate(instance)
            if _effect_writes_flags(effect)
        )
        instance.lane_writer_indices = {
            lane: tuple(dict.fromkeys(indices))
            for lane, indices in lane_writers.items()
        }
        instance.f32_assignment_cache = {}
        instance.f32_path_solution_cache = {}
        instance.gpr_assignment_cache = {}
        return instance

    def last_register_writer(self, before: int, register: str) -> int | None:
        name = register.lower()
        gpr_index = _arm_gpr_index(name)
        if gpr_index is not None:
            name = f"r{gpr_index}"
        indices = self.writer_indices.get(name, ())
        position = bisect_left(indices, before)
        return indices[position - 1] if position else None

    def register_writers(self, register: str) -> tuple[int, ...]:
        name = register.lower()
        gpr_index = _arm_gpr_index(name)
        if gpr_index is not None:
            name = f"r{gpr_index}"
        return self.writer_indices.get(name, ())

    def last_flag_writer(self, before: int) -> int | None:
        position = bisect_left(self.flag_writer_indices, before)
        return self.flag_writer_indices[position - 1] if position else None

    def last_lane_writer(self, before: int, lane: int) -> int | None:
        indices = self.lane_writer_indices.get(lane, ())
        position = bisect_left(indices, before)
        return indices[position - 1] if position else None


@dataclass(frozen=True, slots=True)
class MprojDirectedPathRecipe:
    target_outcome_id: str
    branch_guest_pc: int
    desired_outcome: str
    gpr_overrides: tuple[tuple[int, int], ...]
    vector_u32_overrides: tuple[tuple[int, int], ...]
    guest_data_u32_overrides: tuple[tuple[int, int], ...]
    guest_stack_u32_overrides: tuple[tuple[int, int], ...]
    elf_memory_u32_overrides: tuple[tuple[int, int], ...]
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
        elf_memory_u32_overrides: Mapping[int, int] | None = None,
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
        elf_overrides = tuple(
            sorted(
                (int(address), int(value) & 0xFFFF_FFFF)
                for address, value in (elf_memory_u32_overrides or {}).items()
            )
        )
        if (
            len(target_outcome_id) != 64
            or desired_outcome not in {"taken", "fallthrough"}
            or any(not 0 <= index <= 14 or index == 13 for index, _ in overrides)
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
            or any(
                address < 0
                or address + 4 > 0x1_0000_0000
                or address % 4
                for address, _ in elf_overrides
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
            "elf_memory_u32_overrides": [
                [address, value] for address, value in elf_overrides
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
            elf_overrides,
            nzcv_override,
            fpscr_nzcv_override,
            derivation,
            stable_digest(body),
        )


@dataclass(slots=True)
class _DirectedInputConstraints:
    """Transient directed-input state carried through recursive back-solving."""

    gpr_overrides: dict[int, int]
    vector_u32_overrides: dict[int, int]
    memory_overrides: dict[int, int]
    nzcv_override: int | None = None
    fpscr_nzcv_override: int | None = None

    def merge(
        self,
        *,
        gpr_overrides: Mapping[int, int] | None = None,
        vector_u32_overrides: Mapping[int, int] | None = None,
        memory_overrides: Mapping[int, int] | None = None,
        nzcv_override: int | None = None,
        fpscr_nzcv_override: int | None = None,
    ) -> bool:
        """Merge constraints while rejecting conflicting entry-state values."""

        for target, incoming in (
            (self.gpr_overrides, gpr_overrides),
            (self.vector_u32_overrides, vector_u32_overrides),
            (self.memory_overrides, memory_overrides),
        ):
            if incoming is None:
                continue
            for key, value in incoming.items():
                value = int(value)
                if key in target and target[key] != value:
                    return False
                target[int(key)] = value
        if nzcv_override is not None:
            value = int(nzcv_override)
            if self.nzcv_override is not None and self.nzcv_override != value:
                return False
            self.nzcv_override = value
        if fpscr_nzcv_override is not None:
            value = int(fpscr_nzcv_override)
            if (
                self.fpscr_nzcv_override is not None
                and self.fpscr_nzcv_override != value
            ):
                return False
            self.fpscr_nzcv_override = value
        return True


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


def source_path_infeasibility_certificates(
    *,
    instructions: Iterable[MprojSourceInstruction],
    effects: Iterable[Mapping[str, Any]],
) -> tuple[dict[str, Any], ...]:
    """Certify exact direct-branch edges which no entry state can reach.

    This is deliberately a small, proof-producing boundary.  It tracks only
    NZCV states produced by an immediate ``CMP`` and only carries the
    fallthrough prefix through sequential direct branches whose taken targets
    leave the region.  A missing recipe is not evidence of infeasibility; an
    edge is returned here only when the complete immediate-CMP flag domain
    proves that its condition has no satisfying state on the reachable prefix.
    """

    instruction_values = tuple(instructions)
    effect_values = tuple(dict(item) for item in effects)
    if len(instruction_values) != len(effect_values) or not instruction_values:
        return ()
    nodes = {item.guest_pc for item in instruction_values}
    reachable_nzcv: set[int] | None = set(range(16))
    prefix: list[dict[str, Any]] = []
    certificates: list[dict[str, Any]] = []
    linear_fallthrough = True
    for instruction_index, (instruction, effect) in enumerate(
        zip(instruction_values, effect_values, strict=True)
    ):
        if reachable_nzcv is None:
            return tuple(certificates)
        control = effect.get("control_flow") or {}
        direct_branch = control.get("kind") == "conditional_direct_branch"
        mnemonic = str(
            control.get("mnemonic") or effect.get("mnemonic") or ""
        ).lower()
        if direct_branch:
            condition = _arm_branch_condition(mnemonic)
            target = control.get("target_guest_pc")
            if condition is None or not isinstance(target, int):
                return tuple(certificates)
            if target in nodes:
                # A local taken edge can rejoin the later branch with a
                # different flag state.  The sequential proof no longer
                # covers the whole reachable prefix.
                linear_fallthrough = False
            taken_states = {
                value
                for value in reachable_nzcv
                if _arm_condition_holds_for_cfg(condition, value)
            }
            fallthrough_states = reachable_nzcv - taken_states
            for outcome, states in (
                ("taken", taken_states),
                ("fallthrough", fallthrough_states),
            ):
                if states or not linear_fallthrough:
                    continue
                destination = (
                    int(target)
                    if outcome == "taken"
                    else instruction.guest_pc + instruction.size
                )
                outcome_record = mproj_source_path_outcome(
                    instruction_guest_pc=instruction.guest_pc,
                    outcome=outcome,
                    target_guest_pc=destination,
                    target_scope=(
                        "local" if destination in nodes else "boundary"
                    ),
                )
                certificates.append(
                    {
                        "version": "source-path-feasibility-v1",
                        "method": "exact_cmp_immediate_nzcv_domain",
                        "outcome_id": str(outcome_record["outcome_id"]),
                        "branch_guest_pc": f"0x{instruction.guest_pc:x}",
                        "condition": condition,
                        "outcome": outcome,
                        "writer_guest_pc": prefix[0]["writer_guest_pc"]
                        if prefix
                        else None,
                        "writer_mnemonic": prefix[0]["writer_mnemonic"]
                        if prefix
                        else None,
                        "reachable_nzcv": sorted(reachable_nzcv),
                        "prefix": tuple(prefix),
                    }
                )
            if not fallthrough_states:
                if instruction_index + 1 != len(instruction_values):
                    # The remaining linear suffix is structurally present but
                    # data-unreachable.  Removing all of its path obligations
                    # requires a wider dead-region proof than this helper
                    # currently emits, so keep the entire unit fail closed.
                    return ()
                return tuple(certificates)
            prefix.append(
                {
                    "branch_guest_pc": f"0x{instruction.guest_pc:x}",
                    "condition": condition,
                    "outcome": "fallthrough",
                }
            )
            reachable_nzcv = fallthrough_states
            continue

        control_kind = control.get("kind")
        if control_kind not in {None, "none", "fallthrough"}:
            # Calls, returns, indirect transfers, and unconditional branches
            # break the sequential fallthrough proof even when normalized
            # register-write metadata does not explicitly name PC.
            return tuple(certificates)

        predicate = _predicated_effect_condition(mnemonic)
        operation = _unpredicated_mnemonic(mnemonic, predicate)
        if operation == "cmp":
            # A predicated flag writer does not define NZCV for every entry
            # state, so its result cannot seed an exact reachability proof.
            if predicate is not None or not _effect_writes_flags(effect):
                reachable_nzcv = None
                continue
            operands = tuple(effect.get("operands") or ())
            left = _operand_register(operands, 0)
            immediate = _operand_immediate(operands, 1)
            if (
                left is None
                or immediate is None
                or len(operands) < 2
                or not _operand_has_no_shift(operands[1])
            ):
                reachable_nzcv = None
                continue
            reachable_nzcv = set(
                _exact_immediate_compare_nzcv("cmp", immediate)
            )
            prefix = [
                {
                    "writer_guest_pc": f"0x{instruction.guest_pc:x}",
                    "writer_mnemonic": "cmp",
                    "left_register": left,
                    "right_immediate": int(immediate) & 0xFFFF_FFFF,
                }
            ]
            continue
        if _effect_writes_flags(effect):
            reachable_nzcv = None
            continue
        if "pc" in {
            str(item).lower() for item in effect.get("register_writes", ())
        }:
            return tuple(certificates)
    return tuple(certificates)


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
    writable_elf_ranges: Iterable[tuple[int, int]] = (),
    immutable_elf_regions: Iterable[tuple[int, bytes]] = (),
) -> tuple[tuple[MprojDirectedPathRecipe, ...], tuple[dict[str, Any], ...]]:
    """Back-solve small ARM comparisons into one state per required edge."""

    instructions = tuple(source_instructions)
    effect_values = tuple(dict(item) for item in effects)
    source_effect_values = tuple(
        item for item in effect_values if item.get("side") == "arm32_source"
    )
    if len(instructions) != len(source_effect_values):
        return (), ({"reason": "source_effect_alignment_missing"},)
    # Most verification units are straight-line helper prefixes.  Establish
    # that cheaply before decoding literal contracts, constructing augmented
    # effect dictionaries, or running the path-infeasibility proof.  An empty
    # recipe set is the complete result when there is no conditional outcome.
    if not source_directed_path_recipe_work_required(
        source_instructions=instructions,
        effects=source_effect_values,
    ):
        return (), ()
    literal_values = _directed_immutable_literal_values(effect_values)
    writable_ranges = tuple(
        sorted(
            (int(start), int(end))
            for start, end in writable_elf_ranges
            if 0 <= int(start) < int(end) <= 0x1_0000_0000
        )
    )
    immutable_regions = tuple(
        (int(start), bytes(data))
        for start, data in immutable_elf_regions
        if 0 <= int(start) < 0x1_0000_0000 and bytes(data)
    )
    values = _DirectedEffects(
        {
            **dict(item),
            **(
                {"directed_immutable_literal_value": literal_values[str(item.get("effect_id"))]}
                if str(item.get("effect_id")) in literal_values
                else {}
            ),
            "directed_writable_elf_ranges": writable_ranges,
            "directed_immutable_elf_regions": immutable_regions,
        }
        for item in source_effect_values
    )
    nodes = {item.guest_pc for item in instructions}
    recipes: list[MprojDirectedPathRecipe] = []
    rejected: list[dict[str, Any]] = []
    # This proof is needed only to distinguish one failed solve from a proven
    # infeasible outcome.  Successful solves must not pay for it eagerly.
    infeasible_outcome_ids: set[str] | None = None
    reachability_prefix: list[MprojDirectedPathRecipe] = []
    reachability_branch_indices: list[int] = []
    alternative_prefix_cache: dict[
        tuple[int, ...], tuple[tuple[MprojDirectedPathRecipe, ...], ...]
    ] = {}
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
            active_prefix = tuple(reachability_prefix)
            solved = _solve_branch_input(
                effects=values,
                branch_index=branch_index,
                mnemonic=mnemonic if direct_branch else f"b{condition}",
                condition=condition,
                desired_taken=desired == "taken",
                reachability_prefix=active_prefix,
            )
            if solved is None and reachability_branch_indices:
                for candidate_prefix in _alternative_reachability_prefixes(
                    instructions=instructions,
                    effects=values,
                    branch_indices=tuple(reachability_branch_indices),
                    _cache=alternative_prefix_cache,
                ):
                    for solution_ordinal in range(16):
                        solved = _solve_branch_input(
                            effects=values,
                            branch_index=branch_index,
                            mnemonic=(
                                mnemonic if direct_branch else f"b{condition}"
                            ),
                            condition=condition,
                            desired_taken=desired == "taken",
                            reachability_prefix=candidate_prefix,
                            solution_ordinal=solution_ordinal,
                        )
                        if solved is not None:
                            active_prefix = candidate_prefix
                            break
                    if solved is not None:
                        break
            if solved is None:
                if infeasible_outcome_ids is None:
                    infeasible_outcome_ids = {
                        str(item["outcome_id"])
                        for item in source_path_infeasibility_certificates(
                            instructions=instructions,
                            effects=values,
                        )
                    }
                if str(outcome["outcome_id"]) in infeasible_outcome_ids:
                    continue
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
                else active_prefix
            )
            merged = _merge_directed_recipe_inputs(
                prefix_to_merge,
                effects=values,
                branch_index=branch_index,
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
                        if _DIRECTED_GUEST_STACK_TAG
                        <= offset
                        < _DIRECTED_ELF_MEMORY_TAG
                    },
                    elf_memory_u32_overrides={
                        offset - _DIRECTED_ELF_MEMORY_TAG: value
                        for offset, value in merged_memory_overrides.items()
                        if offset >= _DIRECTED_ELF_MEMORY_TAG
                    },
                    nzcv_override=merged_nzcv,
                    fpscr_nzcv_override=merged_fpscr,
                    derivation=(
                        derivation
                        if not active_prefix
                        else f"{derivation}:with_{len(active_prefix)}_prefix_edges"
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
                # Each directed recipe already contains the complete merged
                # entry state for reaching its branch.  Retaining older
                # cumulative recipes can falsely conflict when this branch
                # required an alternative, but equivalent, earlier prefix.
                reachability_prefix = [fallthrough]
                reachability_branch_indices.append(branch_index)
    return tuple(recipes), tuple(rejected)


def source_directed_path_recipe_work_required(
    *,
    source_instructions: Iterable[MprojSourceInstruction],
    effects: Iterable[Mapping[str, Any]],
) -> bool:
    """Return whether exact directed-path solving can produce any outcome.

    Alignment failures return true so the full builder remains the single
    source of the fail-closed diagnostic.
    """

    instructions = tuple(source_instructions)
    source_effects = tuple(
        item for item in effects if item.get("side") == "arm32_source"
    )
    if len(instructions) != len(source_effects):
        return True
    for effect in source_effects:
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
        if condition is not None:
            return True
    return False


def _directed_immutable_literal_values(
    effects: Iterable[Mapping[str, Any]],
) -> dict[str, int]:
    """Decode only well-formed immutable literal contracts, failing closed."""

    result: dict[str, int] = {}
    for item in effects:
        literal = item.get("literal_bytes")
        if (
            item.get("side") != "architectural_contract"
            or item.get("kind") != "immutable_literal_address_materialization"
            or item.get("materialization_kind") != "literal_value"
            or not isinstance(literal, str)
            or len(literal) not in {2, 4, 8, 16, 32}
        ):
            continue
        try:
            raw = bytes.fromhex(literal)
        except ValueError:
            continue
        source_effect_id = str(item.get("source_effect_id", ""))
        if len(source_effect_id) == 64:
            result[source_effect_id] = int.from_bytes(raw, "little")
    return result


def _alternative_reachability_prefixes(
    *,
    instructions: tuple[MprojSourceInstruction, ...],
    effects: tuple[dict[str, Any], ...],
    branch_indices: tuple[int, ...],
    _cache: dict[
        tuple[int, ...], tuple[tuple[MprojDirectedPathRecipe, ...], ...]
    ] | None = None,
) -> tuple[tuple[MprojDirectedPathRecipe, ...], ...]:
    """Enumerate bounded exact states that reach each prior direct branch."""

    cache = _cache if _cache is not None else {}
    cached = cache.get(branch_indices)
    if cached is not None:
        return cached
    if not branch_indices:
        return ((),)
    prefixes = list(
        _alternative_reachability_prefixes(
            instructions=instructions,
            effects=effects,
            branch_indices=branch_indices[:-1],
            _cache=cache,
        )
    )
    if not prefixes:
        cache[branch_indices] = ()
        return ()
    solution_limit = (
        32
        if any(
            str(effect.get("mnemonic", "")).lower()
            in {"ldrb", "ldrsb", "ldrh", "ldrsh"}
            for effect in effects
        )
        else 32
    )
    for branch_index in branch_indices[-1:]:
        instruction = instructions[branch_index]
        effect = effects[branch_index]
        control = effect.get("control_flow") or {}
        mnemonic = str(
            control.get("mnemonic") or effect.get("mnemonic") or ""
        ).lower()
        condition = _arm_branch_condition(mnemonic)
        if condition is None:
            cache[branch_indices] = ()
            return ()
        destination = instruction.guest_pc + instruction.size
        outcome = mproj_source_path_outcome(
            instruction_guest_pc=instruction.guest_pc,
            outcome="fallthrough",
            target_guest_pc=destination,
            target_scope=(
                "local"
                if destination in {item.guest_pc for item in instructions}
                else "boundary"
            ),
        )
        expanded: list[tuple[MprojDirectedPathRecipe, ...]] = []
        seen: set[tuple[Any, ...]] = set()
        for prefix in prefixes:
            for solution_ordinal in range(solution_limit):
                solved = _solve_branch_input(
                    effects=effects,
                    branch_index=branch_index,
                    mnemonic=mnemonic,
                    condition=condition,
                    desired_taken=False,
                    reachability_prefix=prefix,
                    solution_ordinal=solution_ordinal,
                )
                if solved is None:
                    break
                overrides, vector, memory, nzcv, fpscr, derivation = solved
                merged = _merge_directed_recipe_inputs(
                    prefix,
                    effects=effects,
                    branch_index=branch_index,
                    overrides=overrides,
                    vector_overrides=vector,
                    memory_overrides=memory,
                    nzcv=nzcv,
                    fpscr_nzcv=fpscr,
                )
                if merged is None:
                    continue
                merged_gpr, merged_vector, merged_memory, merged_nzcv, merged_fpscr = merged
                key = (
                    tuple(sorted(merged_gpr.items())),
                    tuple(sorted(merged_vector.items())),
                    tuple(sorted(merged_memory.items())),
                    merged_nzcv,
                    merged_fpscr,
                )
                if key in seen:
                    continue
                seen.add(key)
                recipe = MprojDirectedPathRecipe.create(
                    target_outcome_id=str(outcome["outcome_id"]),
                    branch_guest_pc=instruction.guest_pc,
                    desired_outcome="fallthrough",
                    gpr_overrides=merged_gpr,
                    vector_u32_overrides=merged_vector,
                    guest_data_u32_overrides={
                        offset: value
                        for offset, value in merged_memory.items()
                        if offset < _DIRECTED_GUEST_STACK_TAG
                    },
                    guest_stack_u32_overrides={
                        offset - _DIRECTED_GUEST_STACK_TAG: value
                        for offset, value in merged_memory.items()
                        if _DIRECTED_GUEST_STACK_TAG
                        <= offset
                        < _DIRECTED_ELF_MEMORY_TAG
                    },
                    elf_memory_u32_overrides={
                        offset - _DIRECTED_ELF_MEMORY_TAG: value
                        for offset, value in merged_memory.items()
                        if offset >= _DIRECTED_ELF_MEMORY_TAG
                    },
                    nzcv_override=merged_nzcv,
                    fpscr_nzcv_override=merged_fpscr,
                    derivation=f"{derivation}:alternative_reachability",
                )
                expanded.append((*prefix, recipe))
                if len(expanded) >= 48:
                    break
            if len(expanded) >= 48:
                break
        prefixes = expanded
        if not prefixes:
            return ()
    result = tuple(prefixes)
    cache[branch_indices] = result
    return result


def _merge_directed_recipe_inputs(
    prefix: tuple[MprojDirectedPathRecipe, ...],
    *,
    effects: tuple[dict[str, Any], ...] | None = None,
    branch_index: int | None = None,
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
                compatible = _merge_narrow_alias_word(
                    effects=effects,
                    branch_index=branch_index,
                    word_offset=offset,
                    current_value=prior,
                    prefix_value=value,
                    gpr_overrides=merged,
                    memory_overrides=merged_memory,
                )
                if compatible is None:
                    return None
                merged_memory[offset] = compatible
        for offset, value in recipe.guest_stack_u32_overrides:
            tagged_offset = _DIRECTED_GUEST_STACK_TAG + offset
            prior = merged_memory.setdefault(tagged_offset, value)
            if prior != value:
                compatible = _merge_narrow_alias_word(
                    effects=effects,
                    branch_index=branch_index,
                    word_offset=tagged_offset,
                    current_value=prior,
                    prefix_value=value,
                    gpr_overrides=merged,
                    memory_overrides=merged_memory,
                )
                if compatible is None:
                    return None
                merged_memory[tagged_offset] = compatible
        for address, value in recipe.elf_memory_u32_overrides:
            tagged_address = _DIRECTED_ELF_MEMORY_TAG + address
            prior = merged_memory.setdefault(tagged_address, value)
            if prior != value:
                if (
                    effects is None
                    or branch_index is None
                    or _merge_narrow_alias_word(
                        effects=effects,
                        branch_index=branch_index,
                        word_offset=tagged_address,
                        current_value=prior,
                        prefix_value=value,
                        gpr_overrides=merged,
                        memory_overrides=merged_memory,
                    )
                    is None
                ):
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


def _merge_narrow_alias_word(
    *,
    effects: tuple[dict[str, Any], ...] | None,
    branch_index: int | None,
    word_offset: int,
    current_value: int,
    prefix_value: int,
    gpr_overrides: Mapping[int, int],
    memory_overrides: Mapping[int, int],
) -> int | None:
    """Merge independent bytes when the current branch owns a narrow alias."""

    if effects is None or branch_index is None:
        return None
    access = _directed_current_narrow_access(
        effects, branch_index, word_offset, gpr_overrides, memory_overrides
    )
    if access is None:
        return None
    tagged_start, width, load_index = access
    memory_tag = (
        _DIRECTED_GUEST_STACK_TAG
        if tagged_start >= _DIRECTED_GUEST_STACK_TAG
        else 0
    )
    aliases = _directed_narrow_load_alias_ranges(
        effects,
        load_index,
        tagged_start - memory_tag,
        width,
    )
    if aliases is None:
        return None
    current_start = tagged_start
    current_end = current_start + width
    known_ranges = tuple(
        (memory_tag + start, memory_tag + end) for start, end in aliases
    )
    merged = prefix_value
    for byte_offset in range(word_offset, word_offset + 4):
        shift = (byte_offset & 3) * 8
        mask = 0xFF << shift
        current_byte = (current_value >> shift) & 0xFF
        prefix_byte = (prefix_value >> shift) & 0xFF
        if current_byte == prefix_byte:
            continue
        if not current_start <= byte_offset < current_end:
            return None
        if any(start <= byte_offset < end for start, end in known_ranges):
            return None
        merged = (merged & ~mask) | (current_byte << shift)
    return merged & 0xFFFF_FFFF


def _directed_current_narrow_access(
    effects: tuple[dict[str, Any], ...],
    branch_index: int,
    word_offset: int,
    gpr_overrides: Mapping[int, int],
    memory_overrides: Mapping[int, int],
) -> tuple[int, int, int] | None:
    """Find the narrow load feeding the branch compare for one recipe word."""

    flag_writer = next(
        (
            index
            for index in range(branch_index - 1, -1, -1)
            if _effect_writes_flags(effects[index])
        ),
        None,
    )
    if flag_writer is None:
        return None
    operands = tuple(effects[flag_writer].get("operands") or ())
    for operand in operands:
        register = (
            str(operand.get("name", "")).lower()
            if isinstance(operand, Mapping) and operand.get("type") == "register"
            else None
        )
        if register is None:
            continue
        load_index = next(
            (
                index
                for index in range(flag_writer - 1, -1, -1)
                if _effect_writes_register(effects[index], register)
            ),
            None,
        )
        if load_index is None:
            continue
        mnemonic = str(effects[load_index].get("mnemonic", "")).lower()
        operation = _unpredicated_mnemonic(
            mnemonic, _predicated_effect_condition(mnemonic)
        )
        width = {"ldrb": 1, "ldrsb": 1, "ldrh": 2, "ldrsh": 2}.get(
            operation
        )
        if width is None:
            continue
        target = _directed_load_tagged_address(
            effects, load_index, gpr_overrides, memory_overrides
        )
        if target is None:
            continue
        tagged_address, target_width = target
        if target_width != width or (tagged_address & ~3) != word_offset:
            continue
        return tagged_address, width, load_index
    return None


def _directed_load_tagged_address(
    effects: tuple[dict[str, Any], ...],
    writer_index: int,
    gpr_overrides: Mapping[int, int],
    memory_overrides: Mapping[int, int],
) -> tuple[int, int] | None:
    """Resolve one already-bound bounded load address to its recipe tag."""

    writer = effects[writer_index]
    mnemonic = str(writer.get("mnemonic", "")).lower()
    operation = _unpredicated_mnemonic(
        mnemonic, _predicated_effect_condition(mnemonic)
    )
    width = {"ldrb": 1, "ldrsb": 1, "ldrh": 2, "ldrsh": 2}.get(operation)
    address = next(
        (
            operand
            for operand in writer.get("operands") or ()
            if isinstance(operand, Mapping) and operand.get("type") == "memory"
        ),
        None,
    )
    if width is None or not isinstance(address, Mapping):
        return None
    base_name = str(address.get("base", "")).lower()
    base = (
        _DIRECTED_GUEST_STACK_POINTER
        if base_name == "sp"
        else _constrained_register_value(
            effects,
            writer_index,
            base_name,
            gpr_overrides,
            memory_overrides,
        )
    )
    index_name = str(address.get("index") or "").lower()
    index = (
        0
        if not index_name
        else _constrained_register_value(
            effects,
            writer_index,
            index_name,
            gpr_overrides,
            memory_overrides,
        )
    )
    shifted = _shift_u32(
        index,
        int(address.get("shift_type", 0)),
        int(address.get("shift_value", 0)),
    )
    if base is None or shifted is None:
        return None
    absolute = (
        base
        + int(address.get("displacement", 0))
        + shifted * int(address.get("scale", 1))
    ) & 0xFFFF_FFFF
    if base_name == "sp":
        offset = absolute - _DIRECTED_GUEST_STACK_BASE
        if 0 <= offset < _DIRECTED_GUEST_DATA_SIZE:
            return _DIRECTED_GUEST_STACK_TAG + offset, width
        return None
    if (
        _DIRECTED_GUEST_DATA_BASE
        <= absolute
        < _DIRECTED_GUEST_DATA_BASE + _DIRECTED_GUEST_DATA_SIZE
    ):
        return absolute - _DIRECTED_GUEST_DATA_BASE, width
    return None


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


def _local_flag_solution_can_discard_entry_nzcv(
    effects: tuple[dict[str, Any], ...],
    *,
    before: int,
    condition: str,
) -> bool:
    """Whether local flag data fully determines a predicate's used bits.

    Recursive register assignment currently returns only GPR and memory
    constraints to its caller.  It may therefore discard an entry-NZCV value
    only when the predicate depends exclusively on N/Z produced from explicit
    operands by the nearest local logical writer.  Carry/overflow predicates,
    carry-consuming writers, and RRX remain fail-closed until flag constraints
    are propagated as first-class assignment state.
    """

    if condition not in {"eq", "ne", "mi", "pl"}:
        return False
    writer_index = _last_flag_writer_index(effects, before)
    if writer_index is None:
        return False
    writer = effects[writer_index]
    mnemonic = str(writer.get("mnemonic", "")).lower()
    predicate = _predicated_effect_condition(mnemonic)
    if predicate is not None:
        # The entry flags decide whether this writer executes, so its N/Z
        # result does not replace entry state on every path.
        return False
    operation = _unpredicated_mnemonic(mnemonic, predicate)
    if operation not in {
        "ands", "bics", "eors", "mvns", "orrs", "teq", "tst",
        "asrs", "lsls", "lsrs", "rors",
    }:
        return False
    operands = tuple(writer.get("operands") or ())
    return not any(
        isinstance(operand, Mapping)
        and int(operand.get("shift_type", 0)) == 5
        for operand in operands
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


def _operand_has_no_shift(operand: Any) -> bool:
    return (
        isinstance(operand, Mapping)
        and int(operand.get("shift_type", 0)) == 0
        and operand.get("shift_register") is None
        and int(operand.get("shift_value", 0)) == 0
    )


def _exact_immediate_compare_nzcv(operation: str, immediate: int) -> frozenset[int]:
    """Return the complete NZCV image of an unknown 32-bit compare operand.

    For immediate subtraction, each flag is constant between the sign, zero,
    carry, and result-sign transition points.  Sampling both sides of those
    points, including the isolated equality point, therefore covers every
    flag tuple without searching the four-billion-value operand domain.
    """

    if operation not in {"cmp", "cmn"}:
        return frozenset()
    mask = 0xFFFF_FFFF
    right = int(immediate) & mask
    breakpoints = {
        0,
        0x8000_0000,
        right,
        (right + 0x8000_0000) & mask,
        (-right) & mask,
        (0x8000_0000 - right) & mask,
    }
    candidates = {
        (point + delta) & mask
        for point in breakpoints
        for delta in (-1, 0, 1)
    }
    return frozenset(
        _nzcv_for_compare(operation, value, right) for value in candidates
    )


def _solve_branch_input(
    *,
    effects: tuple[dict[str, Any], ...],
    branch_index: int,
    mnemonic: str,
    condition: str | None,
    desired_taken: bool,
    reachability_prefix: tuple[MprojDirectedPathRecipe, ...] = (),
    solution_ordinal: int = 0,
    initial_gpr_overrides: Mapping[int, int] | None = None,
    initial_vector_overrides: Mapping[int, int] | None = None,
    initial_memory_overrides: Mapping[int, int] | None = None,
    initial_nzcv: int | None = None,
    initial_fpscr_nzcv: int | None = None,
) -> tuple[
    dict[int, int],
    dict[int, int],
    dict[int, int],
    int | None,
    int | None,
    str,
] | None:
    from .mproj_memory_events import arm_condition_holds

    if solution_ordinal < 0:
        return None
    forced_nzcv = initial_nzcv
    forced_fpscr_nzcv = initial_fpscr_nzcv

    branch_operands = tuple(effects[branch_index].get("operands") or ())
    if mnemonic in {"cbz", "cbnz"}:
        register = _operand_register(branch_operands, 0)
        if register is None:
            return None
        zero = desired_taken == (mnemonic == "cbz")
        overrides: dict[int, int] = dict(initial_gpr_overrides or {})
        memory_overrides: dict[int, int] = dict(initial_memory_overrides or {})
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
        overrides = dict(initial_gpr_overrides or {})
        memory_overrides = dict(initial_memory_overrides or {})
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
    writer_index = _last_flag_writer_index(effects, branch_index)
    if writer_index is None:
        choices = tuple(
            value
            for value in range(16)
            if arm_condition_holds(condition, value) == desired_taken
        )
        if initial_nzcv is not None:
            if not 0 <= initial_nzcv < 16:
                return None
            nzcv = (
                initial_nzcv
                if arm_condition_holds(condition, initial_nzcv) == desired_taken
                else None
            )
        else:
            nzcv = (
                choices[solution_ordinal]
                if solution_ordinal < len(choices)
                else None
            )
        if nzcv is None:
            return None
        return (
            dict(initial_gpr_overrides or {}),
            dict(initial_vector_overrides or {}),
            dict(initial_memory_overrides or {}),
            initial_nzcv if initial_nzcv is not None else nzcv,
            initial_fpscr_nzcv,
            "direct_guest_nzcv",
        )
    writer = effects[writer_index]
    raw_operation = str(writer.get("mnemonic", "")).lower()
    writer_predicate = _predicated_effect_condition(raw_operation)
    operation = (
        raw_operation[:-2] if writer_predicate is not None else raw_operation
    )
    operands = tuple(writer.get("operands") or ())
    if operation == "vmrs" and any(
        str(item.get("name", "")).lower() == "fpscr"
        for item in operands
        if isinstance(item, Mapping)
    ):
        fpscr_writers = tuple(
            index
            for index in (
                _last_register_writer_index(effects, writer_index, "fpscr"),
                _last_register_writer_index(effects, writer_index, "fpscr_nzcv"),
            )
            if index is not None
        )
        fpscr_writer_index = max(fpscr_writers, default=None)
        if fpscr_writer_index is not None:
            if str(effects[fpscr_writer_index].get("mnemonic", "")).lower() in {
                "vcmp.f64", "vcmpe.f64"
            }:
                vector_constraints = dict(initial_vector_overrides or {})
                for recipe in reachability_prefix:
                    for index, value in recipe.vector_u32_overrides:
                        if vector_constraints.setdefault(index, value) != value:
                            return None
                solved = _solve_f64_compare_input(
                    effects=effects,
                    compare_index=fpscr_writer_index,
                    condition=condition,
                    desired_taken=desired_taken,
                    initial_vector_overrides=vector_constraints,
                )
                if solved is None:
                    return None
                return (
                    dict(initial_gpr_overrides or {}), solved,
                    dict(initial_memory_overrides or {}), None, None,
                    "backward_exact_f64_compare_inputs",
                )
            fp_path_solved = _solve_f32_path_input(
                effects=effects,
                branch_index=branch_index,
                condition=condition,
                desired_taken=desired_taken,
                solution_ordinal=solution_ordinal,
                initial_gpr_overrides=initial_gpr_overrides,
                initial_vector_overrides=initial_vector_overrides,
                initial_memory_overrides=initial_memory_overrides,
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
                }
                | {
                    _DIRECTED_ELF_MEMORY_TAG + address: value
                    for recipe in reachability_prefix
                    for address, value in recipe.elf_memory_u32_overrides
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
        if fpscr_nzcv is None:
            return None
        return (
            dict(initial_gpr_overrides or {}),
            dict(initial_vector_overrides or {}),
            dict(initial_memory_overrides or {}),
            initial_nzcv,
            initial_fpscr_nzcv if initial_fpscr_nzcv is not None else fpscr_nzcv,
            "direct_fpscr_nzcv_via_vmrs",
        )
    shifted = any(
        isinstance(operand, Mapping)
        and (
            int(operand.get("shift_type", 0)) != 0
            or operand.get("shift_register") is not None
        )
        for operand in operands
    )
    if operation in {
        "adc", "adcs", "adds", "ands", "bics", "eors", "mvns", "orrs",
        "rscs", "rsbs", "sbc", "sbcs", "subs", "teq", "tst",
    } or (shifted and operation in {"cmn", "cmp"}):
        return _solve_integer_flag_writer_input(
            effects=effects,
            writer_index=writer_index,
            writer=writer,
            condition=condition,
            desired_taken=desired_taken,
            reachability_prefix=reachability_prefix,
            solution_ordinal=solution_ordinal,
        )
    if operation in {"asrs", "lsls", "lsrs", "rors", "rrxs"}:
        return _solve_shift_flag_writer_input(
            effects=effects,
            writer_index=writer_index,
            writer=writer,
            condition=condition,
            desired_taken=desired_taken,
            reachability_prefix=reachability_prefix,
            solution_ordinal=solution_ordinal,
        )
    left_register = _operand_register(operands, 0)
    if left_register is None or operation not in {"cmp", "cmn", "tst", "teq"}:
        return None
    right_register = _operand_register(operands, 1)
    right_immediate = _operand_immediate(operands, 1)
    if right_register is None and right_immediate is None:
        return None
    initial_overrides = {
        index: value
        for recipe in reachability_prefix
        for index, value in recipe.gpr_overrides
    }
    initial_vector = {
        index: value
        for recipe in reachability_prefix
        for index, value in recipe.vector_u32_overrides
    }
    initial_memory = {
        offset: value
        for recipe in reachability_prefix
        for offset, value in recipe.guest_data_u32_overrides
    } | {
        _DIRECTED_GUEST_STACK_TAG + offset: value
        for recipe in reachability_prefix
        for offset, value in recipe.guest_stack_u32_overrides
    } | {
        _DIRECTED_ELF_MEMORY_TAG + address: value
        for recipe in reachability_prefix
        for address, value in recipe.elf_memory_u32_overrides
    }
    initial_nzcv = next(
        (
            recipe.nzcv_override
            for recipe in reachability_prefix
            if recipe.nzcv_override is not None
        ),
        None,
    )
    initial_fpscr = next(
        (
            recipe.fpscr_nzcv_override
            for recipe in reachability_prefix
            if recipe.fpscr_nzcv_override is not None
        ),
        None,
    )
    if initial_gpr_overrides:
        if any(
            index in initial_overrides
            and initial_overrides[index] != value
            for index, value in initial_gpr_overrides.items()
        ):
            return None
        initial_overrides.update(initial_gpr_overrides)
    if initial_vector_overrides:
        if any(
            index in initial_vector
            and initial_vector[index] != value
            for index, value in initial_vector_overrides.items()
        ):
            return None
        initial_vector.update(initial_vector_overrides)
    if initial_memory_overrides:
        if any(
            offset in initial_memory
            and initial_memory[offset] != value
            for offset, value in initial_memory_overrides.items()
        ):
            return None
        initial_memory.update(initial_memory_overrides)
    if forced_nzcv is not None:
        if forced_nzcv not in range(16):
            return None
        if initial_nzcv is not None and initial_nzcv != forced_nzcv:
            return None
        initial_nzcv = forced_nzcv
    if forced_fpscr_nzcv is not None:
        if forced_fpscr_nzcv not in range(16):
            return None
        if initial_fpscr is not None and initial_fpscr != forced_fpscr_nzcv:
            return None
        initial_fpscr = forced_fpscr_nzcv
    defer_predicate = (
        writer_predicate is not None
        and operation in {"cmp", "cmn", "tst", "teq"}
    )
    if writer_predicate is not None and not defer_predicate:
        predicate_solution = _solve_branch_input(
            effects=effects,
            branch_index=writer_index,
            mnemonic=f"b{writer_predicate}",
            condition=writer_predicate,
            desired_taken=True,
            reachability_prefix=reachability_prefix,
            solution_ordinal=solution_ordinal,
        )
        if predicate_solution is None:
            return None
        (
            initial_overrides,
            initial_vector,
            initial_memory,
            initial_nzcv,
            initial_fpscr,
            _,
        ) = predicate_solution
    # Include the first few aligned/nonzero values.  They are necessary when
    # a later equality edge must remain compatible with an earlier unsigned
    # comparison after low-bit masking (for example BIC #3).
    boundary = {0, 1, 2, 3, 4, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF}
    boundary.update(
        _narrow_transform_boundary_values(effects, writer_index)
    )
    if any(
        register is not None
        and _register_depends_on_pc_literal(
            effects, writer_index, register, set()
        )
        for register in (left_register, right_register)
    ):
        boundary.update(
            _DIRECTED_GUEST_DATA_BASE + offset
            for offset in (4, 8, 16, 32, 0x100, 0x1000)
        )
    for register in (left_register, right_register):
        if register is None:
            continue
        constant = _constant_register_value(
            effects, writer_index, register, set()
        )
        constrained = _constrained_register_value(
            effects,
            writer_index,
            register,
            initial_overrides,
            initial_memory,
        )
        if constant is not None:
            boundary.update(
                {
                    constant,
                    (constant - 1) & 0xFFFF_FFFF,
                    (constant + 1) & 0xFFFF_FFFF,
                }
            )
        if constrained is not None:
            boundary.update(
                {
                    constrained & 0xFFFF_FFFF,
                    (constrained - 1) & 0xFFFF_FFFF,
                    (constrained + 1) & 0xFFFF_FFFF,
                }
            )
        boundary.update(
            _register_producer_boundary_values(effects, writer_index, register)
        )
        boundary.update(
            _future_transformed_comparison_input_values(
                effects, writer_index, register
            )
        )
        boundary.update(
            _future_register_comparison_boundary_values(
                effects, branch_index, register
            )
        )
        boundary.update(
            _future_shared_load_comparison_boundary_values(
                effects, writer_index, register
            )
        )
    preferred_register_values: dict[str, int] = {}
    for register in (left_register, right_register):
        if register is None:
            continue
        value = _future_memory_base_value(
            effects=effects,
            after=branch_index,
            register=register,
        )
        if value is None:
            value = _future_register_comparison_preferred_value(
                effects, branch_index, register
            )
        if value is not None:
            preferred_register_values[register] = value
    boundary.update(preferred_register_values.values())
    if (
        operation == "cmn"
        and condition == "eq"
        and desired_taken
        and right_immediate is not None
    ):
        # CMN is modular addition.  For an immediate right operand there is
        # exactly one left operand that sets Z, regardless of where the writer
        # appears in the path.  Adding only that semantic solution cannot
        # reorder any other equality-taken solution.
        right_value = right_immediate & 0xFFFF_FFFF
        modular_negative = (-right_value) & 0xFFFF_FFFF
        if modular_negative not in boundary:
            boundary.add(modular_negative)
    if right_immediate is not None:
        boundary.update(
            {
                right_immediate & 0xFFFF_FFFF,
                (right_immediate - 1) & 0xFFFF_FFFF,
                (right_immediate + 1) & 0xFFFF_FFFF,
            }
        )
        right_value = right_immediate & 0xFFFF_FFFF
        pairs = [
            (left, right_value)
            for left in sorted(boundary)
            if arm_condition_holds(
                condition, _nzcv_for_compare(operation, left, right_value)
            ) == desired_taken
        ]
    else:
        pairs = [
            (left, right)
            for left in sorted(boundary)
            for right in sorted(boundary)
            if arm_condition_holds(
                condition, _nzcv_for_compare(operation, left, right)
            ) == desired_taken
        ]
    compare_thresholds = (
        {
            right_immediate & 0xFFFF_FFFF,
            (right_immediate - 1) & 0xFFFF_FFFF,
            (right_immediate + 1) & 0xFFFF_FFFF,
        }
        if right_immediate is not None
        else set()
    )
    left_order = sorted(
        boundary,
        key=lambda value: (
            left_register in preferred_register_values
            and value != preferred_register_values[left_register],
            value,
        ),
    )
    right_order = sorted(
        boundary,
        key=lambda value: (
            right_register in preferred_register_values
            and value != preferred_register_values[right_register],
            value,
        ),
    )
    left_rank = {value: ordinal for ordinal, value in enumerate(left_order)}
    right_rank = {value: ordinal for ordinal, value in enumerate(right_order)}
    if right_register is None:
        # Immediate comparisons need the exact threshold neighbourhood first.
        # Applying the register-pair spread rank here changes which bounded
        # alternatives survive later prefix merging without adding diversity.
        # A scalar FP-to-integer result has one stronger witness preference:
        # zero is an exact fixed point across FP rounding modes and conversion
        # boundaries.  Prefer it when it satisfies the requested predicate;
        # a threshold-adjacent inverse can otherwise land on the other side
        # after the preceding rounded FP data flow is replayed.
        stable_zero = bool(
            left_register is not None
            and _register_is_scalar_f32_integer_result(
                effects, writer_index, left_register
            )
            and arm_condition_holds(
                condition,
                _nzcv_for_compare(operation, 0, right_immediate or 0),
            )
            == desired_taken
        )
        pairs.sort(
            key=lambda pair: (
                stable_zero and pair[0] != 0,
                pair[0] != preferred_register_values[left_register]
                if left_register in preferred_register_values
                else False,
                pair[0] not in compare_thresholds,
                pair,
            )
        )
    else:
        pairs.sort(
            key=lambda pair: (
                sum(
                    pair[ordinal] != preferred_register_values[register]
                    for ordinal, register in enumerate(
                        (left_register, right_register)
                    )
                    if register in preferred_register_values
                ) + max(left_rank[pair[0]], right_rank[pair[1]]),
                sum(
                    pair[ordinal] != preferred_register_values[register]
                    for ordinal, register in enumerate(
                        (left_register, right_register)
                    )
                    if register in preferred_register_values
                ),
                max(left_rank[pair[0]], right_rank[pair[1]]),
                pair,
            )
        )
    # For a predicated flag writer the ordinal already selects the predicate
    # input state.  Start from that state's first compatible writer result
    # instead of consuming the same ordinal a second time.
    remaining_solution = 0 if writer_predicate is not None else solution_ordinal
    seen_assignments: set[
        tuple[
            tuple[tuple[int, int], ...],
            tuple[tuple[int, int], ...],
            tuple[tuple[int, int], ...],
            int | None,
            int | None,
        ]
    ] = set()
    for left, right in pairs:
        nzcv = _nzcv_for_compare(operation, left, right)
        for producer_variant in range(4):
            assignment_orders = (
                (((left_register, left), (right_register, right)),
                 ((right_register, right), (left_register, left)))
                if right_register is not None and right_register != left_register
                else (((left_register, left),),)
            )
            for assignment_order in assignment_orders:
                overrides = dict(initial_overrides)
                candidate_vector = dict(initial_vector)
                memory_overrides = dict(initial_memory)
                input_constraints = _DirectedInputConstraints(
                    gpr_overrides=overrides,
                    vector_u32_overrides=candidate_vector,
                    memory_overrides=memory_overrides,
                    nzcv_override=initial_nzcv,
                    fpscr_nzcv_override=initial_fpscr,
                )
                assignment_ok = True
                for register, assigned_value in assignment_order:
                    if register is None:
                        continue
                    saved_overrides = dict(overrides)
                    saved_vector = dict(candidate_vector)
                    saved_memory = dict(memory_overrides)
                    saved_nzcv = input_constraints.nzcv_override
                    saved_fpscr = input_constraints.fpscr_nzcv_override
                    if _assign_register_value(
                        effects,
                        writer_index,
                        register,
                        assigned_value,
                        overrides,
                        set(),
                        memory_overrides,
                        solution_ordinal=producer_variant,
                        input_constraints=input_constraints,
                    ):
                        continue
                    overrides.clear()
                    overrides.update(saved_overrides)
                    candidate_vector.clear()
                    candidate_vector.update(saved_vector)
                    memory_overrides.clear()
                    memory_overrides.update(saved_memory)
                    input_constraints.nzcv_override = saved_nzcv
                    input_constraints.fpscr_nzcv_override = saved_fpscr
                    if not _assign_register_value(
                        effects,
                        writer_index,
                        register,
                        assigned_value,
                        overrides,
                        set(),
                        memory_overrides,
                        solution_ordinal=producer_variant,
                        solve_predicate_first=True,
                        input_constraints=input_constraints,
                    ):
                        assignment_ok = False
                        break
                if not assignment_ok:
                    continue
                candidate_vector = dict(input_constraints.vector_u32_overrides)
                candidate_nzcv = input_constraints.nzcv_override
                candidate_fpscr = input_constraints.fpscr_nzcv_override
                if defer_predicate:
                    predicate_solution = _solve_branch_input(
                        effects=effects,
                        branch_index=writer_index,
                        mnemonic=f"b{writer_predicate}",
                        condition=writer_predicate,
                        desired_taken=True,
                        reachability_prefix=reachability_prefix,
                        solution_ordinal=0,
                        initial_gpr_overrides=overrides,
                        initial_vector_overrides=candidate_vector,
                        initial_memory_overrides=memory_overrides,
                        initial_nzcv=candidate_nzcv,
                        initial_fpscr_nzcv=candidate_fpscr,
                    )
                    if predicate_solution is None:
                        continue
                    (
                        predicate_gpr,
                        predicate_vector,
                        predicate_memory,
                        predicate_nzcv,
                        predicate_fpscr,
                        _,
                    ) = predicate_solution
                    if any(
                        index in overrides
                        and overrides[index] != value
                        for index, value in predicate_gpr.items()
                    ) or any(
                        index in candidate_vector
                        and candidate_vector[index] != value
                        for index, value in predicate_vector.items()
                    ) or any(
                        offset in memory_overrides
                        and memory_overrides[offset] != value
                        for offset, value in predicate_memory.items()
                    ) or (
                        candidate_nzcv is not None
                        and predicate_nzcv is not None
                        and candidate_nzcv != predicate_nzcv
                    ) or (
                        candidate_fpscr is not None
                        and predicate_fpscr is not None
                        and candidate_fpscr != predicate_fpscr
                    ):
                        continue
                    overrides.update(predicate_gpr)
                    candidate_vector.update(predicate_vector)
                    memory_overrides.update(predicate_memory)
                    candidate_nzcv = predicate_nzcv
                    candidate_fpscr = predicate_fpscr
                assignment = (
                    tuple(sorted(overrides.items())),
                    tuple(sorted(candidate_vector.items())),
                    tuple(sorted(memory_overrides.items())),
                    candidate_nzcv,
                    candidate_fpscr,
                )
                if assignment in seen_assignments:
                    continue
                seen_assignments.add(assignment)
                if remaining_solution:
                    remaining_solution -= 1
                    continue
                return (
                    overrides,
                    candidate_vector,
                    memory_overrides,
                    candidate_nzcv,
                    candidate_fpscr,
                    f"backward_{operation}_live_inputs",
                )
    return None


def _solve_integer_flag_writer_input(
    *,
    effects: tuple[dict[str, Any], ...],
    writer_index: int,
    writer: Mapping[str, Any],
    condition: str,
    desired_taken: bool,
    reachability_prefix: tuple[MprojDirectedPathRecipe, ...],
    solution_ordinal: int = 0,
) -> tuple[
    dict[int, int],
    dict[int, int],
    dict[int, int],
    int | None,
    int | None,
    str,
] | None:
    """Back-solve one exact ARM integer flag writer into entry inputs."""

    from .mproj_memory_events import arm_condition_holds

    operation = str(writer.get("mnemonic", "")).lower()
    operands = tuple(writer.get("operands") or ())
    if operation in {"tst", "teq", "cmn", "cmp"}:
        left_index, right_index = 0, 1
    elif operation == "mvns":
        left_index, right_index = None, 1
    elif len(operands) == 3:
        left_index, right_index = 1, 2
    else:
        return None
    if right_index >= len(operands):
        return None

    initial_overrides = {
        index: value
        for recipe in reachability_prefix
        for index, value in recipe.gpr_overrides
    }
    initial_memory = {
        offset: value
        for recipe in reachability_prefix
        for offset, value in recipe.guest_data_u32_overrides
    } | {
        _DIRECTED_GUEST_STACK_TAG + offset: value
        for recipe in reachability_prefix
        for offset, value in recipe.guest_stack_u32_overrides
    } | {
        _DIRECTED_ELF_MEMORY_TAG + address: value
        for recipe in reachability_prefix
        for address, value in recipe.elf_memory_u32_overrides
    }
    prefix_nzcv = {
        recipe.nzcv_override
        for recipe in reachability_prefix
        if recipe.nzcv_override is not None
    }
    if len(prefix_nzcv) > 1:
        return None

    boundary = {
        0, 1, 2, 3, 4, 7, 8, 0x4000_0000, 0x7FFF_FFFF, 0x8000_0000,
        0x8000_0001, 0xAAAA_AAAA, 0xFFFF_FFFF,
    }
    destination_register = _operand_register(operands, 0)
    future_destination_base = (
        _future_memory_base_value(
            effects=effects,
            after=writer_index,
            register=destination_register,
        )
        if destination_register is not None
        else None
    )
    if future_destination_base is not None:
        boundary.update(
            {
                future_destination_base,
                (future_destination_base - 1) & 0xFFFF_FFFF,
                (future_destination_base + 1) & 0xFFFF_FFFF,
            }
        )
    right_immediate = _operand_immediate(operands, right_index)
    if right_immediate is not None:
        right_immediate &= 0xFFFF_FFFF
        boundary.update(
            {
                right_immediate,
                right_immediate & -right_immediate & 0xFFFF_FFFF,
                (~right_immediate) & 0xFFFF_FFFF,
            }
        )
    for index in (left_index, right_index):
        if index is None:
            continue
        register = _operand_register(operands, index)
        if register is None:
            continue
        for value in (
            _constant_register_value(effects, writer_index, register, set()),
            _constrained_register_value(
                effects, writer_index, register, initial_overrides
            ),
            _future_memory_base_value(
                effects=effects, after=writer_index, register=register
            ),
        ):
            if value is not None:
                boundary.update(
                    {value & 0xFFFF_FFFF, (value - 1) & 0xFFFF_FFFF,
                     (value + 1) & 0xFFFF_FFFF}
                )
        boundary.update(
            _register_producer_boundary_values(effects, writer_index, register)
        )
        boundary.update(
            _future_transformed_comparison_input_values(
                effects, writer_index, register
            )
        )
        future_comparison = _future_register_comparison_preferred_value(
            effects, writer_index, register
        )
        if future_comparison is not None:
            # A later threshold can follow a logical mask on the same live
            # value.  Keep a small neighbourhood so the alternative-prefix
            # search can cross the threshold without landing only on a masked
            # zero (for example TST #0xff followed by CMP #0xff).
            boundary.update(
                (future_comparison + delta) & 0xFFFF_FFFF
                for delta in range(-4, 5)
            )

    def values(index: int | None) -> tuple[int, ...]:
        if index is None:
            return (0,)
        immediate = _operand_immediate(operands, index)
        return (
            (immediate & 0xFFFF_FFFF,)
            if immediate is not None
            else tuple(sorted(boundary))
        )

    right_operand = operands[right_index]
    shift_register = (
        str(right_operand.get("shift_register", "")).lower()
        if isinstance(right_operand, Mapping)
        and right_operand.get("shift_register") is not None
        else None
    )
    if shift_register is None:
        shift_type, shift_value = _operand_shift(operands, right_index)
        if shift_type in {1, 2, 3, 4} and 0 < shift_value < 32:
            boundary.update(
                inverse
                for shifted_value in (
                    0, 1, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF
                )
                for inverse in (
                    _invert_shifted_u32(shifted_value, shift_type, shift_value),
                )
                if inverse is not None
            )
    counts = (0, 1, 31, 32, 33, 255, 256) if shift_register else (0,)
    # N and Z are overwritten by every writer in this solver.  Enumerating
    # all sixteen prior nibbles therefore starves distinct operand solutions
    # from the bounded alternative-prefix search.  Retain only the prior bits
    # that can affect the exact result: C/V for logical writers and C for
    # carry/borrow arithmetic.  A predicated operand producer is the exception:
    # its condition reads the complete entry NZCV before this writer.
    predicated_input = False
    for operand in operands:
        if not isinstance(operand, Mapping) or operand.get("type") != "register":
            continue
        register = str(operand.get("name", "")).lower()
        if _arm_gpr_index(register) is None:
            continue
        producer_index = next(
            (
                index
                for index in range(writer_index - 1, -1, -1)
                if _effect_writes_register(effects[index], register)
            ),
            None,
        )
        if (
            producer_index is not None
            and _predicated_effect_condition(
                str(effects[producer_index].get("mnemonic", "")).lower()
            )
            is not None
        ):
            predicated_input = True
            break
    prior_nzcv_values = (
        tuple(range(16))
        if predicated_input
        else (0, 1, 2, 3)
        if operation in {"ands", "bics", "eors", "mvns", "orrs", "teq", "tst"}
        else (0, 2)
        if operation in {"adc", "adcs", "rscs", "sbc", "sbcs"}
        else (0,)
    )
    left_register = (
        _operand_register(operands, left_index)
        if left_index is not None
        else None
    )
    right_register = _operand_register(operands, right_index)

    def still_live_after_writer(register: str | None) -> bool:
        if register is None:
            return False
        for later in effects[writer_index + 1 :]:
            if register in {
                str(item).lower()
                for item in later.get("register_reads", ())
            }:
                return True
            if _effect_writes_register(later, register):
                return False
        return False

    left_stays_live = still_live_after_writer(left_register)
    right_stays_live = still_live_after_writer(right_register)
    # Candidate values and their preference order do not depend on the prior
    # NZCV nibble.  The old loop rebuilt and resorted this Cartesian product up
    # to sixteen times for one branch solve.
    input_candidates = tuple(sorted(
        product(values(left_index), values(right_index), counts),
        key=lambda item: (
            left_stays_live and item[0] != 1,
            right_stays_live and item[1] != 1,
            item[0] not in {0, 1},
            item[1] not in {0, 1},
            item[2] != 0,
            item,
        ),
    ))
    assignment_count = 1 + int(left_index is not None)
    diagonal_variants = [(variant,) * assignment_count for variant in range(4)]
    producer_variant_choices = diagonal_variants + [
        variants
        for variants in product(range(4), repeat=assignment_count)
        if variants not in diagonal_variants
    ][:8]
    remaining_solution = solution_ordinal
    seen_assignments: set[
        tuple[tuple[tuple[int, int], ...], tuple[tuple[int, int], ...], int]
    ] = set()
    for prior_nzcv in prior_nzcv_values:
        if prefix_nzcv and prior_nzcv not in prefix_nzcv:
            continue
        for left, right, shift_count in input_candidates:
            result_nzcv = _integer_flag_writer_nzcv(
                writer=writer,
                left=left,
                right=right,
                shift_count=shift_count,
                prior_nzcv=prior_nzcv,
            )
            if (
                result_nzcv is None
                or arm_condition_holds(condition, result_nzcv) != desired_taken
            ):
                continue
            assignments = []
            if left_index is not None:
                assignments.append((left_index, left))
            assignments.append((right_index, right))
            for producer_variants in producer_variant_choices:
                overrides = dict(initial_overrides)
                memory_overrides = dict(initial_memory)
                input_constraints = _DirectedInputConstraints(
                    gpr_overrides=overrides,
                    vector_u32_overrides={},
                    memory_overrides=memory_overrides,
                    nzcv_override=prior_nzcv,
                )
                if any(
                    _operand_register(operands, index) is not None
                    and not _assign_register_value(
                        effects,
                        writer_index,
                        str(_operand_register(operands, index)),
                        value,
                        overrides,
                        set(),
                        memory_overrides,
                        solution_ordinal=producer_variants[ordinal],
                        input_constraints=input_constraints,
                    )
                    for ordinal, (index, value) in enumerate(assignments)
                ):
                    continue
                if shift_register is not None and not _assign_register_value(
                    effects,
                    writer_index,
                    shift_register,
                    shift_count,
                    overrides,
                    set(),
                    memory_overrides,
                    solution_ordinal=producer_variants[-1],
                    input_constraints=input_constraints,
                ):
                    continue
                assignment = (
                    tuple(sorted(overrides.items())),
                    tuple(sorted(memory_overrides.items())),
                    input_constraints.nzcv_override,
                )
                if assignment in seen_assignments:
                    continue
                seen_assignments.add(assignment)
                if remaining_solution:
                    remaining_solution -= 1
                    continue
                return (
                    overrides,
                    input_constraints.vector_u32_overrides,
                    memory_overrides,
                    (
                        input_constraints.nzcv_override
                        if operation
                        in {
                            "adc", "adcs", "ands", "bics", "eors", "mvns",
                            "orrs", "rscs", "sbc", "sbcs", "teq", "tst",
                        }
                        else None
                    ),
                    None,
                    f"backward_{operation}_exact_flag_inputs",
                )
    return None


def _solve_shift_flag_writer_input(
    *,
    effects: tuple[dict[str, Any], ...],
    writer_index: int,
    writer: Mapping[str, Any],
    condition: str,
    desired_taken: bool,
    reachability_prefix: tuple[MprojDirectedPathRecipe, ...],
    solution_ordinal: int = 0,
) -> tuple[
    dict[int, int], dict[int, int], dict[int, int], int | None, int | None, str
] | None:
    from .mproj_memory_events import arm_condition_holds
    from .mproj_semantic_repair import canonical_arm32_integer_flag_operands

    operation = str(writer.get("mnemonic", "")).lower()
    try:
        operands = canonical_arm32_integer_flag_operands(
            operation, tuple(dict(item) for item in writer.get("operands") or ())
        )
    except (TypeError, ValueError):
        return None
    if operation == "rrxs":
        if len(operands) != 2:
            return None
        source_index = 1
        amount_values = (1,)
        register_amount = False
        shift_name = "rrx"
    else:
        if len(operands) != 3:
            return None
        source_index = 1
        amount_operand = operands[2]
        immediate = _operand_immediate(operands, 2)
        amount_register = _operand_register(operands, 2)
        if immediate is not None:
            amount_values = (immediate,)
            register_amount = False
        elif amount_register is not None:
            amount_values = (0, 1, 31, 32, 33, 255, 256)
            register_amount = True
        else:
            return None
        shift_name = operation[:-1]
    source_register = _operand_register(operands, source_index)
    if source_register is None:
        return None
    initial_overrides = {
        index: value
        for recipe in reachability_prefix
        for index, value in recipe.gpr_overrides
    }
    initial_memory = {
        offset: value
        for recipe in reachability_prefix
        for offset, value in recipe.guest_data_u32_overrides
    } | {
        _DIRECTED_GUEST_STACK_TAG + offset: value
        for recipe in reachability_prefix
        for offset, value in recipe.guest_stack_u32_overrides
    } | {
        _DIRECTED_ELF_MEMORY_TAG + address: value
        for recipe in reachability_prefix
        for address, value in recipe.elf_memory_u32_overrides
    }
    prefix_nzcv = {
        recipe.nzcv_override
        for recipe in reachability_prefix
        if recipe.nzcv_override is not None
    }
    if len(prefix_nzcv) > 1:
        return None
    candidates = (
        0, 1, 2, 3, 4, 0x4000_0000, 0x7FFF_FFFF,
        0x8000_0000, 0x8000_0001, 0xFFFF_FFFF,
    )
    destination_register = _operand_register(operands, 0)
    future_sources: set[int] = set()
    if destination_register is not None:
        future_results = _future_register_comparison_boundary_values(
            effects, writer_index, destination_register
        )
        shift_type_for_operation = {
            "asrs": 1,
            "lsls": 2,
            "lsrs": 3,
            "rors": 4,
        }.get(operation)
        if shift_type_for_operation is not None:
            for result in future_results:
                for amount in amount_values:
                    inverse = _invert_shifted_u32(
                        result, shift_type_for_operation, int(amount)
                    )
                    if inverse is not None:
                        future_sources.add(inverse)
    if future_sources:
        candidates = tuple(dict.fromkeys((*sorted(future_sources), *candidates)))
    remaining_solution = solution_ordinal
    for prior_nzcv, source, amount in product(range(16), candidates, amount_values):
        if prefix_nzcv and prior_nzcv not in prefix_nzcv:
            continue
        shifted = _arm_shift_value_and_carry(
            source,
            shift_name=shift_name,
            amount=amount,
            register_amount=register_amount,
            prior_nzcv=prior_nzcv,
        )
        if shifted is None:
            continue
        result, carry = shifted
        result_nzcv = (
            (int(bool(result & 0x8000_0000)) << 3)
            | (int(result == 0) << 2)
            | (carry << 1)
            | (prior_nzcv & 1)
        )
        if arm_condition_holds(condition, result_nzcv) != desired_taken:
            continue
        overrides = dict(initial_overrides)
        memory_overrides = dict(initial_memory)
        if not _assign_register_value(
            effects, writer_index, source_register, source,
            overrides, set(), memory_overrides,
        ):
            continue
        if register_amount and not _assign_register_value(
            effects, writer_index, str(amount_register), amount,
            overrides, set(), memory_overrides,
        ):
            continue
        if remaining_solution:
            remaining_solution -= 1
            continue
        return (
            overrides, {}, memory_overrides, prior_nzcv, None,
            f"backward_{operation}_exact_flag_inputs",
        )
    return None


def _integer_flag_writer_nzcv(
    *,
    writer: Mapping[str, Any],
    left: int,
    right: int,
    shift_count: int,
    prior_nzcv: int,
) -> int | None:
    """Evaluate one ARM integer writer using the recipe's NZCV nibble."""

    from .mproj_semantic_repair import arm32_shifted_operand_spec

    operation = str(writer.get("mnemonic", "")).lower()
    operands = tuple(writer.get("operands") or ())
    shifted_right = right & 0xFFFF_FFFF
    shifter_carry: int | None = None
    try:
        shift = arm32_shifted_operand_spec(operands[-1])
    except (TypeError, ValueError):
        return None
    if shift is not None:
        amount = shift_count if shift[1] == "register" else int(shift[2])
        shifted = _arm_shift_value_and_carry(
            shifted_right,
            shift_name=shift[0],
            amount=amount,
            register_amount=shift[1] == "register",
            prior_nzcv=prior_nzcv,
        )
        if shifted is None:
            return None
        shifted_right, shifter_carry = shifted
    mask = 0xFFFF_FFFF
    left &= mask
    carry_in = int(bool(prior_nzcv & 0b0010))

    if operation in {"ands", "bics", "eors", "mvns", "orrs", "teq", "tst"}:
        if operation in {"ands", "tst"}:
            result = left & shifted_right
        elif operation == "bics":
            result = left & ~shifted_right
        elif operation in {"eors", "teq"}:
            result = left ^ shifted_right
        elif operation == "mvns":
            result = ~shifted_right
        else:
            result = left | shifted_right
        if shifter_carry is not None:
            carry = shifter_carry
        elif operands[-1].get("type") != "immediate":
            carry = carry_in
        else:
            owner = writer.get("logical_immediate_carry")
            if owner == "preserve" or (
                owner is None and 0 <= int(operands[-1].get("value", 0)) <= 0xFF
            ):
                carry = carry_in
            elif owner in {0, 1}:
                carry = int(owner)
            elif owner is None:
                carry = _a32_expanded_immediate_carry(
                    int(operands[-1].get("value", 0))
                )
                if carry is None:
                    return None
            else:
                return None
        result &= mask
        return (
            (int(bool(result & 0x8000_0000)) << 3)
            | (int(result == 0) << 2)
            | (carry << 1)
            | (prior_nzcv & 1)
        )

    if operation in {
        "adc", "adds", "adcs", "cmn", "cmp", "sbc", "subs", "rsbs",
        "sbcs", "rscs",
    }:
        if operation in {"adc", "adds", "cmn", "adcs"}:
            extra = carry_in if operation in {"adc", "adcs"} else 0
            wide = left + shifted_right + extra
            result = wide & mask
            carry = int(wide > mask)
            signed_left = left if left < 0x8000_0000 else left - 0x1_0000_0000
            signed_right = (
                shifted_right
                if shifted_right < 0x8000_0000
                else shifted_right - 0x1_0000_0000
            )
            overflow = int(
                not -0x8000_0000
                <= signed_left + signed_right + extra
                <= 0x7FFF_FFFF
            )
        else:
            reverse = operation in {"rsbs", "rscs"}
            minuend, subtrahend = (
                (shifted_right, left) if reverse else (left, shifted_right)
            )
            borrow = (
                1 - carry_in
                if operation in {"sbc", "sbcs", "rscs"}
                else 0
            )
            result = (minuend - subtrahend - borrow) & mask
            carry = int(minuend >= subtrahend + borrow)
            signed_minuend = (
                minuend if minuend < 0x8000_0000 else minuend - 0x1_0000_0000
            )
            signed_subtrahend = (
                subtrahend
                if subtrahend < 0x8000_0000
                else subtrahend - 0x1_0000_0000
            )
            overflow = int(
                not -0x8000_0000
                <= signed_minuend - signed_subtrahend - borrow
                <= 0x7FFF_FFFF
            )
        return (
            (int(bool(result & 0x8000_0000)) << 3)
            | (int(result == 0) << 2)
            | (carry << 1)
            | overflow
        )
    return None


def _a32_expanded_immediate_carry(value: int) -> int | None:
    """Return carry for an unambiguously rotated A32 immediate.

    Older cache records do not always retain the immediate encoding's shifter
    carry.  Values outside the unrotated eight-bit domain can only be encoded
    with a nonzero even rotation, for which carry is the expanded value's top
    bit.  Reject values that are not A32 modified immediates instead of
    inventing semantics for malformed records.
    """

    expanded = int(value) & 0xFFFF_FFFF
    if expanded <= 0xFF:
        return None
    encodable = any(
        (
            ((expanded << rotation) | (expanded >> (32 - rotation)))
            & 0xFFFF_FFFF
        )
        <= 0xFF
        for rotation in range(2, 32, 2)
    )
    return (expanded >> 31) & 1 if encodable else None


def _arm_shift_value_and_carry(
    value: int,
    *,
    shift_name: str,
    amount: int,
    register_amount: bool,
    prior_nzcv: int,
) -> tuple[int, int] | None:
    value &= 0xFFFF_FFFF
    amount = amount & 0xFF if register_amount else amount
    if register_amount and amount == 0:
        return value, int(bool(prior_nzcv & 0b0010))
    if shift_name == "lsl":
        if amount < 32:
            return (value << amount) & 0xFFFF_FFFF, (value >> (32 - amount)) & 1
        return (0, value & 1) if amount == 32 else (0, 0)
    if shift_name == "lsr":
        if amount < 32:
            return value >> amount, (value >> (amount - 1)) & 1
        return (0, (value >> 31) & 1) if amount == 32 else (0, 0)
    if shift_name == "asr":
        signed = value if value < 0x8000_0000 else value - 0x1_0000_0000
        if amount >= 32:
            return (0xFFFF_FFFF if signed < 0 else 0), int(signed < 0)
        return (signed >> amount) & 0xFFFF_FFFF, (value >> (amount - 1)) & 1
    if shift_name == "ror":
        rotation = amount & 31
        result = value if rotation == 0 else (
            (value >> rotation) | (value << (32 - rotation))
        ) & 0xFFFF_FFFF
        return result, (result >> 31) & 1
    if shift_name == "rrx" and not register_amount:
        carry = int(bool(prior_nzcv & 0b0010))
        return (carry << 31) | (value >> 1), value & 1
    return None


def _f32_threshold_candidate_bits(bits: int) -> tuple[int, ...]:
    """Return the exact F32 value and its finite ordering neighbors."""

    bits &= 0xFFFF_FFFF
    exponent = bits & 0x7F80_0000
    fraction = bits & 0x007F_FFFF
    if exponent == 0x7F80_0000 and fraction:
        return (bits,)
    if bits in {0x0000_0000, 0x8000_0000}:
        return (0x8000_0001, bits, 0x0000_0001)
    if bits == 0x7F80_0000:
        return (0x7F7F_FFFF, bits)
    if bits == 0xFF80_0000:
        return (bits, 0xFF7F_FFFF)
    return (
        (bits + 1) & 0xFFFF_FFFF,
        bits,
        (bits - 1) & 0xFFFF_FFFF,
    ) if bits & 0x8000_0000 else (
        bits - 1,
        bits,
        bits + 1,
    )


def _solve_f32_path_input(
    *,
    effects: tuple[dict[str, Any], ...],
    branch_index: int,
    condition: str,
    desired_taken: bool,
    solution_ordinal: int = 0,
    initial_gpr_overrides: Mapping[int, int] | None = None,
    initial_vector_overrides: Mapping[int, int] | None = None,
    initial_memory_overrides: Mapping[int, int] | None = None,
) -> tuple[dict[int, int], dict[int, int], dict[int, int]] | None:
    """Enumerate a small exact F32 entry domain for the whole path prefix."""

    supported_vector_operations = {
        "vldr", "vmov.f32", "vadd.f32", "vsub.f32", "vmul.f32",
        "vdiv.f32", "vmla.f32", "vnmul.f32", "vabs.f32", "vneg.f32",
        "vcvt.f64.f32", "vsqrt.f64", "vcvt.f32.f64",
        "vcmp.f32", "vcmpe.f32",
    }
    for effect in effects[:branch_index + 1]:
        mnemonic = str(effect.get("mnemonic", "")).lower()
        predicate = _predicated_effect_condition(mnemonic)
        operation = _unpredicated_mnemonic(mnemonic, predicate)
        if operation in supported_vector_operations:
            continue
        if any(
            _f32_effect_writes_lane(effect, lane)
            for lane in range(64)
        ):
            # The bounded interpreter must never carry a stale scalar lane
            # through an unmodelled conversion, packed operation, or aliasing
            # D/Q write.  Let the exact backward solver handle its supported
            # producer graph; otherwise fail closed.
            return None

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
            read_lanes = (
                (lane,)
                if lane is not None
                else tuple(
                    range(d_register * 2, d_register * 2 + 2)
                )
                if (d_register := _arm_d_register_index(str(name))) is not None
                else ()
            )
            for read_lane in read_lanes:
                if (
                    read_lane not in written_lanes
                    and read_lane not in entry_lanes
                ):
                    entry_lanes.append(read_lane)
        mnemonic = str(effect.get("mnemonic", "")).lower()
        destination = _arm_s_register_index(_operand_register(operands, 0) or "")
        if mnemonic == "vldr" and destination is not None:
            immutable_literal = effect.get("directed_immutable_literal_value")
            address = operands[1] if len(operands) > 1 else None
            if (
                not isinstance(immutable_literal, int)
                and isinstance(address, Mapping)
                and address.get("type") == "memory"
                and str(address.get("base", "")).lower() == "pc"
            ):
                immutable_literal = _immutable_elf_load_value(
                    writer=effect, address=address, width=4
                )
            if isinstance(immutable_literal, int):
                for encoded in _f32_threshold_candidate_bits(immutable_literal):
                    if encoded not in candidate_bits:
                        candidate_bits.append(encoded)
            elif (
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
        for lane in range(64):
            if _f32_effect_writes_lane(effect, lane):
                written_lanes.add(lane)
    variables = [*(('lane', lane) for lane in entry_lanes), *(('load', index) for index in dynamic_loads)]
    if len(variables) > 7:
        return None
    solution_cache = (
        effects.f32_path_solution_cache
        if isinstance(effects, _DirectedEffects)
        else None
    )
    cache_key = (
        branch_index,
        condition,
        desired_taken,
        tuple(sorted((initial_gpr_overrides or {}).items())),
        tuple(sorted((initial_vector_overrides or {}).items())),
        tuple(sorted((initial_memory_overrides or {}).items())),
    )
    state = solution_cache.get(cache_key) if solution_cache is not None else None
    if state is None:
        state = {
            "solutions": [],
            "seen": set(),
            "next_case": 0,
            "exhausted": False,
        }
        if solution_cache is not None:
            solution_cache[cache_key] = state
    solutions = state["solutions"]
    if solution_ordinal < len(solutions):
        gpr_items, vector_items, memory_items = solutions[solution_ordinal]
        return dict(gpr_items), dict(vector_items), dict(memory_items)
    if state["exhausted"]:
        return None
    seen_solutions: set[
        tuple[
            tuple[tuple[int, int], ...],
            tuple[tuple[int, int], ...],
            tuple[tuple[int, int], ...],
        ]
    ] = state["seen"]
    candidate_count = len(candidate_bits)
    divisors = tuple(
        candidate_count ** power
        for power in range(len(variables) - 1, -1, -1)
    )
    case_count = candidate_count ** len(variables)
    for case_ordinal in range(state["next_case"], case_count):
        values = tuple(
            candidate_bits[(case_ordinal // divisor) % candidate_count]
            for divisor in divisors
        )
        assignment = dict(zip(variables, values, strict=True))
        if any(
            ("lane", lane) in assignment
            and assignment[("lane", lane)] != int(value) & 0xFFFF_FFFF
            for lane, value in (initial_vector_overrides or {}).items()
        ):
            continue
        lanes = {
            int(key): int(value)
            for (kind, key), value in assignment.items()
            if kind == "lane"
        }
        gprs: dict[int, int | None] = {}
        fp_nzcv: int | None = None
        guest_nzcv: int | None = None
        valid = True

        def d_register_bits(register: int | None) -> int | None:
            if register is None:
                return None
            low = lanes.get(register * 2)
            high = lanes.get(register * 2 + 1)
            return (
                low | (high << 32)
                if low is not None and high is not None
                else None
            )

        def write_d_register(register: int | None, bits: int | None) -> None:
            if register is None:
                return
            lanes[register * 2] = (
                bits & 0xFFFF_FFFF if bits is not None else None
            )
            lanes[register * 2 + 1] = (
                (bits >> 32) & 0xFFFF_FFFF if bits is not None else None
            )

        for index, effect in enumerate(effects[:branch_index + 1]):
            mnemonic = str(effect.get("mnemonic", "")).lower()
            predicated_condition = _predicated_effect_condition(mnemonic)
            direct_condition = _arm_branch_condition(mnemonic)
            decision_condition = direct_condition or predicated_condition
            if decision_condition is not None:
                if guest_nzcv is None:
                    valid = False
                    break
                holds = _condition_holds(decision_condition, guest_nzcv)
                if index == branch_index and holds != desired_taken:
                    valid = False
                    break
                if index != branch_index and direct_condition is not None and holds:
                    # A taken earlier branch leaves the linear path prefix.
                    valid = False
                    break
                if predicated_condition is not None and not holds:
                    continue
            operation = _unpredicated_mnemonic(mnemonic, predicated_condition)
            operands = tuple(effect.get("operands") or ())
            destination = _arm_s_register_index(_operand_register(operands, 0) or "")
            gpr_destination = _arm_gpr_index(
                _operand_register(operands, 0) or ""
            )
            if operation == "mov" and gpr_destination is not None:
                immediate = _operand_immediate(operands, 1)
                source = _arm_gpr_index(
                    _operand_register(operands, 1) or ""
                )
                gprs[gpr_destination] = (
                    immediate & 0xFFFF_FFFF
                    if immediate is not None
                    else gprs.get(source) if source is not None else None
                )
            elif operation == "orrs" and gpr_destination is not None:
                left = _arm_gpr_index(
                    _operand_register(operands, 1) or ""
                )
                right = _arm_gpr_index(
                    _operand_register(operands, 2) or ""
                )
                left_value = gprs.get(left) if left is not None else None
                right_value = gprs.get(right) if right is not None else None
                if left_value is None or right_value is None:
                    valid = False
                    break
                result = (left_value | right_value) & 0xFFFF_FFFF
                gprs[gpr_destination] = result
                preserved_cv = 0 if guest_nzcv is None else guest_nzcv & 0b0011
                guest_nzcv = (
                    (0b1000 if result & 0x8000_0000 else 0)
                    | (0b0100 if result == 0 else 0)
                    | preserved_cv
                )
            elif operation == "vldr" and destination is not None:
                immutable_literal = effect.get("directed_immutable_literal_value")
                address = operands[1] if len(operands) > 1 else None
                if (
                    not isinstance(immutable_literal, int)
                    and isinstance(address, Mapping)
                    and address.get("type") == "memory"
                    and str(address.get("base", "")).lower() == "pc"
                ):
                    immutable_literal = _immutable_elf_load_value(
                        writer=effect, address=address, width=4
                    )
                lanes[destination] = (
                    immutable_literal & 0xFFFF_FFFF
                    if isinstance(immutable_literal, int)
                    else assignment.get(("load", index))
                )
            elif operation == "vmov.f32" and destination is not None:
                immediate = _operand_floating_point(operands, 1)
                source = _arm_s_register_index(_operand_register(operands, 1) or "")
                lanes[destination] = (
                    _f32_bits(immediate)
                    if immediate is not None
                    else lanes.get(source) if source is not None else None
                )
            elif operation in {
                "vadd.f32", "vsub.f32", "vmul.f32", "vdiv.f32"
            } and destination is not None:
                left = _arm_s_register_index(_operand_register(operands, 1) or "")
                right = _arm_s_register_index(_operand_register(operands, 2) or "")
                left_value = lanes.get(left) if left is not None else None
                right_value = lanes.get(right) if right is not None else None
                lanes[destination] = (
                    _f32_arithmetic_bits(operation, left_value, right_value)
                    if left_value is not None and right_value is not None
                    else None
                )
            elif operation == "vmla.f32" and destination is not None:
                left = _arm_s_register_index(
                    _operand_register(operands, 1) or ""
                )
                right = _arm_s_register_index(
                    _operand_register(operands, 2) or ""
                )
                accumulator = lanes.get(destination)
                left_value = lanes.get(left) if left is not None else None
                right_value = lanes.get(right) if right is not None else None
                product_bits = (
                    _f32_arithmetic_bits(
                        "vmul.f32", left_value, right_value
                    )
                    if left_value is not None and right_value is not None
                    else None
                )
                lanes[destination] = (
                    _f32_arithmetic_bits(
                        "vadd.f32", accumulator, product_bits
                    )
                    if accumulator is not None and product_bits is not None
                    else None
                )
            elif operation == "vcvt.f64.f32":
                destination_d = _arm_d_register_index(
                    _operand_register(operands, 0) or ""
                )
                source = _arm_s_register_index(
                    _operand_register(operands, 1) or ""
                )
                source_bits = lanes.get(source) if source is not None else None
                source_value = (
                    _f32_value(source_bits)
                    if source_bits is not None
                    else None
                )
                converted = (
                    int.from_bytes(struct.pack("<d", source_value), "little")
                    if source_value is not None and math.isfinite(source_value)
                    else None
                )
                write_d_register(destination_d, converted)
            elif operation == "vsqrt.f64":
                destination_d = _arm_d_register_index(
                    _operand_register(operands, 0) or ""
                )
                source_d = _arm_d_register_index(
                    _operand_register(operands, 1) or ""
                )
                source_bits = d_register_bits(source_d)
                source_value = (
                    struct.unpack("<d", source_bits.to_bytes(8, "little"))[0]
                    if source_bits is not None
                    else None
                )
                result = (
                    math.sqrt(source_value)
                    if source_value is not None
                    and math.isfinite(source_value)
                    and source_value >= 0.0
                    else None
                )
                result_bits = (
                    int.from_bytes(struct.pack("<d", result), "little")
                    if result is not None and math.isfinite(result)
                    else None
                )
                write_d_register(destination_d, result_bits)
            elif operation == "vcvt.f32.f64" and destination is not None:
                source_d = _arm_d_register_index(
                    _operand_register(operands, 1) or ""
                )
                source_bits = d_register_bits(source_d)
                source_value = (
                    struct.unpack("<d", source_bits.to_bytes(8, "little"))[0]
                    if source_bits is not None
                    else None
                )
                lanes[destination] = (
                    _f32_bits(source_value)
                    if source_value is not None and math.isfinite(source_value)
                    else None
                )
            elif operation == "vnmul.f32" and destination is not None:
                left = _arm_s_register_index(_operand_register(operands, 1) or "")
                right = _arm_s_register_index(_operand_register(operands, 2) or "")
                product_bits = (
                    _f32_arithmetic_bits("vmul.f32", lanes[left], lanes[right])
                    if left is not None and right is not None
                    and lanes.get(left) is not None and lanes.get(right) is not None
                    else None
                )
                lanes[destination] = (
                    product_bits ^ 0x8000_0000
                    if product_bits is not None
                    else None
                )
            elif operation in {"vabs.f32", "vneg.f32"} and destination is not None:
                source = _arm_s_register_index(_operand_register(operands, 1) or "")
                source_value = lanes.get(source) if source is not None else None
                lanes[destination] = (
                    source_value & 0x7FFF_FFFF
                    if source_value is not None and operation == "vabs.f32"
                    else source_value ^ 0x8000_0000
                    if source_value is not None
                    else None
                )
            elif operation in {"vcmp.f32", "vcmpe.f32"}:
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
        if not valid:
            continue
        vector_overrides = dict(initial_vector_overrides or {})
        vector_overrides.update({
            lane: assignment[("lane", lane)] for lane in entry_lanes
        })
        gpr_overrides = dict(initial_gpr_overrides or {})
        memory_overrides = dict(initial_memory_overrides or {})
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
            solution_key = (
                tuple(sorted(gpr_overrides.items())),
                tuple(sorted(vector_overrides.items())),
                tuple(sorted(memory_overrides.items())),
            )
            if solution_key in seen_solutions:
                continue
            seen_solutions.add(solution_key)
            frozen_solution = solution_key
            solutions.append(frozen_solution)
            state["next_case"] = case_ordinal + 1
            if solution_ordinal < len(solutions):
                gpr_items, vector_items, memory_items = solutions[solution_ordinal]
                return dict(gpr_items), dict(vector_items), dict(memory_items)
    state["next_case"] = case_count
    state["exhausted"] = True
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


def _solve_f64_compare_input(
    *,
    effects: tuple[dict[str, Any], ...],
    compare_index: int,
    condition: str,
    desired_taken: bool,
    initial_vector_overrides: Mapping[int, int] | None = None,
) -> dict[int, int] | None:
    """Solve F64 compares through exact moves/sign operations or D live-ins.

    Recipe vectors remain u32 lanes: each D register owns two consecutive
    lanes, including D16-D31. Loads, arithmetic, predication and partial S/Q
    definitions are deliberately unsupported producers here.
    """
    from .mproj_fp_semantics import validate_mproj_fp_source_shapes
    from .mproj_bridge import MprojCacheError

    effect = effects[compare_index]
    if str(effect.get("mnemonic", "")).lower() not in {"vcmp.f64", "vcmpe.f64"}:
        return None
    try:
        validate_mproj_fp_source_shapes((effect,))
    except MprojCacheError:
        return None
    entries: set[int] = set()

    def expression(operand: Mapping[str, Any], before: int) -> tuple | None:
        if not isinstance(operand, Mapping) or operand.get("vector_index", -1) not in {None, -1}:
            return None
        if operand.get("type") in {"immediate", "floating_point"}:
            try:
                return ("constant", int.from_bytes(struct.pack("<d", float(operand["value"])), "little"))
            except (KeyError, TypeError, ValueError, OverflowError, struct.error):
                return None
        name = str(operand.get("name", "")).lower()
        if operand.get("type") != "register" or not (
            name.startswith("d") and name[1:].isdigit() and 0 <= int(name[1:]) < 32
        ):
            return None
        index = int(name[1:])
        writer_index = max(
            (
                candidate
                for lane in (index * 2, index * 2 + 1)
                for candidate in (
                    _last_f32_lane_writer_index(effects, before, lane),
                )
                if candidate is not None
            ),
            default=None,
        )
        if writer_index is None:
            entries.add(index)
            return ("entry", index)
        writer = effects[writer_index]
        operands = tuple(writer.get("operands") or ())
        operation = str(writer.get("mnemonic", "")).lower()
        if (operation not in {"vmov.f64", "vabs.f64", "vneg.f64"}
                or len(operands) != 2 or _operand_register(operands, 0) != name):
            return None
        try:
            validate_mproj_fp_source_shapes((writer,))
        except MprojCacheError:
            return None
        child = expression(operands[1], writer_index)
        return (operation, child) if child is not None else None

    trees = tuple(expression(operand, compare_index) for operand in effect["operands"])
    if any(tree is None for tree in trees):
        return None

    def evaluate(tree: tuple, values: Mapping[int, int]) -> int:
        operation, argument = tree
        if operation == "constant":
            return argument
        if operation == "entry":
            return values[argument]
        value = evaluate(argument, values)
        if operation == "vabs.f64":
            return value & 0x7FFF_FFFF_FFFF_FFFF
        if operation == "vneg.f64":
            return value ^ 0x8000_0000_0000_0000
        return value

    indexes = sorted(entries)
    candidates = (0, 0x3FF0_0000_0000_0000, 0xBFF0_0000_0000_0000,
                  0x7FF8_0000_0000_0001)
    for values in product(candidates, repeat=len(indexes)):
        assignment = dict(zip(indexes, values, strict=True))
        overrides = dict(initial_vector_overrides or {})
        for index, bits in assignment.items():
            for half in range(2):
                lane = index * 2 + half
                # Keep existing constraints, including either half of a D.
                overrides.setdefault(lane, (bits >> (half * 32)) & 0xFFFF_FFFF)
            assignment[index] = overrides[index * 2] | (overrides[index * 2 + 1] << 32)
        bits = tuple(evaluate(tree, assignment) for tree in trees)
        # Entry constraints may create denormals even though the candidate
        # domain does not. Their comparison depends on FPSCR.FZ, which this
        # solver does not bind. Refuse such a recipe rather than guessing FZ.
        if any(value & 0x7FF0_0000_0000_0000 == 0
               and value & 0x000F_FFFF_FFFF_FFFF for value in bits):
            continue
        left, right = (struct.unpack("<d", value.to_bytes(8, "little"))[0]
                       for value in bits)
        nzcv = (0x3 if math.isnan(left) or math.isnan(right) else
                0x6 if left == right else 0x8 if left < right else 0x2)
        if _condition_holds(condition, nzcv) == desired_taken:
            return overrides
    return None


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
    for lane in lanes:
        encoded = _constant_f32_lane_bits(
            effects, compare_index, lane, set()
        )
        if encoded is None:
            continue
        for candidate in _f32_threshold_candidate_bits(encoded):
            if all(bits != candidate for bits, _ in candidates):
                numeric = _f32_value(candidate)
                candidates.append(
                    (candidate, None if math.isnan(numeric) else numeric)
                )
    for prior in effects[:compare_index]:
        mnemonic = str(prior.get("mnemonic", "")).lower()
        immutable_literal = prior.get("directed_immutable_literal_value")
        if mnemonic == "vldr" and isinstance(immutable_literal, int):
            encoded = immutable_literal & 0xFFFF_FFFF
        elif mnemonic == "vmov.f32":
            immediate = _operand_floating_point(
                tuple(prior.get("operands") or ()), 1
            )
            encoded = _f32_bits(immediate) if immediate is not None else None
        else:
            encoded = None
        if encoded is not None:
            for candidate in _f32_threshold_candidate_bits(encoded):
                if all(bits != candidate for bits, _ in candidates):
                    numeric = _f32_value(candidate)
                    candidates.append((candidate, None if math.isnan(numeric) else numeric))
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
    """Memoize exact F32 producer reconstruction within one unit solve."""

    cache = (
        effects.f32_assignment_cache
        if isinstance(effects, _DirectedEffects)
        else None
    )
    key = (
        before,
        lane,
        value & 0xFFFF_FFFF,
        tuple(sorted(gpr_overrides.items())),
        tuple(sorted(vector_overrides.items())),
        tuple(sorted(memory_overrides.items())),
        tuple(sorted(seen)),
    )
    if cache is not None and key in cache:
        cached = cache[key]
        if cached is None:
            return False
        cached_gpr, cached_vector, cached_memory = cached
        gpr_overrides.clear()
        gpr_overrides.update(cached_gpr)
        vector_overrides.clear()
        vector_overrides.update(cached_vector)
        memory_overrides.clear()
        memory_overrides.update(cached_memory)
        return True
    result = _assign_f32_lane_value_uncached(
        effects=effects,
        before=before,
        lane=lane,
        value=value,
        gpr_overrides=gpr_overrides,
        vector_overrides=vector_overrides,
        memory_overrides=memory_overrides,
        seen=seen,
    )
    if cache is not None:
        cache[key] = (
            (
                tuple(sorted(gpr_overrides.items())),
                tuple(sorted(vector_overrides.items())),
                tuple(sorted(memory_overrides.items())),
            )
            if result
            else None
        )
    return result


def _assign_f32_lane_value_uncached(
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
    writer_index = _last_f32_lane_writer_index(effects, before, lane)
    if writer_index is None:
        prior = vector_overrides.setdefault(lane, value & 0xFFFF_FFFF)
        return prior == (value & 0xFFFF_FFFF)
    writer = effects[writer_index]
    operands = tuple(writer.get("operands") or ())
    mnemonic = str(writer.get("mnemonic", "")).lower()
    predicate = _predicated_effect_condition(mnemonic)
    operation = _unpredicated_mnemonic(mnemonic, predicate)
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
    if predicate is not None and operation == "vmov.f32":
        # The cumulative reachability prefix binds prior predicated data
        # effects to their suppressed outcome.  Back-solve the preserved
        # destination lane through its preceding writer/live-in state.
        return _assign_f32_lane_value(
            effects=effects,
            before=writer_index,
            lane=lane,
            value=value,
            gpr_overrides=gpr_overrides,
            vector_overrides=vector_overrides,
            memory_overrides=memory_overrides,
            seen=next_seen,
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
    if mnemonic == "vmov":
        source = _operand_register(operands, 1)
        source_index = _arm_gpr_index(source or "")
        if (
            source_index is None
            or {str(item).lower() for item in writer.get("register_reads", ())}
            != {str(source).lower()}
            or {str(item).lower() for item in writer.get("register_writes", ())}
            != {register}
        ):
            return False
        candidate_gpr = dict(gpr_overrides)
        candidate_memory = dict(memory_overrides)
        if not _assign_register_value(
            effects,
            writer_index,
            str(source),
            value,
            candidate_gpr,
            set(),
            candidate_memory,
        ):
            return False
        gpr_overrides.clear()
        gpr_overrides.update(candidate_gpr)
        memory_overrides.clear()
        memory_overrides.update(candidate_memory)
        return True
    if mnemonic in {"vcvt.f32.s32", "vcvt.f32.u32"}:
        source = _operand_register(operands, 1)
        source_lane = _arm_s_register_index(source or "")
        if (
            source_lane is None
            or {str(item).lower() for item in writer.get("register_reads", ())}
            != {str(source).lower()}
            or {str(item).lower() for item in writer.get("register_writes", ())}
            != {register}
        ):
            return False
        target_bits = value & 0xFFFF_FFFF
        numeric = _f32_value(target_bits)
        if not math.isfinite(numeric) or numeric != math.trunc(numeric):
            return False
        integer = int(numeric)
        lower, upper = (
            (-0x8000_0000, 0x7FFF_FFFF)
            if mnemonic == "vcvt.f32.s32"
            else (0, 0xFFFF_FFFF)
        )
        if not lower <= integer <= upper or _f32_bits(float(integer)) != target_bits:
            return False
        candidate_gpr = dict(gpr_overrides)
        candidate_vector = dict(vector_overrides)
        candidate_memory = dict(memory_overrides)
        if not _assign_f32_lane_value(
            effects=effects,
            before=writer_index,
            lane=source_lane,
            value=integer & 0xFFFF_FFFF,
            gpr_overrides=candidate_gpr,
            vector_overrides=candidate_vector,
            memory_overrides=candidate_memory,
            seen=next_seen,
        ):
            return False
        gpr_overrides.clear()
        gpr_overrides.update(candidate_gpr)
        vector_overrides.clear()
        vector_overrides.update(candidate_vector)
        memory_overrides.clear()
        memory_overrides.update(candidate_memory)
        return True
    if mnemonic in {"vcvt.u32.f32", "vcvt.s32.f32"}:
        source_lane = _arm_s_register_index(_operand_register(operands, 1) or "")
        if source_lane is None:
            return False
        integer = value & 0xFFFF_FFFF
        if mnemonic == "vcvt.s32.f32" and integer & 0x8000_0000:
            integer -= 0x1_0000_0000
        encoded = _f32_bits(float(integer))
        if encoded is None:
            return False
        numeric = _f32_value(encoded)
        converted = math.trunc(numeric)
        if mnemonic == "vcvt.u32.f32":
            if not 0 <= converted <= 0xFFFF_FFFF or converted != value:
                return False
        elif converted & 0xFFFF_FFFF != value & 0xFFFF_FFFF:
            return False
        return _assign_f32_lane_value(
            effects=effects,
            before=writer_index,
            lane=source_lane,
            value=encoded,
            gpr_overrides=gpr_overrides,
            vector_overrides=vector_overrides,
            memory_overrides=memory_overrides,
            seen=next_seen,
        )
    if mnemonic in {"vcvt.u32.f64", "vcvt.s32.f64"}:
        source_name = (_operand_register(operands, 1) or "").lower()
        if not (
            source_name.startswith("d")
            and source_name[1:].isdigit()
            and 0 <= int(source_name[1:]) < 32
        ):
            return False
        integer = value & 0xFFFF_FFFF
        if mnemonic == "vcvt.s32.f64" and integer & 0x8000_0000:
            integer -= 0x1_0000_0000
        return _assign_f64_register_value(
            effects=effects,
            before=writer_index,
            register_index=int(source_name[1:]),
            value=int.from_bytes(struct.pack("<d", float(integer)), "little"),
            gpr_overrides=gpr_overrides,
            vector_overrides=vector_overrides,
            memory_overrides=memory_overrides,
            seen=set(),
        )
    if mnemonic in {"vabs.f32", "vneg.f32"}:
        source_lane = _arm_s_register_index(_operand_register(operands, 1) or "")
        if source_lane is None:
            return False
        candidates = (
            (value & 0x7FFF_FFFF, (value & 0x7FFF_FFFF) | 0x8000_0000)
            if mnemonic == "vabs.f32"
            else ((value ^ 0x8000_0000) & 0xFFFF_FFFF,)
        )
        return any(
            _assign_f32_lane_value(
                effects=effects, before=writer_index, lane=source_lane,
                value=candidate, gpr_overrides=gpr_overrides,
                vector_overrides=vector_overrides,
                memory_overrides=memory_overrides, seen=next_seen,
            )
            for candidate in candidates
        )
    arithmetic = (
        "vmul.f32" if mnemonic == "vnmul.f32" else mnemonic
    )
    if arithmetic not in {"vadd.f32", "vsub.f32", "vmul.f32", "vdiv.f32"}:
        return False
    left_lane = _arm_s_register_index(_operand_register(operands, 1) or "")
    right_lane = _arm_s_register_index(_operand_register(operands, 2) or "")
    if left_lane is None or right_lane is None:
        return False
    target = (
        (value ^ 0x8000_0000) & 0xFFFF_FFFF
        if mnemonic == "vnmul.f32"
        else value & 0xFFFF_FFFF
    )
    candidates = [0x0000_0000, 0x3F80_0000, 0xBF80_0000, target]
    left_constant = _constant_f32_lane_bits(
        effects, writer_index, left_lane, set()
    )
    right_constant = _constant_f32_lane_bits(
        effects, writer_index, right_lane, set()
    )
    for constant in (left_constant, right_constant):
        if constant is not None and constant not in candidates:
            candidates.append(constant)
    target_numeric = _f32_value(target)
    if arithmetic == "vmul.f32" and target_numeric == 0.0:
        single_constraints = []
        if right_constant is not None and math.isfinite(_f32_value(right_constant)):
            single_constraints.append(left_lane)
        if left_constant is not None and math.isfinite(_f32_value(left_constant)):
            single_constraints.append(right_lane)
        for constrained_lane in single_constraints:
            candidate_gpr = dict(gpr_overrides)
            candidate_vector = dict(vector_overrides)
            candidate_memory = dict(memory_overrides)
            if _assign_f32_lane_value(
                effects=effects, before=writer_index, lane=constrained_lane,
                value=0, gpr_overrides=candidate_gpr,
                vector_overrides=candidate_vector,
                memory_overrides=candidate_memory, seen=next_seen,
            ):
                gpr_overrides.clear()
                gpr_overrides.update(candidate_gpr)
                vector_overrides.clear()
                vector_overrides.update(candidate_vector)
                memory_overrides.clear()
                memory_overrides.update(candidate_memory)
                return True
    if math.isfinite(target_numeric):
        fixed_solutions: list[float] = []
        if right_constant is not None:
            right_numeric = _f32_value(right_constant)
            if math.isfinite(right_numeric):
                if arithmetic == "vadd.f32":
                    fixed_solutions.append(target_numeric - right_numeric)
                elif arithmetic == "vsub.f32":
                    fixed_solutions.append(target_numeric + right_numeric)
                elif arithmetic == "vmul.f32" and right_numeric != 0.0:
                    fixed_solutions.append(target_numeric / right_numeric)
                elif arithmetic == "vdiv.f32":
                    fixed_solutions.append(target_numeric * right_numeric)
        if left_constant is not None:
            left_numeric = _f32_value(left_constant)
            if math.isfinite(left_numeric):
                if arithmetic == "vadd.f32":
                    fixed_solutions.append(target_numeric - left_numeric)
                elif arithmetic == "vsub.f32":
                    fixed_solutions.append(left_numeric - target_numeric)
                elif arithmetic == "vmul.f32" and left_numeric != 0.0:
                    fixed_solutions.append(target_numeric / left_numeric)
                elif arithmetic == "vdiv.f32" and target_numeric != 0.0:
                    fixed_solutions.append(left_numeric / target_numeric)
        for numeric in fixed_solutions:
            encoded = _f32_bits(numeric)
            if encoded is not None and encoded not in candidates:
                candidates.append(encoded)
    pairs = list(product(candidates, repeat=2))
    for left, right in pairs:
        if _f32_arithmetic_bits(arithmetic, left, right) != target:
            continue
        orders = (
            (((left_lane, left), (right_lane, right)),
             ((right_lane, right), (left_lane, left)))
            if left_lane != right_lane
            else (((left_lane, left),),)
        )
        for order in orders:
            candidate_gpr = dict(gpr_overrides)
            candidate_vector = dict(vector_overrides)
            candidate_memory = dict(memory_overrides)
            if not all(
                _assign_f32_lane_value(
                    effects=effects,
                    before=writer_index,
                    lane=source_lane,
                    value=source_value,
                    gpr_overrides=candidate_gpr,
                    vector_overrides=candidate_vector,
                    memory_overrides=candidate_memory,
                    seen=next_seen,
                )
                for source_lane, source_value in order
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


def _constant_f32_lane_bits(
    effects: tuple[dict[str, Any], ...],
    before: int,
    lane: int,
    seen: set[tuple[int, int]],
) -> int | None:
    """Return a locally proved constant scalar lane without guessing state."""

    marker = (before, lane)
    if marker in seen:
        return None
    writer_index = _last_f32_lane_writer_index(effects, before, lane)
    if writer_index is None:
        return None
    writer = effects[writer_index]
    mnemonic = str(writer.get("mnemonic", "")).lower()
    if _predicated_effect_condition(mnemonic) is not None:
        return None
    operands = tuple(writer.get("operands") or ())
    if mnemonic == "vldr":
        value = writer.get("directed_immutable_literal_value")
        if isinstance(value, int):
            return int(value) & 0xFFFF_FFFF
        address = operands[1] if len(operands) > 1 else None
        if isinstance(address, Mapping) and address.get("type") == "memory":
            immutable = _immutable_elf_load_value(
                writer=writer, address=address, width=4
            )
            return (
                immutable & 0xFFFF_FFFF
                if immutable is not None
                else None
            )
        return None
    if mnemonic == "vmov.f32":
        immediate = _operand_floating_point(operands, 1)
        if immediate is not None:
            return _f32_bits(immediate)
        source = _arm_s_register_index(_operand_register(operands, 1) or "")
        return (
            _constant_f32_lane_bits(
                effects, writer_index, source, seen | {marker}
            )
            if source is not None
            else None
        )
    if mnemonic in {"vabs.f32", "vneg.f32"}:
        source = _arm_s_register_index(_operand_register(operands, 1) or "")
        value = (
            _constant_f32_lane_bits(
                effects, writer_index, source, seen | {marker}
            )
            if source is not None
            else None
        )
        if value is None:
            return None
        return (
            value & 0x7FFF_FFFF
            if mnemonic == "vabs.f32"
            else value ^ 0x8000_0000
        )
    return None


def _assign_f64_register_value(
    *,
    effects: tuple[dict[str, Any], ...],
    before: int,
    register_index: int,
    value: int,
    gpr_overrides: dict[int, int],
    vector_overrides: dict[int, int],
    memory_overrides: dict[int, int],
    seen: set[tuple[int, int]],
) -> bool:
    """Back-solve exact D-register addition and F32 conversion producers."""

    marker = (before, register_index)
    if marker in seen:
        return False
    register = f"d{register_index}"
    lanes = (register_index * 2, register_index * 2 + 1)
    writer_index = max(
        (
            candidate
            for lane in lanes
            for candidate in (
                _last_f32_lane_writer_index(effects, before, lane),
            )
            if candidate is not None
        ),
        default=None,
    )
    if writer_index is None:
        candidate = dict(vector_overrides)
        for half, lane in enumerate(lanes):
            part = (value >> (half * 32)) & 0xFFFF_FFFF
            if lane in candidate and candidate[lane] != part:
                return False
            candidate[lane] = part
        vector_overrides.clear()
        vector_overrides.update(candidate)
        return True
    writer = effects[writer_index]
    mnemonic = str(writer.get("mnemonic", "")).lower()
    if _predicated_effect_condition(mnemonic) is not None:
        return False
    operands = tuple(writer.get("operands") or ())
    if (_operand_register(operands, 0) or "").lower() != register:
        return False
    next_seen = seen | {marker}
    if mnemonic == "vcvt.f64.f32":
        source_lane = _arm_s_register_index(_operand_register(operands, 1) or "")
        if source_lane is None:
            return False
        numeric = struct.unpack("<d", value.to_bytes(8, "little"))[0]
        encoded = _f32_bits(numeric)
        if encoded is None:
            return False
        if float(_f32_value(encoded)) != numeric:
            return False
        return _assign_f32_lane_value(
            effects=effects,
            before=writer_index,
            lane=source_lane,
            value=encoded,
            gpr_overrides=gpr_overrides,
            vector_overrides=vector_overrides,
            memory_overrides=memory_overrides,
            seen=set(),
        )
    if mnemonic != "vadd.f64":
        return False
    sources = tuple((_operand_register(operands, index) or "").lower() for index in (1, 2))
    if any(
        not name.startswith("d") or not name[1:].isdigit()
        or not 0 <= int(name[1:]) < 32
        for name in sources
    ):
        return False
    zero = 0
    for left_value, right_value in ((value, zero), (zero, value)):
        candidate_gpr = dict(gpr_overrides)
        candidate_vector = dict(vector_overrides)
        candidate_memory = dict(memory_overrides)
        if not _assign_f64_register_value(
            effects=effects, before=writer_index,
            register_index=int(sources[0][1:]), value=left_value,
            gpr_overrides=candidate_gpr, vector_overrides=candidate_vector,
            memory_overrides=candidate_memory, seen=next_seen,
        ):
            continue
        if not _assign_f64_register_value(
            effects=effects, before=writer_index,
            register_index=int(sources[1][1:]), value=right_value,
            gpr_overrides=candidate_gpr, vector_overrides=candidate_vector,
            memory_overrides=candidate_memory, seen=next_seen,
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

    immutable_literal = writer.get("directed_immutable_literal_value")
    if isinstance(immutable_literal, int):
        return (immutable_literal & 0xFFFF_FFFF) == (value & 0xFFFF_FFFF)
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
    if base_name == "pc":
        immutable = _immutable_elf_load_value(
            writer=writer,
            address=address,
            width=4,
        )
        return (
            immutable is not None
            and immutable & 0xFFFF_FFFF == value & 0xFFFF_FFFF
        )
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
    if base_index is None:
        return False
    exact_base = _constrained_register_value(
        effects, writer_index, base_name, gpr_overrides, memory_overrides
    )
    exact_address = (
        (exact_base + displacement) & 0xFFFF_FFFF
        if exact_base is not None
        else None
    )
    if exact_address is not None:
        immutable = next(
            (
                data[exact_address - int(start):exact_address - int(start) + 4]
                for start, data in (writer.get("directed_immutable_elf_regions") or ())
                if int(start) <= exact_address
                and exact_address + 4 <= int(start) + len(data)
            ),
            None,
        )
        if immutable is not None:
            return int.from_bytes(immutable, "little") == (value & 0xFFFF_FFFF)
        if any(
            int(start) <= exact_address
            and exact_address + 4 <= int(end)
            for start, end in (writer.get("directed_writable_elf_ranges") or ())
        ):
            tagged = _DIRECTED_ELF_MEMORY_TAG + exact_address
            prior = memory_overrides.setdefault(tagged, value & 0xFFFF_FFFF)
            return prior == (value & 0xFFFF_FFFF)
    existing_base = gpr_overrides.get(base_index)
    base_candidates = (
        (int(existing_base) & 0xFFFF_FFFF,)
        if existing_base is not None
        else tuple(dict.fromkeys(
            ([exact_base] if exact_base is not None else [])
            + [
                _DIRECTED_GUEST_DATA_BASE
                + _DIRECTED_VLDR_BASE_OFFSET
                + ((writer_index + slot) % 16) * 0x400
                for slot in range(16)
            ]
            + [
                _DIRECTED_GUEST_DATA_BASE
                + _DIRECTED_VLDR_BASE_OFFSET
                + sign * delta
                for delta in range(4, 0x404, 4)
                for sign in (1, -1)
            ]
        ))
    )
    for base_value in base_candidates:
        if not _directed_vldr_base_is_bounded(
            effects, base_index, base_value=base_value, before=writer_index
        ):
            continue
        offset = base_value - _DIRECTED_GUEST_DATA_BASE + displacement
        if offset < 0 or offset + 4 > _DIRECTED_GUEST_DATA_SIZE or offset % 4:
            continue
        prior = memory_overrides.get(offset)
        if prior is not None and prior != (value & 0xFFFF_FFFF):
            continue
        candidate_gpr = dict(gpr_overrides)
        candidate_memory = dict(memory_overrides)
        if not _assign_register_value(
            effects,
            writer_index,
            base_name,
            base_value,
            candidate_gpr,
            set(),
            candidate_memory,
        ):
            continue
        prior = candidate_memory.get(offset)
        if prior is not None and prior != (value & 0xFFFF_FFFF):
            continue
        candidate_memory[offset] = value & 0xFFFF_FFFF
        gpr_overrides.clear()
        gpr_overrides.update(candidate_gpr)
        memory_overrides.clear()
        memory_overrides.update(candidate_memory)
        return True
    return False


def _directed_vldr_base_is_bounded(
    effects: tuple[dict[str, Any], ...], base_index: int, *,
    base_value: int | None = None,
    before: int | None = None,
) -> bool:
    """Ensure every use of a retargeted memory base stays in guest data."""

    register = f"r{base_index}"
    target = len(effects) if before is None else before
    prior_writer = next(
        (
            index
            for index in range(target - 1, -1, -1)
            if _effect_writes_register(effects[index], register)
        ),
        None,
    )
    next_writer = next(
        (
            index
            for index in range(target + 1, len(effects))
            if _effect_writes_register(effects[index], register)
        ),
        len(effects),
    )
    for effect in effects[(prior_writer + 1 if prior_writer is not None else 0):next_writer]:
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
            base_offset = (
                _DIRECTED_VLDR_BASE_OFFSET
                if base_value is None
                else base_value - _DIRECTED_GUEST_DATA_BASE
            )
            offset = base_offset + int(operand.get("displacement", 0))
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


def _arm_d_register_index(name: str) -> int | None:
    normalized = name.lower()
    if normalized.startswith("d") and normalized[1:].isdigit():
        value = int(normalized[1:])
        return value if 0 <= value < 32 else None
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
    if operation == "vadd.f32":
        result = left_value + right_value
    elif operation == "vsub.f32":
        result = left_value - right_value
    elif operation == "vmul.f32":
        result = left_value * right_value
    elif operation == "vdiv.f32":
        if right_value == 0.0:
            return None
        result = left_value / right_value
    else:
        return None
    return _f32_bits(result) if math.isfinite(result) else None


def _f32_register_key(name: str) -> tuple[str, int] | None:
    """Return the supported scalar-F32/GPR register namespace key."""

    normalized = name.lower()
    lane = _arm_s_register_index(normalized)
    if lane is not None:
        return "s", lane
    index = _arm_gpr_index(normalized)
    if index is not None:
        return "gpr", index
    return None


def _f32_effect_writes_lane(effect: Mapping[str, Any], lane: int) -> bool:
    """Recognize exact and overlapping ARM vector-register lane clobbers."""

    for item in effect.get("register_writes", ()):
        name = str(item).lower()
        if name == f"s{lane}":
            return True
        if name.startswith("d") and name[1:].isdigit():
            if int(name[1:]) == lane // 2:
                return True
        if name.startswith("q") and name[1:].isdigit():
            if int(name[1:]) == lane // 4:
                return True
    return False


def _last_f32_lane_writer_index(
    effects: tuple[dict[str, Any], ...], before: int, lane: int
) -> int | None:
    if isinstance(effects, _DirectedEffects):
        return effects.last_lane_writer(before, lane)
    return next(
        (
            index
            for index in range(before - 1, -1, -1)
            if _f32_effect_writes_lane(effects[index], lane)
        ),
        None,
    )


def _f32_writer_index(
    effects: tuple[dict[str, Any], ...],
    key: tuple[str, int],
    before: int,
) -> int | None:
    kind, value = key
    if kind == "gpr":
        register = f"r{value}"
        return _last_register_writer_index(effects, before, register)
    return _last_f32_lane_writer_index(effects, before, value)


def _register_is_scalar_f32_integer_result(
    effects: tuple[dict[str, Any], ...], before: int, register: str
) -> bool:
    """Whether a GPR is copied directly from a scalar FP-to-int conversion."""

    writer_index = _last_register_writer_index(effects, before, register)
    if writer_index is None:
        return False
    writer = effects[writer_index]
    operands = tuple(writer.get("operands") or ())
    if (
        str(writer.get("mnemonic", "")).lower() != "vmov"
        or _predicated_effect_condition(str(writer.get("mnemonic", "")).lower())
        is not None
    ):
        return False
    source_lane = _arm_s_register_index(_operand_register(operands, 1) or "")
    if source_lane is None:
        return False
    lane_writer_index = _f32_writer_index(
        effects, ("s", source_lane), writer_index
    )
    return lane_writer_index is not None and str(
        effects[lane_writer_index].get("mnemonic", "")
    ).lower() in {"vcvt.u32.f32", "vcvt.s32.f32"}


def _f32_dependency_entry_keys(
    effects: tuple[dict[str, Any], ...],
    key: tuple[str, int],
    before: int,
    seen: set[tuple[tuple[str, int], int]] | None = None,
) -> frozenset[tuple[str, int]] | None:
    """Collect uninitialized scalar inputs for a closed, supported F32 graph."""

    visiting = set(seen or ())
    marker = (key, before)
    if marker in visiting:
        return None
    visiting.add(marker)
    writer_index = _f32_writer_index(effects, key, before)
    if writer_index is None:
        return frozenset({key})
    writer = effects[writer_index]
    mnemonic = str(writer.get("mnemonic", "")).lower()
    if _predicated_effect_condition(mnemonic) is not None:
        return None
    operands = tuple(writer.get("operands") or ())
    destination = _f32_register_key(_operand_register(operands, 0) or "")
    if destination != key:
        return None

    sources: list[tuple[str, int]] = []
    if key[0] == "gpr":
        if mnemonic != "vmov":
            return None
        source = _f32_register_key(_operand_register(operands, 1) or "")
        if source is None or source[0] != "s":
            return None
        sources.append(source)
    elif mnemonic == "vmov":
        source = _f32_register_key(_operand_register(operands, 1) or "")
        if source is None:
            return None
        sources.append(source)
    elif mnemonic == "vmov.f32":
        immediate = _operand_floating_point(operands, 1)
        if immediate is None:
            source = _f32_register_key(_operand_register(operands, 1) or "")
            if source is None or source[0] != "s":
                return None
            sources.append(source)
        elif _f32_bits(immediate) is None:
            return None
    elif mnemonic in {"vcvt.f32.u32", "vcvt.s32.f32"}:
        source = _f32_register_key(_operand_register(operands, 1) or "")
        if source is None or source[0] != "s":
            return None
        sources.append(source)
    elif mnemonic in {"vadd.f32", "vsub.f32", "vdiv.f32", "vmul.f32"}:
        for operand_index in (1, 2):
            source = _f32_register_key(
                _operand_register(operands, operand_index) or ""
            )
            if source is None or source[0] != "s":
                return None
            sources.append(source)
    else:
        return None

    result: set[tuple[str, int]] = set()
    for source in sources:
        dependency = _f32_dependency_entry_keys(
            effects, source, writer_index, visiting
        )
        if dependency is None:
            return None
        result.update(dependency)
    return frozenset(result)


def _f32_entry_candidate_values(
    *,
    kind: str,
    effects: tuple[dict[str, Any], ...],
    before: int,
    target: int,
) -> tuple[int, ...]:
    """Return a deterministic finite witness domain for one entry register."""

    if kind == "gpr":
        values = {
            0,
            1,
            2,
            3,
            4,
            0x7FFF_FFFF,
            0x8000_0000,
            0xFFFF_FFFF,
            target & 0xFFFF_FFFF,
        }
    else:
        values = {
            0x0000_0000,
            0x8000_0000,
            0x0000_0001,
            0x0000_0002,
            0xFFFF_FFFF,
            0x3F00_0000,  # +0.5
            0xBF00_0000,  # -0.5
            0x3F80_0000,  # +1.0
            0xBF80_0000,  # -1.0
            0x4000_0000,  # +2.0
            0xC000_0000,  # -2.0
            0x4080_0000,  # +4.0
            0xC080_0000,  # -4.0
            target & 0xFFFF_FFFF,
        }
        for effect in effects[:before]:
            if str(effect.get("mnemonic", "")).lower() != "vmov.f32":
                continue
            immediate = _operand_floating_point(
                tuple(effect.get("operands") or ()), 1
            )
            encoded = _f32_bits(immediate) if immediate is not None else None
            if encoded is not None:
                values.add(encoded)
    return tuple(sorted(value & 0xFFFF_FFFF for value in values))


def _f32_evaluate_register(
    *,
    effects: tuple[dict[str, Any], ...],
    key: tuple[str, int],
    before: int,
    assignments: Mapping[tuple[str, int], int],
    memo: dict[tuple[tuple[str, int], int], int | None],
    active: set[tuple[tuple[str, int], int]],
) -> int | None:
    """Evaluate one supported scalar-F32 graph using entry assignments."""

    marker = (key, before)
    if marker in memo:
        return memo[marker]
    if marker in active:
        return None
    if _f32_writer_index(effects, key, before) is None:
        result = assignments.get(key)
        memo[marker] = None if result is None else result & 0xFFFF_FFFF
        return memo[marker]

    writer_index = _f32_writer_index(effects, key, before)
    assert writer_index is not None
    writer = effects[writer_index]
    mnemonic = str(writer.get("mnemonic", "")).lower()
    if _predicated_effect_condition(mnemonic) is not None:
        memo[marker] = None
        return None
    operands = tuple(writer.get("operands") or ())
    if _f32_register_key(_operand_register(operands, 0) or "") != key:
        memo[marker] = None
        return None

    active.add(marker)
    result: int | None = None
    if key[0] == "gpr" and mnemonic == "vmov":
        source = _f32_register_key(_operand_register(operands, 1) or "")
        if source is not None and source[0] == "s":
            result = _f32_evaluate_register(
                effects=effects,
                key=source,
                before=writer_index,
                assignments=assignments,
                memo=memo,
                active=active,
            )
    elif key[0] == "s" and mnemonic == "vmov":
        source = _f32_register_key(_operand_register(operands, 1) or "")
        if source is not None:
            result = _f32_evaluate_register(
                effects=effects,
                key=source,
                before=writer_index,
                assignments=assignments,
                memo=memo,
                active=active,
            )
    elif key[0] == "s" and mnemonic == "vmov.f32":
        immediate = _operand_floating_point(operands, 1)
        if immediate is not None:
            result = _f32_bits(immediate)
        else:
            source = _f32_register_key(_operand_register(operands, 1) or "")
            if source is not None and source[0] == "s":
                result = _f32_evaluate_register(
                    effects=effects,
                    key=source,
                    before=writer_index,
                    assignments=assignments,
                    memo=memo,
                    active=active,
                )
    elif key[0] == "s" and mnemonic == "vcvt.f32.u32":
        source = _f32_register_key(_operand_register(operands, 1) or "")
        if source is not None and source[0] == "s":
            raw = _f32_evaluate_register(
                effects=effects,
                key=source,
                before=writer_index,
                assignments=assignments,
                memo=memo,
                active=active,
            )
            if raw is not None:
                result = _f32_bits(float(raw & 0xFFFF_FFFF))
    elif key[0] == "s" and mnemonic == "vcvt.s32.f32":
        source = _f32_register_key(_operand_register(operands, 1) or "")
        if source is not None and source[0] == "s":
            raw = _f32_evaluate_register(
                effects=effects,
                key=source,
                before=writer_index,
                assignments=assignments,
                memo=memo,
                active=active,
            )
            if raw is not None:
                numeric = _f32_value(raw)
                if math.isfinite(numeric):
                    converted = math.trunc(numeric)
                    if -0x8000_0000 <= converted <= 0x7FFF_FFFF:
                        result = converted & 0xFFFF_FFFF
    elif key[0] == "s" and mnemonic in {
        "vadd.f32", "vsub.f32", "vdiv.f32", "vmul.f32"
    }:
        left = _f32_register_key(_operand_register(operands, 1) or "")
        right = _f32_register_key(_operand_register(operands, 2) or "")
        if left is not None and right is not None:
            left_value = _f32_evaluate_register(
                effects=effects,
                key=left,
                before=writer_index,
                assignments=assignments,
                memo=memo,
                active=active,
            )
            right_value = _f32_evaluate_register(
                effects=effects,
                key=right,
                before=writer_index,
                assignments=assignments,
                memo=memo,
                active=active,
            )
            if left_value is not None and right_value is not None:
                result = _f32_arithmetic_bits(mnemonic, left_value, right_value)
    active.remove(marker)
    memo[marker] = result
    return result


def _assign_f32_integer_path_value(
    *,
    effects: tuple[dict[str, Any], ...],
    writer_index: int,
    writer: Mapping[str, Any],
    operands: tuple[Any, ...],
    destination_register: str,
    value: int,
    gpr_overrides: dict[int, int],
    memory_overrides: dict[int, int],
    input_constraints: _DirectedInputConstraints,
    solution_ordinal: int,
) -> bool:
    """Solve a scalar-F32 producer copied into one integer comparison input."""

    if (
        str(writer.get("mnemonic", "")).lower() != "vmov"
        or _predicated_effect_condition(str(writer.get("mnemonic", "")).lower())
        is not None
    ):
        return False
    destination = _f32_register_key(destination_register)
    source = _f32_register_key(_operand_register(operands, 1) or "")
    if (
        destination is None
        or destination[0] != "gpr"
        or source is None
        or source[0] != "s"
    ):
        return False
    def backsolve_lane() -> bool:
        candidate_gpr = dict(gpr_overrides)
        candidate_vector = dict(input_constraints.vector_u32_overrides)
        candidate_memory = dict(memory_overrides)
        if not _assign_f32_lane_value(
            effects=effects,
            before=writer_index,
            lane=source[1],
            value=value & 0xFFFF_FFFF,
            gpr_overrides=candidate_gpr,
            vector_overrides=candidate_vector,
            memory_overrides=candidate_memory,
            seen=set(),
        ):
            return False
        gpr_overrides.clear()
        gpr_overrides.update(candidate_gpr)
        memory_overrides.clear()
        memory_overrides.update(candidate_memory)
        input_constraints.gpr_overrides = gpr_overrides
        input_constraints.vector_u32_overrides.clear()
        input_constraints.vector_u32_overrides.update(candidate_vector)
        input_constraints.memory_overrides = memory_overrides
        return True
    if any(
        name in {"fpscr", "fpscr_nzcv"}
        for effect in effects[:writer_index]
        for name in (
            *(str(item).lower() for item in effect.get("register_reads", ())),
            *(str(item).lower() for item in effect.get("register_writes", ())),
        )
    ):
        return backsolve_lane()
    entry_keys = _f32_dependency_entry_keys(
        effects, source, writer_index, set()
    )
    if entry_keys is None or len(entry_keys) > 5:
        return backsolve_lane()
    base_gpr = dict(input_constraints.gpr_overrides)
    base_vector = dict(input_constraints.vector_u32_overrides)
    base_memory = dict(memory_overrides)
    for index, existing in gpr_overrides.items():
        prior = base_gpr.get(index)
        if prior is not None and prior != existing:
            return False
        base_gpr[index] = existing
    domains: list[tuple[int, ...]] = []
    ordered_keys = tuple(sorted(entry_keys))
    for kind, index in ordered_keys:
        existing = (
            base_gpr.get(index) if kind == "gpr" else base_vector.get(index)
        )
        domains.append(
            (existing & 0xFFFF_FFFF,)
            if existing is not None
            else _f32_entry_candidate_values(
                kind=kind,
                effects=effects,
                before=writer_index,
                target=value,
            )
        )
    remaining_solution = solution_ordinal
    target_value = value & 0xFFFF_FFFF
    for candidate_values in product(*domains) if domains else ((),):
        assignments = dict(zip(ordered_keys, candidate_values, strict=True))
        evaluated = _f32_evaluate_register(
            effects=effects,
            key=source,
            before=writer_index,
            assignments=assignments,
            memo={},
            active=set(),
        )
        if evaluated != target_value:
            continue
        if remaining_solution:
            remaining_solution -= 1
            continue
        candidate_gpr = dict(base_gpr)
        candidate_vector = dict(base_vector)
        for (kind, index), candidate in assignments.items():
            target_map = candidate_gpr if kind == "gpr" else candidate_vector
            prior = target_map.get(index)
            if prior is not None and prior != candidate:
                break
            target_map[index] = candidate & 0xFFFF_FFFF
        else:
            gpr_overrides.clear()
            gpr_overrides.update(candidate_gpr)
            memory_overrides.clear()
            memory_overrides.update(base_memory)
            input_constraints.gpr_overrides = gpr_overrides
            input_constraints.vector_u32_overrides.clear()
            input_constraints.vector_u32_overrides.update(candidate_vector)
            input_constraints.memory_overrides = memory_overrides
            return True
    return backsolve_lane()


def _effect_writes_flags(effect: Mapping[str, Any]) -> bool:
    mnemonic = str(effect.get("mnemonic", "")).lower()
    return bool(
        mnemonic in {
            "adc", "adcs", "adds", "ands", "asrs", "bics", "cmn", "cmp",
            "eors", "lsls", "lsrs", "movs", "muls", "mvns", "orrs", "rors",
            "rrxs", "rsbs", "rscs", "sbc", "sbcs", "subs", "teq", "tst",
        }
        or (effect.get("flags") or {}).get("writes_nzcv")
        or "cpsr" in {str(item).lower() for item in effect.get("register_writes", ())}
    )


def _assign_multi_load_value(
    *,
    effects: tuple[dict[str, Any], ...],
    writer_index: int,
    writer: Mapping[str, Any],
    operands: tuple[Any, ...],
    destination_register: str,
    value: int,
    gpr_overrides: dict[int, int],
    memory_overrides: dict[int, int],
    seen: set[tuple[int, str]],
) -> bool:
    """Place one bounded word from an ARM increment-before load multiple."""

    if str(writer.get("mnemonic", "")).lower() != "ldmib":
        return False
    if bool(writer.get("writeback")) or not operands:
        return False
    base_name = _operand_register(operands, 0)
    if base_name is None or base_name == destination_register.lower():
        return False
    destinations = tuple(
        str(item.get("name", "")).lower()
        for item in operands[1:]
        if isinstance(item, Mapping)
        and item.get("type") == "register"
        and _effect_writes_register(writer, str(item.get("name", "")))
    )
    try:
        word_index = destinations.index(destination_register.lower()) + 1
    except ValueError:
        return False
    if not destinations or len(set(destinations)) != len(destinations):
        return False
    base_index = _arm_gpr_index(base_name)
    if base_index is None:
        return False
    base_offset = _directed_gpr_base_offset(effects, writer_index, base_index)
    target_offset = base_offset + word_index * 4
    if (
        base_offset < 0
        or target_offset < 0
        or target_offset + 4 > _DIRECTED_GUEST_DATA_SIZE
    ):
        return False
    base_value = (_DIRECTED_GUEST_DATA_BASE + base_offset) & 0xFFFF_FFFF
    if not _directed_load_base_is_bounded(
        effects=effects,
        base_index=base_index,
        base_value=base_value,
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
    if not _set_guest_data_scalar(
        candidate_memory,
        offset=target_offset,
        width=4,
        value=value & 0xFFFF_FFFF,
    ):
        return False
    gpr_overrides.clear()
    gpr_overrides.update(candidate_gpr)
    memory_overrides.clear()
    memory_overrides.update(candidate_memory)
    return True


def _assign_carry_arithmetic_result(
    *,
    effects: tuple[dict[str, Any], ...],
    writer_index: int,
    writer: Mapping[str, Any],
    operands: tuple[Any, ...],
    value: int,
    overrides: dict[int, int],
    memory_overrides: dict[int, int],
    seen: set[tuple[int, str]],
    solution_ordinal: int,
) -> bool:
    """Back-solve an ADC/SBC result with its immediately preceding carry."""

    operation = str(writer.get("mnemonic", "")).lower()
    if operation not in {"adc", "sbc"} or len(operands) < 3:
        return False
    left_register = _operand_register(operands, 1)
    right_register = _operand_register(operands, 2)
    right_immediate = _operand_immediate(operands, 2)
    if left_register is None or (
        right_register is None and right_immediate is None
    ):
        return False
    shift_type, shift_value = _operand_shift(operands, 2)
    if shift_type != 0 or shift_value != 0:
        return False

    carry_writer_index = _last_flag_writer_index(effects, writer_index)
    if carry_writer_index is None:
        # The entry CPSR carry is not represented in this helper's mutable
        # state.  A carry-less predecessor is therefore required here.
        return False
    carry_writer = effects[carry_writer_index]
    carry_operation = str(carry_writer.get("mnemonic", "")).lower()
    carry_predicate = _predicated_effect_condition(carry_operation)
    carry_operation = _unpredicated_mnemonic(carry_operation, carry_predicate)
    if carry_operation in {"adc", "adcs", "sbc", "sbcs"}:
        # Chaining another carry-consuming writer would require propagating
        # an entry-C constraint through this scalar helper.  Keep the family
        # exact until that state is modeled explicitly.
        return False

    mask = 0xFFFF_FFFF
    result = value & mask
    right_constant = (
        right_immediate & mask if right_immediate is not None else None
    )
    fixed_left = (
        _constrained_register_value(
            effects, writer_index, left_register, overrides, memory_overrides
        )
        if left_register is not None
        else None
    )
    fixed_right = (
        _constrained_register_value(
            effects, writer_index, right_register, overrides, memory_overrides
        )
        if right_register is not None
        else right_constant
    )

    for carry_in in (0, 1):
        carry_solution = None
        # Try the caller's ordinal first, then a few alternate predecessor
        # states so a prior load pair can choose a compatible word pattern.
        ordinals = tuple(dict.fromkeys((solution_ordinal, 0, 1, 2, 3)))
        for prior_ordinal in ordinals:
            carry_solution = _solve_integer_flag_writer_input(
                effects=effects,
                writer_index=carry_writer_index,
                writer=effects[carry_writer_index],
                condition="cs" if carry_in else "cc",
                desired_taken=True,
                reachability_prefix=(),
                solution_ordinal=prior_ordinal,
            )
            if carry_solution is not None and carry_solution[3] is None:
                break
            carry_solution = None
        if carry_solution is None:
            continue
        carry_gpr, _, carry_memory, _, _, _ = carry_solution
        if any(
            index in overrides and overrides[index] != candidate
            for index, candidate in carry_gpr.items()
        ) or any(
            offset in memory_overrides and memory_overrides[offset] != candidate
            for offset, candidate in carry_memory.items()
        ):
            continue
        base_overrides = dict(overrides)
        base_overrides.update(carry_gpr)
        base_memory = dict(memory_overrides)
        base_memory.update(carry_memory)
        extra = carry_in if operation == "adc" else 1 - carry_in

        candidate_pairs: list[tuple[int, int]] = []
        if right_constant is not None:
            left_value = (
                result - right_constant - extra
                if operation == "adc"
                else result + right_constant + extra
            ) & mask
            candidate_pairs.append((left_value, right_constant))
        elif fixed_left is not None:
            right_value = (
                fixed_left - result - extra
                if operation == "adc"
                else fixed_left - extra - result
            ) & mask
            candidate_pairs.append((fixed_left & mask, right_value))
        elif fixed_right is not None:
            left_value = (
                result - fixed_right - extra
                if operation == "adc"
                else result + fixed_right + extra
            ) & mask
            candidate_pairs.append((left_value, fixed_right & mask))
        else:
            for right_value in (0, 1, 0xFFFF_FFFF):
                left_value = (
                    result - right_value - extra
                    if operation == "adc"
                    else result + right_value + extra
                ) & mask
                candidate_pairs.append((left_value, right_value))
        for left_value, right_value in candidate_pairs:
            if (
                operation == "adc"
                and (left_value + right_value + extra) & mask != result
                or operation == "sbc"
                and (left_value - right_value - extra) & mask != result
            ):
                continue
            candidate_overrides = dict(base_overrides)
            candidate_memory = dict(base_memory)
            if not _assign_register_value(
                effects,
                writer_index,
                left_register,
                left_value,
                candidate_overrides,
                seen,
                candidate_memory,
                solution_ordinal=solution_ordinal,
            ):
                continue
            if right_register is not None and not _assign_register_value(
                effects,
                writer_index,
                right_register,
                right_value,
                candidate_overrides,
                seen,
                candidate_memory,
                solution_ordinal=solution_ordinal,
            ):
                continue
            overrides.clear()
            overrides.update(candidate_overrides)
            memory_overrides.clear()
            memory_overrides.update(candidate_memory)
            return True
    return False


def _assign_register_value(
    effects: tuple[dict[str, Any], ...],
    before: int,
    register: str,
    value: int,
    overrides: dict[int, int],
    seen: set[tuple[int, str]],
    memory_overrides: dict[int, int] | None = None,
    *,
    solution_ordinal: int = 0,
    solve_predicate_first: bool = False,
    input_constraints: _DirectedInputConstraints | None = None,
) -> bool:
    """Memoize exact GPR producer reconstruction within one unit solve."""

    cache = (
        effects.gpr_assignment_cache
        if isinstance(effects, _DirectedEffects)
        else None
    )
    constraint_key = (
        None
        if input_constraints is None
        else (
            tuple(sorted(input_constraints.gpr_overrides.items())),
            tuple(sorted(input_constraints.vector_u32_overrides.items())),
            tuple(sorted(input_constraints.memory_overrides.items())),
            input_constraints.nzcv_override,
            input_constraints.fpscr_nzcv_override,
            input_constraints.gpr_overrides is overrides,
            input_constraints.memory_overrides is memory_overrides,
        )
    )
    key = (
        before,
        register.lower(),
        value & 0xFFFF_FFFF,
        tuple(sorted(overrides.items())),
        tuple(sorted(memory_overrides.items()))
        if memory_overrides is not None
        else None,
        tuple(sorted(seen)),
        solution_ordinal,
        solve_predicate_first,
        constraint_key,
    )
    if cache is not None and key in cache:
        cached = cache[key]
        if cached is None:
            return False
        cached_overrides, cached_memory, cached_constraints = cached
        overrides.clear()
        overrides.update(cached_overrides)
        if memory_overrides is not None and cached_memory is not None:
            memory_overrides.clear()
            memory_overrides.update(cached_memory)
        if input_constraints is not None and cached_constraints is not None:
            cached_gpr, cached_vector, cached_constraint_memory, nzcv, fpscr = (
                cached_constraints
            )
            input_constraints.gpr_overrides.clear()
            input_constraints.gpr_overrides.update(cached_gpr)
            input_constraints.vector_u32_overrides.clear()
            input_constraints.vector_u32_overrides.update(cached_vector)
            input_constraints.memory_overrides.clear()
            input_constraints.memory_overrides.update(cached_constraint_memory)
            input_constraints.nzcv_override = nzcv
            input_constraints.fpscr_nzcv_override = fpscr
        return True
    result = _assign_register_value_uncached(
        effects,
        before,
        register,
        value,
        overrides,
        seen,
        memory_overrides,
        solution_ordinal=solution_ordinal,
        solve_predicate_first=solve_predicate_first,
        input_constraints=input_constraints,
    )
    if cache is not None:
        cache[key] = (
            (
                tuple(sorted(overrides.items())),
                tuple(sorted(memory_overrides.items()))
                if memory_overrides is not None
                else None,
                (
                    tuple(sorted(input_constraints.gpr_overrides.items())),
                    tuple(sorted(input_constraints.vector_u32_overrides.items())),
                    tuple(sorted(input_constraints.memory_overrides.items())),
                    input_constraints.nzcv_override,
                    input_constraints.fpscr_nzcv_override,
                )
                if input_constraints is not None
                else None,
            )
            if result
            else None
        )
    return result


def _assign_register_value_uncached(
    effects: tuple[dict[str, Any], ...],
    before: int,
    register: str,
    value: int,
    overrides: dict[int, int],
    seen: set[tuple[int, str]],
    memory_overrides: dict[int, int] | None = None,
    *,
    solution_ordinal: int = 0,
    solve_predicate_first: bool = False,
    input_constraints: _DirectedInputConstraints | None = None,
) -> bool:
    if register.lower() == "pc":
        return (
            0 <= before < len(effects)
            and _architectural_pc_value(effects[before])
            == (value & 0xFFFF_FFFF)
        )
    index = _arm_gpr_index(register)
    if register.lower() == "sp":
        return (value & 0xFFFF_FFFF) == _DIRECTED_GUEST_STACK_POINTER
    if index is None or (before, register) in seen:
        return False
    writer_index = _last_register_writer_index(effects, before, register)
    if writer_index is None:
        prior = overrides.setdefault(index, value & 0xFFFF_FFFF)
        return prior == (value & 0xFFFF_FFFF)
    writer = effects[writer_index]
    immutable_literal = writer.get("directed_immutable_literal_value")
    if isinstance(immutable_literal, int):
        return (immutable_literal & 0xFFFF_FFFF) == (value & 0xFFFF_FFFF)
    operands = tuple(writer.get("operands") or ())
    mnemonic = str(writer.get("mnemonic", "")).lower()
    predicate = _predicated_effect_condition(mnemonic)
    inner_mnemonic = _unpredicated_mnemonic(mnemonic, predicate)
    memory_operand = next(
        (
            operand
            for operand in operands
            if isinstance(operand, Mapping) and operand.get("type") == "memory"
        ),
        None,
    )
    if (
        mnemonic in {
            "ldr", "ldrb", "ldrsb", "ldrh", "ldrsh", "ldrd",
            "str", "strb", "strh", "strd",
        }
        and bool(writer.get("writeback"))
        and isinstance(memory_operand, Mapping)
        and str(memory_operand.get("base", "")).lower() == register.lower()
    ):
        index_name = str(memory_operand.get("index") or "").lower()
        if index_name == register.lower():
            return False
        index_value = (
            0
            if not index_name
            else _constrained_register_value(
                effects,
                writer_index,
                index_name,
                overrides,
                memory_overrides,
            )
        )
        shifted_index = _shift_u32(
            index_value,
            int(memory_operand.get("shift_type", 0)),
            int(memory_operand.get("shift_value", 0)),
        )
        if shifted_index is None:
            return False
        prior = (
            value
            - int(memory_operand.get("displacement", 0))
            - shifted_index * int(memory_operand.get("scale", 1))
        ) & 0xFFFF_FFFF
        return _assign_register_value(
            effects,
            writer_index,
            register,
            prior,
            overrides,
            seen | {(before, register)},
            memory_overrides,
            solution_ordinal=solution_ordinal,
        )
    if (
        input_constraints is not None
        and memory_overrides is not None
        and predicate is None
        and inner_mnemonic == "vmov"
    ):
        source_lane = _arm_s_register_index(
            _operand_register(operands, 1) or ""
        )
        if source_lane is not None:
            return _assign_f32_integer_path_value(
                effects=effects,
                writer_index=writer_index,
                writer=writer,
                operands=operands,
                destination_register=register,
                value=value,
                gpr_overrides=overrides,
                memory_overrides=memory_overrides,
                input_constraints=input_constraints,
                solution_ordinal=solution_ordinal,
            )
    if predicate is not None and inner_mnemonic in {
        "ldr", "ldrb", "ldrsb", "ldrh", "ldrsh", "ldrd",
    }:
        # A predicated load has two exact producer cases.  The predicate reads
        # entry CPSR, so retain that constraint alongside the GPR and memory
        # assignments instead of dropping it at the recursive boundary.
        if (
            input_constraints is None
            or memory_overrides is None
            or bool(writer.get("writeback"))
        ):
            return False
        for executed in (True, False):
            candidate_overrides = dict(overrides)
            candidate_vector = dict(input_constraints.vector_u32_overrides)
            candidate_memory = dict(memory_overrides)
            candidate_constraints = _DirectedInputConstraints(
                gpr_overrides=candidate_overrides,
                vector_u32_overrides=candidate_vector,
                memory_overrides=candidate_memory,
                nzcv_override=input_constraints.nzcv_override,
                fpscr_nzcv_override=input_constraints.fpscr_nzcv_override,
            )
            if executed:
                unpredicated_writer = dict(writer)
                unpredicated_writer["mnemonic"] = inner_mnemonic
                if not _assign_gpr_load_value(
                    effects=effects,
                    writer_index=writer_index,
                    writer=unpredicated_writer,
                    operands=operands,
                    destination_register=register,
                    value=value,
                    gpr_overrides=candidate_overrides,
                    memory_overrides=candidate_memory,
                    seen=seen | {(before, register)},
                    solution_ordinal=solution_ordinal,
                ):
                    continue
            elif not _assign_register_value(
                effects,
                writer_index,
                register,
                value,
                candidate_overrides,
                seen | {(before, register)},
                candidate_memory,
                solution_ordinal=solution_ordinal,
                input_constraints=candidate_constraints,
            ):
                continue
            solved = _solve_branch_input(
                effects=effects,
                branch_index=writer_index,
                mnemonic=f"b{predicate}",
                condition=predicate,
                desired_taken=executed,
                solution_ordinal=solution_ordinal,
                initial_gpr_overrides=candidate_overrides,
                initial_vector_overrides=candidate_vector,
                initial_memory_overrides=candidate_memory,
                initial_nzcv=candidate_constraints.nzcv_override,
                initial_fpscr_nzcv=candidate_constraints.fpscr_nzcv_override,
            )
            if solved is None:
                continue
            (
                solved_gpr,
                solved_vector,
                solved_memory,
                solved_nzcv,
                solved_fpscr,
                _,
            ) = solved
            if solved_nzcv is None:
                continue
            if not candidate_constraints.merge(
                gpr_overrides=solved_gpr,
                vector_u32_overrides=solved_vector,
                memory_overrides=solved_memory,
                nzcv_override=solved_nzcv,
                fpscr_nzcv_override=solved_fpscr,
            ):
                continue
            committed_gpr = dict(candidate_constraints.gpr_overrides)
            committed_vector = dict(candidate_constraints.vector_u32_overrides)
            committed_memory = dict(candidate_constraints.memory_overrides)
            overrides.clear()
            overrides.update(committed_gpr)
            memory_overrides.clear()
            memory_overrides.update(committed_memory)
            input_constraints.gpr_overrides = overrides
            input_constraints.vector_u32_overrides.clear()
            input_constraints.vector_u32_overrides.update(committed_vector)
            input_constraints.memory_overrides = memory_overrides
            input_constraints.nzcv_override = candidate_constraints.nzcv_override
            input_constraints.fpscr_nzcv_override = (
                candidate_constraints.fpscr_nzcv_override
            )
            return True
        return False
    if (
        predicate is not None
        and not _effect_writes_flags(writer)
        and inner_mnemonic in {
            "adc", "add", "and", "asr", "bic", "eor", "lsl", "lsr",
            "orr", "ror", "rsb", "sbc", "sub",
        }
    ):
        # A predicated arithmetic producer has two exact definitions: its
        # unpredicated result when the guard executes, or the preceding value
        # when suppressed.  Never back-solve through the arithmetic while
        # silently discarding the entry-NZCV state that selects between them.
        if input_constraints is None or memory_overrides is None:
            return False
        for executed in (True, False):
            candidate_overrides = dict(overrides)
            candidate_vector = dict(input_constraints.vector_u32_overrides)
            candidate_memory = dict(memory_overrides)
            candidate_constraints = _DirectedInputConstraints(
                gpr_overrides=candidate_overrides,
                vector_u32_overrides=candidate_vector,
                memory_overrides=candidate_memory,
                nzcv_override=input_constraints.nzcv_override,
                fpscr_nzcv_override=input_constraints.fpscr_nzcv_override,
            )
            producer_effects = effects
            producer_before = writer_index
            if executed:
                unpredicated_writer = dict(writer)
                unpredicated_writer["mnemonic"] = inner_mnemonic
                mutable_effects = list(effects)
                mutable_effects[writer_index] = unpredicated_writer
                producer_effects = tuple(mutable_effects)
                producer_before = before
            if not _assign_register_value(
                producer_effects,
                producer_before,
                register,
                value,
                candidate_overrides,
                seen if executed else seen | {(before, register)},
                candidate_memory,
                solution_ordinal=solution_ordinal,
                input_constraints=candidate_constraints,
            ):
                continue
            solved = _solve_branch_input(
                effects=effects,
                branch_index=writer_index,
                mnemonic=f"b{predicate}",
                condition=predicate,
                desired_taken=executed,
                solution_ordinal=solution_ordinal,
                initial_gpr_overrides=candidate_overrides,
                initial_vector_overrides=candidate_vector,
                initial_memory_overrides=candidate_memory,
                initial_nzcv=candidate_constraints.nzcv_override,
                initial_fpscr_nzcv=candidate_constraints.fpscr_nzcv_override,
            )
            if solved is None:
                continue
            (
                solved_gpr,
                solved_vector,
                solved_memory,
                solved_nzcv,
                solved_fpscr,
                _,
            ) = solved
            if not candidate_constraints.merge(
                gpr_overrides=solved_gpr,
                vector_u32_overrides=solved_vector,
                memory_overrides=solved_memory,
                nzcv_override=solved_nzcv,
                fpscr_nzcv_override=solved_fpscr,
            ):
                continue
            overrides.clear()
            overrides.update(candidate_constraints.gpr_overrides)
            memory_overrides.clear()
            memory_overrides.update(candidate_constraints.memory_overrides)
            input_constraints.gpr_overrides = overrides
            input_constraints.vector_u32_overrides.clear()
            input_constraints.vector_u32_overrides.update(
                candidate_constraints.vector_u32_overrides
            )
            input_constraints.memory_overrides = memory_overrides
            input_constraints.nzcv_override = candidate_constraints.nzcv_override
            input_constraints.fpscr_nzcv_override = (
                candidate_constraints.fpscr_nzcv_override
            )
            return True
        return False
    if (
        predicate is not None
        and inner_mnemonic == "mov"
        and input_constraints is not None
        and memory_overrides is not None
    ):
        # Preserve the predicate's flag constraint alongside the value path.
        # A conditional move has two exact producers: its source/immediate
        # when executed and the preceding destination value when suppressed.
        immediate = _operand_immediate(operands, 1)
        source = _operand_register(operands, 1)
        for executed in (True, False):
            candidate_overrides = dict(overrides)
            candidate_vector = dict(input_constraints.vector_u32_overrides)
            candidate_memory = dict(memory_overrides)
            candidate_constraints = _DirectedInputConstraints(
                gpr_overrides=candidate_overrides,
                vector_u32_overrides=candidate_vector,
                memory_overrides=candidate_memory,
                nzcv_override=input_constraints.nzcv_override,
                fpscr_nzcv_override=input_constraints.fpscr_nzcv_override,
            )
            if executed:
                if immediate is not None:
                    if immediate & 0xFFFF_FFFF != value & 0xFFFF_FFFF:
                        continue
                elif source is None or not _assign_register_value(
                    effects,
                    writer_index,
                    source,
                    value,
                    candidate_overrides,
                    seen | {(before, register)},
                    candidate_memory,
                    solution_ordinal=solution_ordinal,
                    input_constraints=candidate_constraints,
                ):
                    continue
            elif not _assign_register_value(
                effects,
                writer_index,
                register,
                value,
                candidate_overrides,
                seen | {(before, register)},
                candidate_memory,
                solution_ordinal=solution_ordinal,
                input_constraints=candidate_constraints,
            ):
                continue
            solved = _solve_branch_input(
                effects=effects,
                branch_index=writer_index,
                mnemonic=f"b{predicate}",
                condition=predicate,
                desired_taken=executed,
                solution_ordinal=solution_ordinal,
                initial_gpr_overrides=candidate_overrides,
                initial_vector_overrides=candidate_vector,
                initial_memory_overrides=candidate_memory,
                initial_nzcv=candidate_constraints.nzcv_override,
                initial_fpscr_nzcv=candidate_constraints.fpscr_nzcv_override,
            )
            if solved is None:
                continue
            (
                solved_gpr,
                solved_vector,
                solved_memory,
                solved_nzcv,
                solved_fpscr,
                _,
            ) = solved
            if not candidate_constraints.merge(
                gpr_overrides=solved_gpr,
                vector_u32_overrides=solved_vector,
                memory_overrides=solved_memory,
                nzcv_override=solved_nzcv,
                fpscr_nzcv_override=solved_fpscr,
            ):
                continue
            overrides.clear()
            overrides.update(candidate_constraints.gpr_overrides)
            memory_overrides.clear()
            memory_overrides.update(candidate_constraints.memory_overrides)
            input_constraints.gpr_overrides = overrides
            input_constraints.vector_u32_overrides.clear()
            input_constraints.vector_u32_overrides.update(
                candidate_constraints.vector_u32_overrides
            )
            input_constraints.memory_overrides = memory_overrides
            input_constraints.nzcv_override = candidate_constraints.nzcv_override
            input_constraints.fpscr_nzcv_override = (
                candidate_constraints.fpscr_nzcv_override
            )
            return True
        return False
    if (
        solve_predicate_first
        and predicate is not None
        and inner_mnemonic == "mov"
    ):
        immediate = _operand_immediate(operands, 1)
        source = _operand_register(operands, 1)
        for executed in (True, False):
            candidate_overrides = dict(overrides)
            candidate_memory = dict(memory_overrides or {})
            solved = _solve_branch_input(
                effects=effects,
                branch_index=writer_index,
                mnemonic=f"b{predicate}",
                condition=predicate,
                desired_taken=executed,
                solution_ordinal=solution_ordinal,
                initial_gpr_overrides=candidate_overrides,
                initial_memory_overrides=candidate_memory,
            )
            if solved is None:
                continue
            solved_gpr, _, solved_memory, solved_nzcv, solved_fpscr, _ = solved
            if solved_fpscr is not None or (
                solved_nzcv is not None
                and not _local_flag_solution_can_discard_entry_nzcv(
                    effects,
                    before=writer_index,
                    condition=predicate,
                )
            ):
                continue
            candidate_overrides.update(solved_gpr)
            candidate_memory.update(solved_memory)
            if executed:
                if immediate is not None:
                    if immediate & 0xFFFF_FFFF != value & 0xFFFF_FFFF:
                        continue
                elif source is None or not _assign_register_value(
                    effects,
                    writer_index,
                    source,
                    value,
                    candidate_overrides,
                    seen | {(before, register)},
                    candidate_memory,
                    solution_ordinal=solution_ordinal,
                    solve_predicate_first=True,
                ):
                    continue
            elif not _assign_register_value(
                effects,
                writer_index,
                register,
                value,
                candidate_overrides,
                seen | {(before, register)},
                candidate_memory,
                solution_ordinal=solution_ordinal,
                solve_predicate_first=True,
            ):
                continue
            overrides.clear()
            overrides.update(candidate_overrides)
            if memory_overrides is not None:
                memory_overrides.clear()
                memory_overrides.update(candidate_memory)
            return True
        return False
    if predicate is not None and inner_mnemonic == "mov":
        immediate = _operand_immediate(operands, 1)
        source = _operand_register(operands, 1)
        for executed in (True, False):
            candidate_overrides = dict(overrides)
            candidate_memory = dict(memory_overrides or {})
            if executed:
                if immediate is not None:
                    if immediate & 0xFFFF_FFFF != value & 0xFFFF_FFFF:
                        continue
                elif source is None or not _assign_register_value(
                    effects,
                    writer_index,
                    source,
                    value,
                    candidate_overrides,
                    seen | {(before, register)},
                    candidate_memory,
                    solution_ordinal=solution_ordinal,
                ):
                    continue
            elif not _assign_register_value(
                effects,
                writer_index,
                register,
                value,
                candidate_overrides,
                seen | {(before, register)},
                candidate_memory,
                solution_ordinal=solution_ordinal,
            ):
                continue
            solved = _solve_branch_input(
                effects=effects,
                branch_index=writer_index,
                mnemonic=f"b{predicate}",
                condition=predicate,
                desired_taken=executed,
                solution_ordinal=solution_ordinal,
            )
            if solved is None:
                continue
            solved_gpr, _, solved_memory, solved_nzcv, solved_fpscr, _ = solved
            if solved_fpscr is not None or (
                solved_nzcv is not None
                and not _local_flag_solution_can_discard_entry_nzcv(
                    effects,
                    before=writer_index,
                    condition=predicate,
                )
            ):
                continue
            if any(
                index in candidate_overrides
                and candidate_overrides[index] != solved_value
                for index, solved_value in solved_gpr.items()
            ) or any(
                offset in candidate_memory
                and candidate_memory[offset] != solved_value
                for offset, solved_value in solved_memory.items()
            ):
                continue
            candidate_overrides.update(solved_gpr)
            candidate_memory.update(solved_memory)
            overrides.clear()
            overrides.update(candidate_overrides)
            if memory_overrides is not None:
                memory_overrides.clear()
                memory_overrides.update(candidate_memory)
            return True
        return False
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
    if mnemonic in {"lsl", "lsr", "asr", "ror", "lsls", "lsrs", "asrs", "rors"}:
        shift_mnemonic = mnemonic[:-1] if mnemonic.endswith("s") else mnemonic
        source = _operand_register(operands, 1)
        if source is None:
            return False
        shift_type, shift_value = _operand_shift(operands, 1)
        if not shift_value:
            shift_type = {"asr": 1, "lsl": 2, "lsr": 3, "ror": 4}[
                shift_mnemonic
            ]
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
    if mnemonic in {"adc", "sbc"} and memory_overrides is not None:
        return _assign_carry_arithmetic_result(
            effects=effects,
            writer_index=writer_index,
            writer=writer,
            operands=operands,
            value=value,
            overrides=overrides,
            memory_overrides=memory_overrides,
            seen=seen | {(before, register)},
            solution_ordinal=solution_ordinal,
        )
    if mnemonic == "ldmib" and memory_overrides is not None:
        return _assign_multi_load_value(
            effects=effects,
            writer_index=writer_index,
            writer=writer,
            operands=operands,
            destination_register=register,
            value=value,
            gpr_overrides=overrides,
            memory_overrides=memory_overrides,
            seen=seen | {(before, register)},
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
                effects, writer_index, source, overrides, memory_overrides
            )
            right_fixed = _constrained_register_value(
                effects, writer_index, right, overrides, memory_overrides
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
                if mnemonic.startswith("rsb"):
                    # RSB computes shifted_right - left.  Trying
                    # (left=value, right=0) solves the opposite subtraction
                    # and can admit a recipe that misses an earlier unsigned
                    # edge.  Small deltas also let a masked producer realize
                    # an otherwise unrepresentable low-bit result (for
                    # example BIC #3 feeding a desired value of one).
                    candidates.extend(
                        (
                            delta,
                            (value + delta) & 0xFFFF_FFFF,
                        )
                        for delta in range(5)
                    )
                else:
                    candidates.append((value & 0xFFFF_FFFF, 0))
            for left_value, right_value in candidates:
                candidate_overrides = dict(overrides)
                candidate_memory = dict(memory_overrides or {})
                candidate_constraints = (
                    _DirectedInputConstraints(
                        gpr_overrides=candidate_overrides,
                        vector_u32_overrides=dict(
                            input_constraints.vector_u32_overrides
                        ),
                        memory_overrides=candidate_memory,
                        nzcv_override=input_constraints.nzcv_override,
                        fpscr_nzcv_override=(
                            input_constraints.fpscr_nzcv_override
                        ),
                    )
                    if input_constraints is not None
                    else None
                )
                if not _assign_register_value(
                    effects,
                    writer_index,
                    source,
                    left_value,
                    candidate_overrides,
                    seen | {(before, register)},
                    candidate_memory,
                    solution_ordinal=solution_ordinal,
                    input_constraints=candidate_constraints,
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
                    solution_ordinal=solution_ordinal,
                    input_constraints=candidate_constraints,
                ):
                    continue
                overrides.clear()
                overrides.update(candidate_overrides)
                if memory_overrides is not None:
                    memory_overrides.clear()
                    memory_overrides.update(candidate_memory)
                if input_constraints is not None:
                    assert candidate_constraints is not None
                    input_constraints.gpr_overrides = overrides
                    input_constraints.vector_u32_overrides.clear()
                    input_constraints.vector_u32_overrides.update(
                        candidate_constraints.vector_u32_overrides
                    )
                    input_constraints.memory_overrides = (
                        memory_overrides
                        if memory_overrides is not None
                        else candidate_memory
                    )
                    input_constraints.nzcv_override = (
                        candidate_constraints.nzcv_override
                    )
                    input_constraints.fpscr_nzcv_override = (
                        candidate_constraints.fpscr_nzcv_override
                    )
                return True
    if mnemonic in {"and", "orr", "eor", "bic", "ands", "orrs", "eors", "bics"}:
        logical_mnemonic = mnemonic[:-1] if mnemonic.endswith("s") else mnemonic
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
                if logical_mnemonic == "and" and value & ~mask == 0
                else value & ~mask
                if logical_mnemonic == "orr" and value & mask == mask
                else value ^ mask
                if logical_mnemonic == "eor"
                else value
                if logical_mnemonic == "bic" and value & mask == 0
                else None
            )
            if prior is not None:
                candidates.append((prior, None))
        elif right is not None:
            left_fixed = _constrained_register_value(
                effects, writer_index, left, overrides, memory_overrides
            )
            right_fixed = _constrained_register_value(
                effects, writer_index, right, overrides, memory_overrides
            )
            shift_type, shift_value = _operand_shift(operands, 2)
            if (
                logical_mnemonic in {"orr", "eor"}
                and shift_type == 2
                and 0 < shift_value < 32
            ):
                shifted_mask = (
                    0xFFFF_FFFF << shift_value
                ) & 0xFFFF_FFFF
                candidates.append(
                    (value & ~shifted_mask, value & shifted_mask)
                )
            if logical_mnemonic == "and":
                if right_fixed is not None and value & ~right_fixed == 0:
                    candidates.extend(
                        (
                            (value | (~right_fixed & 0xFFFF_FFFF), right_fixed),
                            (value, right_fixed),
                        )
                    )
                if left_fixed is not None and value & ~left_fixed == 0:
                    candidates.append((left_fixed, value))
                candidates.extend(((value, 0xFFFF_FFFF), (0xFFFF_FFFF, value)))
            elif logical_mnemonic == "orr":
                if right_fixed is not None and value & right_fixed == right_fixed:
                    candidates.append((value & ~right_fixed, right_fixed))
                if left_fixed is not None and value & left_fixed == left_fixed:
                    candidates.append((left_fixed, value & ~left_fixed))
                candidates.extend(((value, 0), (0, value)))
            elif logical_mnemonic == "eor":
                if right_fixed is not None:
                    candidates.append((value ^ right_fixed, right_fixed))
                if left_fixed is not None:
                    candidates.append((left_fixed, value ^ left_fixed))
                candidates.extend(((value, 0), (0, value)))
            else:
                if right_fixed is not None and value & right_fixed == 0:
                    candidates.append((value, right_fixed))
                candidates.append((value, 0))
        remaining_candidate = solution_ordinal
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
            if remaining_candidate:
                remaining_candidate -= 1
                continue
            overrides.clear()
            overrides.update(candidate_overrides)
            if memory_overrides is not None:
                memory_overrides.clear()
                memory_overrides.update(candidate_memory)
            return True
    if mnemonic in {"mvn", "mvns"}:
        source = _operand_register(operands, 1)
        immediate = _operand_immediate(operands, 1)
        if immediate is not None:
            return ((~immediate) & 0xFFFF_FFFF) == (value & 0xFFFF_FFFF)
        return source is not None and _assign_register_value(
            effects, writer_index, source, (~value) & 0xFFFF_FFFF,
            overrides, seen | {(before, register)}, memory_overrides,
        )
    if mnemonic in {"mul", "muls"}:
        left = _operand_register(operands, 1)
        right = _operand_register(operands, 2)
        if left is not None and right is not None:
            left_fixed = _constrained_register_value(
                effects, writer_index, left, overrides, memory_overrides
            )
            right_fixed = _constrained_register_value(
                effects, writer_index, right, overrides, memory_overrides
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
            left_fixed = _constrained_register_value(
                effects, writer_index, left, overrides, memory_overrides
            )
            right_fixed = _constrained_register_value(
                effects, writer_index, right, overrides, memory_overrides
            )
            candidates = [(0, 0, value & 0xFFFF_FFFF)]
            if mnemonic == "mla" and left_fixed is not None:
                candidates.insert(0, (left_fixed, 0, value & 0xFFFF_FFFF))
            if mnemonic == "mla" and right_fixed is not None:
                candidates.insert(0, (0, right_fixed, value & 0xFFFF_FFFF))
            for left_value, right_value, addend_value in candidates:
                candidate_overrides = dict(overrides)
                candidate_memory = dict(memory_overrides or {})
                if all((
                    _assign_register_value(
                        effects, writer_index, left, left_value,
                        candidate_overrides, seen | {(before, register)},
                        candidate_memory,
                    ),
                    _assign_register_value(
                        effects, writer_index, right, right_value,
                        candidate_overrides, seen | {(before, register)},
                        candidate_memory,
                    ),
                    _assign_register_value(
                        effects, writer_index, addend, addend_value,
                        candidate_overrides, seen | {(before, register)},
                        candidate_memory,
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
    if mnemonic in {
        "ldr", "ldrb", "ldrsb", "ldrh", "ldrsh", "ldrd",
    } and memory_overrides is not None:
        return _assign_gpr_load_value(
            effects=effects,
            writer_index=writer_index,
            writer=writer,
            operands=operands,
            destination_register=register,
            value=value,
            gpr_overrides=overrides,
            memory_overrides=memory_overrides,
            seen=seen | {(before, register)},
            solution_ordinal=solution_ordinal,
        )
    return False


def _assign_gpr_load_value(
    *,
    effects: tuple[dict[str, Any], ...],
    writer_index: int,
    writer: Mapping[str, Any],
    operands: tuple[Any, ...],
    destination_register: str,
    value: int,
    gpr_overrides: dict[int, int],
    memory_overrides: dict[int, int],
    seen: set[tuple[int, str]],
    solution_ordinal: int = 0,
) -> bool:
    """Place one scalar integer load result in bounded guest data."""

    immutable_literal = writer.get("directed_immutable_literal_value")
    if isinstance(immutable_literal, int):
        return (immutable_literal & 0xFFFF_FFFF) == (value & 0xFFFF_FFFF)
    mnemonic = str(writer.get("mnemonic", "")).lower()
    width = {
        "ldrb": 1, "ldrsb": 1, "ldrh": 2, "ldrsh": 2,
        "ldr": 4, "ldrd": 4,
    }.get(mnemonic)
    memory_index = next(
        (
            index
            for index, operand in enumerate(operands)
            if isinstance(operand, Mapping) and operand.get("type") == "memory"
        ),
        None,
    )
    if width is None or memory_index is None:
        return False
    stored_value = value & ((1 << (width * 8)) - 1)
    if mnemonic in {"ldrsb", "ldrsh"}:
        sign_bit = 1 << (width * 8 - 1)
        loaded_value = (
            stored_value | (~((1 << (width * 8)) - 1))
            if stored_value & sign_bit
            else stored_value
        ) & 0xFFFF_FFFF
        if loaded_value != value & 0xFFFF_FFFF:
            return False
    elif stored_value != value & 0xFFFF_FFFF:
        return False
    address = operands[memory_index]
    if (
        address.get("type") != "memory"
        or int(address.get("scale", 1)) != 1
        or int(address.get("shift_type", 0)) not in {0, 1, 2, 3, 4}
        or not 0 <= int(address.get("shift_value", 0)) < 32
    ):
        return False
    base_name = str(address.get("base", "")).lower()
    base_index = _arm_gpr_index(base_name)
    pair_word_offset = 0
    if mnemonic == "ldrd":
        destinations = tuple(
            str(item.get("name", "")).lower()
            for item in operands[:memory_index]
            if isinstance(item, Mapping)
            and item.get("type") == "register"
            and _effect_writes_register(writer, str(item.get("name", "")))
        )
        try:
            pair_word_offset = destinations.index(destination_register.lower()) * 4
        except ValueError:
            return False
    displacement = int(address.get("displacement", 0)) + pair_word_offset
    if base_name == "pc":
        immutable_value = _immutable_elf_load_value(
            writer=writer,
            address=address,
            width=width,
        )
        return (
            immutable_value is not None
            and immutable_value & 0xFFFF_FFFF == value & 0xFFFF_FFFF
        )
    if base_name == "sp" and address.get("index") is None:
        entry_address = dict(address)
        entry_address["displacement"] = displacement
        effect_id = writer.get("effect_id")
        equation = (
            source_entry_address_equation(
                effects=effects,
                source_effect_id=str(effect_id),
                address=entry_address,
            )
            if effect_id is not None
            else None
        )
        if (
            isinstance(equation, Mapping)
            and equation.get("coefficients") == {"r13": 1}
            and not equation.get("load_coefficients")
            and not equation.get("load_materializations")
            and not equation.get("register_materializations")
            and not equation.get("state_materializations")
        ):
            entry_displacement = int(equation.get("constant", 0))
            forwarded = _assign_prior_store_forwarded_load(
                effects=effects,
                writer_index=writer_index,
                target_equation=equation,
                width=width,
                value=stored_value,
                gpr_overrides=gpr_overrides,
                memory_overrides=memory_overrides,
                seen=seen,
            )
            if forwarded is not None:
                return forwarded
        elif any(
            _effect_writes_register(effect, "sp")
            for effect in effects[:writer_index]
        ):
            return False
        else:
            entry_displacement = displacement
        stack_offset = 0x8000 + entry_displacement
        candidate_memory = dict(memory_overrides)
        if (
            stack_offset < 0
            or stack_offset + width > _DIRECTED_GUEST_DATA_SIZE
            or not _set_guest_data_scalar(
                candidate_memory,
                offset=_DIRECTED_GUEST_STACK_TAG + stack_offset,
                width=width,
                value=stored_value,
                repeat_narrow=(
                    solution_ordinal % 2 == 0
                    and _directed_narrow_load_can_repeat(
                        effects, writer_index, width
                    )
                ),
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
    exact_base = _constrained_register_value(
        effects,
        writer_index,
        base_name,
        gpr_overrides,
        memory_overrides,
    )
    exact_index = (
        0
        if not index_name
        else _constrained_register_value(
            effects,
            writer_index,
            index_name,
            gpr_overrides,
            memory_overrides,
        )
    )
    shift_type = int(address.get("shift_type", 0))
    shift_value = int(address.get("shift_value", 0))
    shifted_exact_index = _shift_u32(exact_index, shift_type, shift_value)
    index_contribution = (
        shifted_exact_index * int(address.get("scale", 1))
        if shifted_exact_index is not None
        else None
    )
    exact_address = (
        (
            exact_base
            + displacement
            + index_contribution
        )
        & 0xFFFF_FFFF
        if exact_base is not None and index_contribution is not None
        else None
    )
    writable_ranges = tuple(writer.get("directed_writable_elf_ranges") or ())
    if (
        not bool(writer.get("writeback"))
        and width == 4
        and exact_address is not None
        and exact_address % 4 == 0
        and any(
            int(start) <= exact_address
            and exact_address + width <= int(end)
            for start, end in writable_ranges
        )
    ):
        candidate_memory = dict(memory_overrides)
        if not _set_guest_data_scalar(
            candidate_memory,
            offset=_DIRECTED_ELF_MEMORY_TAG + exact_address,
            width=width,
            value=stored_value,
        ):
            return False
        memory_overrides.clear()
        memory_overrides.update(candidate_memory)
        return True
    if exact_address is not None:
        immutable = next(
            (
                data[exact_address - int(start):exact_address - int(start) + width]
                for start, data in (
                    writer.get("directed_immutable_elf_regions") or ()
                )
                if int(start) <= exact_address
                and exact_address + width <= int(start) + len(data)
            ),
            None,
        )
        if immutable is not None:
            loaded = int.from_bytes(immutable, "little")
            if mnemonic in {"ldrsb", "ldrsh"} and loaded & (1 << (width * 8 - 1)):
                loaded |= ~((1 << (width * 8)) - 1)
            return loaded & 0xFFFF_FFFF == value & 0xFFFF_FFFF
        if (
            _DIRECTED_GUEST_STACK_BASE
            <= exact_address
            < _DIRECTED_GUEST_STACK_BASE + _DIRECTED_GUEST_DATA_SIZE
            and exact_address + width
            <= _DIRECTED_GUEST_STACK_BASE + _DIRECTED_GUEST_DATA_SIZE
        ):
            if not _directed_load_base_is_bounded(
                effects=effects,
                base_index=base_index,
                base_value=exact_base,
                index_index=index_index,
                index_contribution=index_contribution,
                before=writer_index,
                gpr_overrides=gpr_overrides,
                memory_overrides=memory_overrides,
            ):
                return False
            candidate_gpr = dict(gpr_overrides)
            candidate_memory = dict(memory_overrides)
            if not _assign_register_value(
                effects,
                writer_index,
                base_name,
                exact_base,
                candidate_gpr,
                seen,
                candidate_memory,
            ):
                return False
            if index_index is not None and not _assign_register_value(
                effects,
                writer_index,
                index_name,
                exact_index if exact_index is not None else 0,
                candidate_gpr,
                seen,
                candidate_memory,
            ):
                return False
            if not _set_directed_load_scalar(
                candidate_memory,
                effects=effects,
                writer_index=writer_index,
                memory_tag=_DIRECTED_GUEST_STACK_TAG,
                offset=exact_address - _DIRECTED_GUEST_STACK_BASE,
                width=width,
                value=stored_value,
                repeat_narrow=(
                    solution_ordinal % 2 == 0
                    and _directed_narrow_load_can_repeat(
                        effects, writer_index, width
                    )
                ),
            ):
                return False
            gpr_overrides.clear()
            gpr_overrides.update(candidate_gpr)
            memory_overrides.clear()
            memory_overrides.update(candidate_memory)
            return True
        if (
            exact_base is not None
            and _DIRECTED_GUEST_DATA_BASE
            <= exact_address
            < _DIRECTED_GUEST_DATA_BASE + _DIRECTED_GUEST_DATA_SIZE
        ):
            target_offset = exact_address - _DIRECTED_GUEST_DATA_BASE
            if target_offset + width > _DIRECTED_GUEST_DATA_SIZE:
                return False
            if not _directed_load_base_is_bounded(
                effects=effects,
                base_index=base_index,
                base_value=exact_base,
                index_index=index_index,
                index_contribution=index_contribution,
                before=writer_index,
                gpr_overrides=gpr_overrides,
                memory_overrides=memory_overrides,
            ):
                return False
            candidate_gpr = dict(gpr_overrides)
            candidate_memory = dict(memory_overrides)
            if not _assign_register_value(
                effects,
                writer_index,
                base_name,
                exact_base,
                candidate_gpr,
                seen,
                candidate_memory,
            ):
                return False
            if index_index is not None and not _assign_register_value(
                effects,
                writer_index,
                index_name,
                exact_index if exact_index is not None else 0,
                candidate_gpr,
                seen,
                candidate_memory,
            ):
                return False
            if not _set_directed_load_scalar(
                candidate_memory,
                effects=effects,
                writer_index=writer_index,
                memory_tag=0,
                offset=target_offset,
                width=width,
                value=stored_value,
                repeat_narrow=(
                    solution_ordinal % 2 == 0
                    and _directed_narrow_load_can_repeat(
                        effects, writer_index, width
                    )
                ),
            ):
                return False
            gpr_overrides.clear()
            gpr_overrides.update(candidate_gpr)
            memory_overrides.clear()
            memory_overrides.update(candidate_memory)
            return True
    has_local_base_writer = any(
        _effect_writes_register(effect, base_name)
        for effect in effects[:writer_index]
    )
    bound_base_value = (
        None if has_local_base_writer else gpr_overrides.get(base_index)
    )
    base_offset = _directed_gpr_base_offset(
        effects, writer_index, base_index
    )
    fixed_index = (
        _constrained_register_value(
            effects,
            writer_index,
            index_name,
            gpr_overrides,
            memory_overrides,
        )
        if index_index is not None
        else None
    )
    shifted_fixed_index = _shift_u32(
        fixed_index,
        int(address.get("shift_type", 0)),
        int(address.get("shift_value", 0)),
    )
    index_contribution = (
        shifted_fixed_index * int(address.get("scale", 1))
        if shifted_fixed_index is not None
        else 0
    )
    alias_deltas = _directed_narrow_load_word_alias_deltas(
        effects, writer_index, width
    )
    if width in {1, 2} and bound_base_value is None and alias_deltas:
        current_alignment = (
            base_offset + displacement + index_contribution
        ) % 4
        valid_alignments = tuple(
            alignment
            for alignment in range(4)
            if (width != 2 or alignment % 2 == 0)
            and all((alignment + delta) // 4 != 0 for delta in alias_deltas)
        )
        if valid_alignments:
            base_offset += (valid_alignments[0] - current_alignment) % 4
    if bool(writer.get("writeback")):
        access_adjustment = (
            0
            if bool(writer.get("post_index"))
            else displacement + index_contribution
        )
        base_value = (
            bound_base_value
            if bound_base_value is not None
            else (
                _DIRECTED_GUEST_DATA_BASE + base_offset - access_adjustment
            ) & 0xFFFF_FFFF
        )
        target_offset = (
            base_value - _DIRECTED_GUEST_DATA_BASE + access_adjustment
        )
    else:
        if index_index is not None:
            target_offset = base_offset
            base_value = (
                _DIRECTED_GUEST_DATA_BASE
                + target_offset
                - displacement
                - index_contribution
            ) & 0xFFFF_FFFF
        else:
            base_value = (
                bound_base_value
                if bound_base_value is not None
                else _DIRECTED_GUEST_DATA_BASE + base_offset
            )
            target_offset = (
                base_value - _DIRECTED_GUEST_DATA_BASE + displacement
            )
    if target_offset < 0 or target_offset + width > _DIRECTED_GUEST_DATA_SIZE:
        return False
    if not _directed_load_base_is_bounded(
        effects=effects,
        base_index=base_index,
        base_value=base_value,
        index_index=index_index,
        index_contribution=index_contribution,
        before=writer_index,
        gpr_overrides=gpr_overrides,
        memory_overrides=memory_overrides,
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
        fixed_index if fixed_index is not None else 0,
        candidate_gpr,
        seen,
        candidate_memory,
    ):
        return False
    if not _set_directed_load_scalar(
        candidate_memory,
        effects=effects,
        writer_index=writer_index,
        memory_tag=0,
        offset=target_offset,
        width=width,
        value=stored_value,
        repeat_narrow=(
            solution_ordinal % 2 == 0
            and _directed_narrow_load_can_repeat(effects, writer_index, width)
        ),
    ):
        return False
    gpr_overrides.clear()
    gpr_overrides.update(candidate_gpr)
    memory_overrides.clear()
    memory_overrides.update(candidate_memory)
    return True


def _assign_prior_store_forwarded_load(
    *,
    effects: tuple[dict[str, Any], ...],
    writer_index: int,
    target_equation: Mapping[str, Any],
    width: int,
    value: int,
    gpr_overrides: dict[int, int],
    memory_overrides: dict[int, int],
    seen: set[tuple[int, str]],
) -> bool | None:
    """Backsolve an entry-fixed load through exact earlier scalar stores."""

    if width not in {1, 2, 4}:
        return None
    target_coefficients = dict(target_equation.get("coefficients") or {})
    target_start = int(target_equation.get("constant", 0))
    target_end = target_start + width
    target_bytes = int(value).to_bytes(width, "little")
    last_writer: dict[int, tuple[int, str, int, int]] = {}
    overlap_seen = False
    store_widths = {"strb": 1, "strh": 2, "str": 4}
    for effect_index, effect in enumerate(effects[:writer_index]):
        mnemonic = str(effect.get("mnemonic", "")).lower()
        condition = _predicated_effect_condition(mnemonic)
        operation = _unpredicated_mnemonic(mnemonic, condition)
        store_width = store_widths.get(operation)
        operands = tuple(effect.get("operands") or ())
        address = next(
            (
                item
                for item in operands
                if isinstance(item, Mapping) and item.get("type") == "memory"
            ),
            None,
        )
        effect_id = effect.get("effect_id")
        if store_width is None or address is None or effect_id is None:
            continue
        equation = source_entry_address_equation(
            effects=effects,
            source_effect_id=str(effect_id),
            address=address,
        )
        if (
            not isinstance(equation, Mapping)
            or dict(equation.get("coefficients") or {}) != target_coefficients
            or equation.get("load_coefficients")
            or equation.get("load_materializations")
            or equation.get("register_materializations")
            or equation.get("state_materializations")
        ):
            continue
        store_start = int(equation.get("constant", 0))
        store_end = store_start + store_width
        overlap_start = max(target_start, store_start)
        overlap_end = min(target_end, store_end)
        if overlap_start >= overlap_end:
            continue
        overlap_seen = True
        source_register = _operand_register(operands, 0)
        if (
            condition is not None
            or bool(effect.get("writeback"))
            or source_register is None
            or store_start < target_start
            or store_end > target_end
        ):
            return False
        for address_offset in range(overlap_start, overlap_end):
            last_writer[address_offset] = (
                effect_index,
                source_register,
                store_start,
                store_width,
            )
    if not overlap_seen:
        return None
    if set(last_writer) != set(range(target_start, target_end)):
        return False
    grouped: dict[tuple[int, str, int, int], bytearray] = {}
    for address_offset, descriptor in last_writer.items():
        store_start = descriptor[2]
        store_width = descriptor[3]
        image = grouped.setdefault(descriptor, bytearray(store_width))
        image[address_offset - store_start] = target_bytes[
            address_offset - target_start
        ]
    candidate_gpr = dict(gpr_overrides)
    candidate_memory = dict(memory_overrides)
    for (effect_index, source_register, _, _), image in sorted(grouped.items()):
        if not _assign_register_value(
            effects,
            effect_index,
            source_register,
            int.from_bytes(image, "little"),
            candidate_gpr,
            seen,
            candidate_memory,
        ):
            return False
    gpr_overrides.clear()
    gpr_overrides.update(candidate_gpr)
    memory_overrides.clear()
    memory_overrides.update(candidate_memory)
    return True


def _directed_narrow_load_can_repeat(
    effects: tuple[dict[str, Any], ...], writer_index: int, width: int
) -> bool:
    """Allow scalar word fill only when no later load can share its word."""

    return not _directed_narrow_load_word_alias_deltas(
        effects, writer_index, width
    )


def _set_directed_load_scalar(
    memory_overrides: dict[int, int],
    *,
    effects: tuple[dict[str, Any], ...],
    writer_index: int,
    memory_tag: int,
    offset: int,
    width: int,
    value: int,
    repeat_narrow: bool,
) -> bool:
    """Merge a load while retaining exact byte ownership for narrow aliases."""

    tagged_offset = memory_tag + offset
    if _set_guest_data_scalar(
        memory_overrides,
        offset=tagged_offset,
        width=width,
        value=value,
        repeat_narrow=repeat_narrow,
    ):
        return True
    if width not in {1, 2} or memory_tag not in {
        0, _DIRECTED_GUEST_STACK_TAG
    }:
        return False
    aliases = _directed_narrow_load_alias_ranges(
        effects, writer_index, offset, width
    )
    if aliases is None:
        return False
    word_offset = tagged_offset & ~3
    prior_word = memory_overrides.get(word_offset)
    if prior_word is None or not aliases:
        return False
    wanted = int(value).to_bytes(width, "little")
    current_start = tagged_offset
    current_end = current_start + width
    known_ranges = tuple(
        (memory_tag + start, memory_tag + end) for start, end in aliases
    )
    merged = prior_word
    for ordinal, byte in enumerate(wanted):
        byte_offset = current_start + ordinal
        shift = (byte_offset & 3) * 8
        mask = 0xFF << shift
        bits = byte << shift
        known = any(start <= byte_offset < end for start, end in known_ranges)
        if known and (merged & mask) != bits:
            return False
        merged = (merged & ~mask) | bits
    memory_overrides[word_offset] = merged & 0xFFFF_FFFF
    return True


def _directed_narrow_load_alias_ranges(
    effects: tuple[dict[str, Any], ...],
    writer_index: int,
    offset: int,
    width: int,
) -> tuple[tuple[int, int], ...] | None:
    """Return known prior narrow byte ranges for one shared recipe word."""

    if width not in {1, 2} or not 0 <= writer_index < len(effects):
        return None
    source = effects[writer_index]
    source_mnemonic = str(source.get("mnemonic", "")).lower()
    source_operation = _unpredicated_mnemonic(
        source_mnemonic, _predicated_effect_condition(source_mnemonic)
    )
    source_address = next(
        (
            operand
            for operand in source.get("operands") or ()
            if isinstance(operand, Mapping) and operand.get("type") == "memory"
        ),
        None,
    )
    source_expression = _directed_affine_memory_expression(
        effects, writer_index, source_address
    )
    if source_operation not in {"ldrb", "ldrsb", "ldrh", "ldrsh"}:
        return None
    if source_expression is None or not isinstance(source_address, Mapping):
        return None
    if bool(source.get("writeback")):
        return None
    ranges: list[tuple[int, int]] = []
    source_coefficients, source_constant = source_expression
    load_widths = {
        "ldrb": 1,
        "ldrsb": 1,
        "ldrh": 2,
        "ldrsh": 2,
        "ldr": 4,
        "ldrd": 8,
    }
    for effect_index in range(writer_index - 1, -1, -1):
        effect = effects[effect_index]
        mnemonic = str(effect.get("mnemonic", "")).lower()
        operation = _unpredicated_mnemonic(
            mnemonic, _predicated_effect_condition(mnemonic)
        )
        prior_width = load_widths.get(operation)
        if prior_width is None or bool(effect.get("writeback")):
            continue
        address = next(
            (
                operand
                for operand in effect.get("operands") or ()
                if isinstance(operand, Mapping) and operand.get("type") == "memory"
            ),
            None,
        )
        expression = _directed_affine_memory_expression(
            effects, effect_index, address
        )
        if expression is None:
            continue
        coefficients, constant = expression
        if coefficients != source_coefficients:
            continue
        prior_offset = offset + constant - source_constant
        current_word = offset & ~3
        prior_word = prior_offset & ~3
        if prior_word != current_word:
            continue
        if prior_width >= 4:
            return None
        ranges.append((prior_offset, prior_offset + prior_width))
    return tuple(ranges)


def _directed_narrow_load_word_alias_deltas(
    effects: tuple[dict[str, Any], ...], writer_index: int, width: int
) -> tuple[int, ...]:
    """Find nearby later narrow-load offsets under one affine address shape."""

    if width not in {1, 2} or not 0 <= writer_index < len(effects):
        return ()
    source = effects[writer_index]
    source_mnemonic = _unpredicated_mnemonic(
        str(source.get("mnemonic", "")).lower(),
        _predicated_effect_condition(str(source.get("mnemonic", "")).lower()),
    )
    source_address = next(
        (
            operand
            for operand in source.get("operands") or ()
            if isinstance(operand, Mapping) and operand.get("type") == "memory"
        ),
        None,
    )
    if source_mnemonic not in {"ldrb", "ldrsb", "ldrh", "ldrsh"}:
        return ()
    if not isinstance(source_address, Mapping):
        return ()
    source_base = str(source_address.get("base", "")).lower()
    prior_base_writer = next(
        (
            index
            for index in range(writer_index - 1, -1, -1)
            if _effect_writes_register(effects[index], source_base)
        ),
        None,
    )
    if prior_base_writer is not None:
        prior_mnemonic = str(
            effects[prior_base_writer].get("mnemonic", "")
        ).lower()
        prior_operation = _unpredicated_mnemonic(
            prior_mnemonic, _predicated_effect_condition(prior_mnemonic)
        )
        if prior_operation in {"ldr", "ldrb", "ldrsb", "ldrh", "ldrsh", "ldrd"}:
            return ()
    source_expression = _directed_affine_memory_expression(
        effects, writer_index, source_address
    )
    if source_expression is None:
        return ()
    deltas: list[int] = []
    narrow_loads = {"ldrb", "ldrsb", "ldrh", "ldrsh"}
    source_coefficients, source_constant = source_expression
    for effect_index in range(writer_index + 1, len(effects)):
        effect = effects[effect_index]
        mnemonic = str(effect.get("mnemonic", "")).lower()
        operation = _unpredicated_mnemonic(
            mnemonic, _predicated_effect_condition(mnemonic)
        )
        if operation not in narrow_loads:
            continue
        address = next(
            (
                operand
                for operand in effect.get("operands") or ()
                if isinstance(operand, Mapping) and operand.get("type") == "memory"
            ),
            None,
        )
        expression = _directed_affine_memory_expression(
            effects, effect_index, address
        )
        if expression is None:
            continue
        coefficients, constant = expression
        if coefficients != source_coefficients:
            continue
        delta = constant - source_constant
        if 0 < abs(delta) < 4:
            deltas.append(delta)
    return tuple(sorted(set(deltas)))


def _directed_affine_memory_expression(
    effects: tuple[dict[str, Any], ...], before: int, address: Any
) -> tuple[tuple[tuple[str, int], ...], int] | None:
    """Build a small exact affine address expression for load-shape matching."""

    if not isinstance(address, Mapping) or address.get("type") != "memory":
        return None
    base = _directed_affine_register_expression(
        effects, before, str(address.get("base", "")), frozenset()
    )
    if base is None:
        return None
    index_name = str(address.get("index") or "")
    index = (
        ({}, 0)
        if not index_name
        else _directed_affine_register_expression(
            effects, before, index_name, frozenset()
        )
    )
    if index is None:
        return None
    shift_type = int(address.get("shift_type", 0))
    shift_value = int(address.get("shift_value", 0))
    if shift_type not in {0, 2} or not 0 <= shift_value < 32:
        return None
    index_coefficients, index_constant = index
    multiplier = 1 << shift_value if shift_type == 2 else 1
    scale = int(address.get("scale", 1))
    base_coefficients, base_constant = base
    coefficients = dict(base_coefficients)
    for name, coefficient in index_coefficients:
        coefficients[name] = coefficients.get(name, 0) + coefficient * multiplier * scale
    return (
        tuple(sorted((name, coefficient) for name, coefficient in coefficients.items() if coefficient)),
        base_constant + index_constant * multiplier * scale
        + int(address.get("displacement", 0)),
    )


def _directed_affine_register_expression(
    effects: tuple[dict[str, Any], ...],
    before: int,
    register: str,
    seen: frozenset[tuple[int, str]],
) -> tuple[tuple[tuple[str, int], ...], int] | None:
    """Resolve only register arithmetic needed to compare nearby load addresses."""

    normalized = register.lower()
    marker = (before, normalized)
    if marker in seen:
        return None
    writer_index = _last_register_writer_index(effects, before, normalized)
    if writer_index is None:
        return ((normalized, 1),), 0
    writer = effects[writer_index]
    mnemonic = str(writer.get("mnemonic", "")).lower()
    predicate = _predicated_effect_condition(mnemonic)
    operation = _unpredicated_mnemonic(mnemonic, predicate)
    operands = tuple(writer.get("operands") or ())
    next_seen = seen | {marker}
    if operation in {"mov", "movs"}:
        source = _operand_register(operands, 1)
        if source is not None:
            return _directed_affine_register_expression(
                effects, writer_index, source, next_seen
            )
        immediate = _operand_immediate(operands, 1)
        if immediate is not None:
            return (), immediate & 0xFFFF_FFFF
        return None
    if not operation.startswith(("add", "sub", "rsb")):
        return None
    source = _operand_register(operands, 1)
    if source is None:
        return None
    left = _directed_affine_register_expression(
        effects, writer_index, source, next_seen
    )
    if left is None:
        return None
    immediate = _operand_immediate(operands, 2)
    if immediate is not None:
        coefficients, constant = left
        adjustment = immediate if operation.startswith("add") else -immediate
        if operation.startswith("rsb"):
            return None
        return coefficients, constant + adjustment
    right = _operand_register(operands, 2)
    if right is None:
        return None
    shift_type, shift_value = _operand_shift(operands, 2)
    if shift_type not in {0, 2} or not 0 <= shift_value < 32:
        return None
    right_expression = _directed_affine_register_expression(
        effects, writer_index, right, next_seen
    )
    if right_expression is None:
        return None
    left_coefficients, left_constant = left
    right_coefficients, right_constant = right_expression
    multiplier = 1 << shift_value if shift_type == 2 else 1
    sign = -1 if operation.startswith("sub") else 1
    if operation.startswith("rsb"):
        left_coefficients, right_coefficients = (
            right_coefficients,
            left_coefficients,
        )
        left_constant, right_constant = right_constant, left_constant
        sign = -1
    coefficients = dict(left_coefficients)
    for name, coefficient in right_coefficients:
        coefficients[name] = coefficients.get(name, 0) + sign * coefficient * multiplier
    return (
        tuple(sorted((name, coefficient) for name, coefficient in coefficients.items() if coefficient)),
        left_constant + sign * right_constant * multiplier,
    )


def _immutable_elf_load_value(
    *,
    writer: Mapping[str, Any],
    address: Mapping[str, Any],
    width: int,
) -> int | None:
    """Resolve one read-only ARM/Thumb PC-relative scalar load exactly."""

    if (
        str(address.get("base", "")).lower() != "pc"
        or address.get("index") is not None
        or bool(writer.get("writeback"))
        or int(address.get("scale", 1)) != 1
        or int(address.get("shift_type", 0)) != 0
        or int(address.get("shift_value", 0)) != 0
    ):
        return None
    architectural_pc = _architectural_pc_value(writer)
    if architectural_pc is None:
        return None
    exact_address = (
        architectural_pc + int(address.get("displacement", 0))
    ) & 0xFFFF_FFFF
    return _immutable_elf_value_at(
        writer=writer,
        address=exact_address,
        width=width,
    )


def _immutable_elf_value_at(
    *,
    writer: Mapping[str, Any],
    address: int,
    width: int,
) -> int | None:
    """Read one exact scalar from the source's non-writable file image."""

    immutable = next(
        (
            data[address - int(start):address - int(start) + width]
            for start, data in (writer.get("directed_immutable_elf_regions") or ())
            if int(start) <= address
            and address + width <= int(start) + len(data)
        ),
        None,
    )
    if immutable is None:
        return None
    loaded = int.from_bytes(immutable, "little")
    mnemonic = str(writer.get("mnemonic", "")).lower()
    if mnemonic in {"ldrsb", "ldrsh"} and loaded & (1 << (width * 8 - 1)):
        loaded |= ~((1 << (width * 8)) - 1)
    return loaded & 0xFFFF_FFFF


def _set_guest_data_scalar(
    memory_overrides: dict[int, int],
    *,
    offset: int,
    width: int,
    value: int,
    repeat_narrow: bool = True,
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
            and (memory_overrides[word_offset] & mask) != (bits & mask)
        ):
            return False
    for word_offset, (_, bits) in updates.items():
        if word_offset in memory_overrides:
            continue
        # Recipe memory is word-granular.  Fill otherwise unconstrained bytes
        # with the same narrow scalar so later adjacent byte/halfword loads can
        # share the word without treating implicit zero fill as a constraint.
        fill = (
            (value & 0xFF) * 0x01010101
            if width == 1 and repeat_narrow
            else (value & 0xFFFF) * 0x00010001
            if width == 2 and offset % 2 == 0 and repeat_narrow
            else bits
        )
        memory_overrides[word_offset] = fill & 0xFFFF_FFFF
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
    for effect_index, effect in enumerate(
        effects[after + 1 :], start=after + 1
    ):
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
                or int(operand.get("shift_type", 0)) not in {0, 1, 2, 3, 4}
                or not 0 <= int(operand.get("shift_value", 0)) < 32
                or bool(effect.get("writeback"))
            ):
                return None
            base_offset = (
                _DIRECTED_VLDR_BASE_OFFSET
                if str(effect.get("mnemonic", "")).lower() == "vldr"
                else _directed_gpr_base_offset(
                    effects, effect_index, base_index
                )
            )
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
    index_contribution: int | None = None,
    before: int | None = None,
    gpr_overrides: Mapping[int, int] | None = None,
    memory_overrides: Mapping[int, int] | None = None,
) -> bool:
    """Require every memory use of a retargeted GPR to remain guest-local."""

    end = len(effects) if before is None else before + 1
    start = 0
    if before is not None:
        base_name = f"r{base_index}"
        prior_writer = _last_register_writer_index(effects, before, base_name)
        start = 0 if prior_writer is None else prior_writer + 1
    current_base = base_value
    region_base = (
        _DIRECTED_GUEST_STACK_BASE
        if _DIRECTED_GUEST_STACK_BASE
        <= base_value
        < _DIRECTED_GUEST_STACK_BASE + _DIRECTED_GUEST_DATA_SIZE
        else _DIRECTED_GUEST_DATA_BASE
    )
    for effect_index, effect in enumerate(effects[start:end], start=start):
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
                if index_index is not None and operand_base == index_index:
                    # A shared index register is harmless: its scalar value
                    # participates in each bounded address independently.
                    # Only reject a reuse as another memory base, where the
                    # pointer retargeting would need a separate proof.
                    return False
                continue
            if (
                int(operand.get("scale", 1)) not in {-1, 1}
                or int(operand.get("shift_type", 0)) not in {0, 1, 2, 3, 4}
                or not 0 <= int(operand.get("shift_value", 0)) < 32
            ):
                return False
            index_value = 0
            if operand_index == index_index and index_contribution is not None:
                index_value = index_contribution
            elif operand_index is not None and operand_index != index_index:
                constant_index = _constant_register_value(
                    effects,
                    effect_index,
                    str(operand.get("index") or ""),
                    set(),
                )
                if constant_index is None:
                    constant_index = _constrained_register_value(
                        effects,
                        effect_index,
                        str(operand.get("index") or ""),
                        gpr_overrides or {},
                        memory_overrides,
                    )
                shifted_index = _shift_u32(
                    constant_index,
                    int(operand.get("shift_type", 0)),
                    int(operand.get("shift_value", 0)),
                )
                if shifted_index is None:
                    return False
                index_value = shifted_index * int(operand.get("scale", 1))
            displacement = int(operand.get("displacement", 0))
            access_base = (
                current_base
                if bool(effect.get("post_index"))
                else (current_base + displacement + index_value) & 0xFFFF_FFFF
            )
            offset = (
                access_base
                - region_base
            )
            if offset < 0 or offset + access_size > _DIRECTED_GUEST_DATA_SIZE:
                return False
            if bool(effect.get("writeback")):
                current_base = (current_base + displacement) & 0xFFFF_FFFF
    return True


def _register_depends_on_pc_literal(
    effects: tuple[dict[str, Any], ...],
    before: int,
    register: str,
    seen: set[tuple[int, str]],
) -> bool:
    """Detect a bounded value chain rooted in an exact PC-relative load."""

    normalized = register.lower()
    marker = (before, normalized)
    if marker in seen:
        return False
    if normalized == "pc":
        return False
    writer_index = _last_register_writer_index(effects, before, normalized)
    if writer_index is None:
        return False
    writer = effects[writer_index]
    operands = tuple(writer.get("operands") or ())
    memory = next(
        (
            item
            for item in operands
            if isinstance(item, Mapping) and item.get("type") == "memory"
        ),
        None,
    )
    if isinstance(memory, Mapping):
        if str(memory.get("base", "")).lower() == "pc":
            return True
        dependencies = [str(memory.get("base", ""))]
        if memory.get("index") is not None:
            dependencies.append(str(memory.get("index")))
    else:
        dependencies = [
            str(item.get("name", ""))
            for item in operands[1:]
            if isinstance(item, Mapping) and item.get("type") == "register"
        ]
    return any(
        dependency
        and _register_depends_on_pc_literal(
            effects,
            writer_index,
            dependency,
            seen | {marker},
        )
        for dependency in dependencies
    )


def _architectural_pc_value(effect: Mapping[str, Any]) -> int | None:
    """Return the fixed architectural PC read by one ARM/Thumb instruction."""

    try:
        guest_pc = int(str(effect["guest_pc"]), 0)
    except (KeyError, TypeError, ValueError):
        return None
    isa_state = str(effect.get("isa_state", ""))
    if isa_state == "arm":
        return (guest_pc + 8) & 0xFFFF_FFFF
    if isa_state == "thumb":
        return (guest_pc + 4) & ~3 & 0xFFFF_FFFF
    return None


def _constant_register_value(
    effects: tuple[dict[str, Any], ...],
    before: int,
    register: str,
    seen: set[tuple[int, str]],
) -> int | None:
    """Return a register's exact value when its local writer proves one."""

    normalized = register.lower()
    if normalized == "pc":
        return (
            _architectural_pc_value(effects[before])
            if 0 <= before < len(effects)
            else None
        )
    if (before, normalized) in seen:
        return None
    writer_index = _last_register_writer_index(effects, before, normalized)
    if writer_index is None:
        return None
    writer = effects[writer_index]
    immutable_literal = writer.get("directed_immutable_literal_value")
    if isinstance(immutable_literal, int):
        return immutable_literal & 0xFFFF_FFFF
    operands = tuple(writer.get("operands") or ())
    mnemonic = str(writer.get("mnemonic", "")).lower()
    if mnemonic in {"ldr", "ldrb", "ldrsb", "ldrh", "ldrsh"}:
        width = {
            "ldrb": 1,
            "ldrsb": 1,
            "ldrh": 2,
            "ldrsh": 2,
            "ldr": 4,
        }[mnemonic]
        address = next(
            (
                item
                for item in operands
                if isinstance(item, Mapping) and item.get("type") == "memory"
            ),
            None,
        )
        if isinstance(address, Mapping):
            loaded = _immutable_elf_load_value(
                writer=writer,
                address=address,
                width=width,
            )
            if loaded is not None:
                return loaded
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
    if mnemonic in {
        "lsl", "lsls", "lsr", "lsrs", "asr", "asrs", "ror", "rors",
    }:
        source = _operand_register(operands, 1)
        if source is None:
            return None
        shift_type, shift_value = _operand_shift(operands, 1)
        if shift_value == 0:
            explicit_amount = _operand_immediate(operands, 2)
            if explicit_amount is None:
                return None
            shift_type = {
                "asr": 1,
                "asrs": 1,
                "lsl": 2,
                "lsls": 2,
                "lsr": 3,
                "lsrs": 3,
                "ror": 4,
                "rors": 4,
            }[mnemonic]
            shift_value = explicit_amount
        prior = _constant_register_value(
            effects,
            writer_index,
            source,
            seen | {(before, normalized)},
        )
        return _shift_u32(prior, shift_type, shift_value)
    if mnemonic.startswith(("add", "sub", "rsb")):
        left_name = _operand_register(operands, 1)
        right_name = _operand_register(operands, 2)
        right_immediate = _operand_immediate(operands, 2)
        left = (
            _constant_register_value(
                effects,
                writer_index,
                left_name,
                seen | {(before, normalized)},
            )
            if left_name is not None
            else None
        )
        right = (
            right_immediate
            if right_immediate is not None
            else _constant_register_value(
                effects,
                writer_index,
                right_name,
                seen | {(before, normalized)},
            )
            if right_name is not None
            else None
        )
        if left is not None and right is not None:
            return (
                left + right
                if mnemonic.startswith("add")
                else right - left
                if mnemonic.startswith("rsb")
                else left - right
            ) & 0xFFFF_FFFF
    return None


def _register_producer_boundary_values(
    effects: tuple[dict[str, Any], ...], before: int, register: str
) -> set[int]:
    """Expose constants that bound a local producer's attainable results."""

    writer_index = _last_register_writer_index(effects, before, register)
    if writer_index is None:
        return set()
    writer = effects[writer_index]
    operands = tuple(writer.get("operands") or ())
    values: set[int] = set()
    memory_operand = next(
        (
            operand
            for operand in operands
            if isinstance(operand, Mapping) and operand.get("type") == "memory"
        ),
        None,
    )
    register_index = _arm_gpr_index(register)
    if (
        register_index is not None
        and bool(writer.get("writeback"))
        and isinstance(memory_operand, Mapping)
        and str(memory_operand.get("base", "")).lower() == register.lower()
    ):
        index_name = str(memory_operand.get("index") or "").lower()
        index_value = (
            0
            if not index_name
            else _constant_register_value(
                effects, writer_index, index_name, set()
            )
        )
        shifted_index = _shift_u32(
            index_value,
            int(memory_operand.get("shift_type", 0)),
            int(memory_operand.get("shift_value", 0)),
        )
        if shifted_index is not None:
            update = (
                int(memory_operand.get("displacement", 0))
                + shifted_index * int(memory_operand.get("scale", 1))
            )
            generated_result = (
                _DIRECTED_GUEST_DATA_BASE
                + _directed_gpr_base_offset(
                    effects, writer_index, register_index
                )
                + (update if bool(writer.get("post_index")) else 0)
            ) & 0xFFFF_FFFF
            values.update(
                {
                    generated_result,
                    (generated_result - 1) & 0xFFFF_FFFF,
                    (generated_result + 1) & 0xFFFF_FFFF,
                }
            )
    for operand_index in range(1, len(operands)):
        shift_type, shift_value = _operand_shift(operands, operand_index)
        if shift_type == 2 and 0 < shift_value < 32:
            quantum = 1 << shift_value
            values.update(
                {quantum, (quantum - 1) & 0xFFFF_FFFF, quantum + 1}
            )
        immediate = _operand_immediate(operands, operand_index)
        source = _operand_register(operands, operand_index)
        constant = (
            immediate
            if immediate is not None
            else _constant_register_value(
                effects, writer_index, source, set()
            )
            if source is not None
            else None
        )
        if constant is None:
            continue
        constant &= 0xFFFF_FFFF
        values.update(
            {
                constant,
                constant & -constant & 0xFFFF_FFFF,
                (~constant) & 0xFFFF_FFFF,
            }
        )
    return values


def _future_register_comparison_boundary_values(
    effects: tuple[dict[str, Any], ...], after: int, register: str
) -> set[int]:
    """Expose later compare constants while the same register stays live."""

    values: set[int] = set()
    derived: dict[str, tuple[str, int]] = {}
    for effect_index, effect in enumerate(effects[after + 1 :], start=after + 1):
        if _effect_writes_register(effect, register):
            break
        mnemonic = str(effect.get("mnemonic", "")).lower()
        predicate = _predicated_effect_condition(mnemonic)
        operation = mnemonic[:-2] if predicate is not None else mnemonic
        operands = tuple(effect.get("operands") or ())
        destination = _operand_register(operands, 0)
        source = _operand_register(operands, 1)
        transform_immediate = _operand_immediate(operands, 2)
        if (
            destination is not None
            and source == register.lower()
            and transform_immediate is not None
            and operation.startswith(("add", "sub", "rsb"))
        ):
            derived[destination] = (operation, transform_immediate)
            continue
        if operation not in {"cmp", "cmn", "tst", "teq"}:
            continue
        immediate = None
        counterpart = None
        if _operand_register(operands, 0) == register.lower():
            immediate = _operand_immediate(operands, 1)
            counterpart = _operand_register(operands, 1)
        elif _operand_register(operands, 1) == register.lower():
            immediate = _operand_immediate(operands, 0)
            counterpart = _operand_register(operands, 0)
        else:
            compared = _operand_register(operands, 0)
            compared_immediate = _operand_immediate(operands, 1)
            transform = derived.get(compared or "")
            if transform is not None and compared_immediate is not None:
                transform_operation, transform_value = transform
                immediate = (
                    compared_immediate - transform_value
                    if transform_operation.startswith("add")
                    else compared_immediate + transform_value
                    if transform_operation.startswith("sub")
                    else transform_value - compared_immediate
                ) & 0xFFFF_FFFF
        if immediate is None and counterpart is not None:
            immediate = _constrained_register_value(
                effects, effect_index, counterpart, {}
            )
        if immediate is None:
            continue
        immediate &= 0xFFFF_FFFF
        values.update(
            {
                immediate,
                (immediate - 1) & 0xFFFF_FFFF,
                (immediate + 1) & 0xFFFF_FFFF,
            }
        )
    return values


def _future_shared_load_comparison_boundary_values(
    effects: tuple[dict[str, Any], ...], before: int, register: str
) -> set[int]:
    """Expose thresholds for a later load of the same bounded memory word."""

    source_load_index = _last_register_writer_index(effects, before, register)
    if source_load_index is None:
        return set()
    source = effects[source_load_index]
    source_mnemonic = str(source.get("mnemonic", "")).lower()
    load_width = {
        "ldrb": 1,
        "ldrsb": 1,
        "ldrh": 2,
        "ldrsh": 2,
        "ldr": 4,
    }.get(source_mnemonic)
    source_address = next(
        (
            operand
            for operand in source.get("operands") or ()
            if isinstance(operand, Mapping) and operand.get("type") == "memory"
        ),
        None,
    )
    if load_width is None or not isinstance(source_address, Mapping):
        return set()
    dependencies = {
        str(source_address.get("base", "")).lower(),
        str(source_address.get("index") or "").lower(),
    } - {""}
    signature = (
        str(source_address.get("base", "")).lower(),
        str(source_address.get("index") or "").lower() or None,
        int(source_address.get("displacement", 0)),
        int(source_address.get("scale", 1)),
        int(source_address.get("shift_type", 0)),
        int(source_address.get("shift_value", 0)),
    )
    values: set[int] = set()
    load_mnemonics = {"ldr", "ldrb", "ldrsb", "ldrh", "ldrsh"}
    for effect_index in range(source_load_index + 1, len(effects)):
        effect = effects[effect_index]
        if any(_effect_writes_register(effect, dependency) for dependency in dependencies):
            break
        mnemonic = str(effect.get("mnemonic", "")).lower()
        if mnemonic not in load_mnemonics:
            continue
        width = {
            "ldrb": 1,
            "ldrsb": 1,
            "ldrh": 2,
            "ldrsh": 2,
            "ldr": 4,
        }[mnemonic]
        address = next(
            (
                operand
                for operand in effect.get("operands") or ()
                if isinstance(operand, Mapping) and operand.get("type") == "memory"
            ),
            None,
        )
        if not isinstance(address, Mapping):
            continue
        candidate_signature = (
            str(address.get("base", "")).lower(),
            str(address.get("index") or "").lower() or None,
            int(address.get("displacement", 0)),
            int(address.get("scale", 1)),
            int(address.get("shift_type", 0)),
            int(address.get("shift_value", 0)),
        )
        if width != load_width or candidate_signature != signature:
            continue
        destination = _operand_register(tuple(effect.get("operands") or ()), 0)
        if destination is None:
            continue
        for later in effects[effect_index + 1 :]:
            if _effect_writes_register(later, destination):
                break
            operation = str(later.get("mnemonic", "")).lower()
            predicate = _predicated_effect_condition(operation)
            operation = _unpredicated_mnemonic(operation, predicate)
            if operation not in {"cmp", "cmn", "tst", "teq"}:
                continue
            operands = tuple(later.get("operands") or ())
            immediate = (
                _operand_immediate(operands, 1)
                if _operand_register(operands, 0) == destination
                else _operand_immediate(operands, 0)
                if _operand_register(operands, 1) == destination
                else None
            )
            if immediate is not None:
                immediate &= 0xFFFF_FFFF
                values.update(
                    {
                        immediate,
                        (immediate - 1) & 0xFFFF_FFFF,
                        (immediate + 1) & 0xFFFF_FFFF,
                    }
                )
            break
    return values


def _future_transformed_comparison_input_values(
    effects: tuple[dict[str, Any], ...], after: int, register: str
) -> set[int]:
    """Invert one exact self-extract before a later immediate comparison."""

    normalized = register.lower()
    transform: tuple[int, int] | None = None
    result: set[int] = set()
    for effect in effects[after + 1 :]:
        mnemonic = str(effect.get("mnemonic", "")).lower()
        operands = tuple(effect.get("operands") or ())
        if _effect_writes_register(effect, normalized):
            destination = _operand_register(operands, 0)
            source = _operand_register(operands, 1)
            if mnemonic == "ubfx" and destination == normalized and source == normalized:
                lsb = _operand_immediate(operands, 2)
                width = _operand_immediate(operands, 3)
                if lsb is None or width is None or not 0 < width <= 32 - lsb:
                    return set()
                transform = (lsb, width)
                continue
            return set()
        if transform is None or mnemonic not in {"cmp", "cmn", "tst", "teq"}:
            continue
        if _operand_register(operands, 0) != normalized:
            continue
        immediate = _operand_immediate(operands, 1)
        if immediate is None:
            continue
        lsb, width = transform
        result = set()
        for output in (immediate - 1, immediate, immediate + 1):
            if 0 <= output < 1 << width:
                result.add((output << lsb) & 0xFFFF_FFFF)
    return result


def _narrow_transform_boundary_values(
    effects: tuple[dict[str, Any], ...], before: int
) -> set[int]:
    """Expose exact byte/halfword sign and zero-extension boundaries."""

    values: set[int] = set()
    for effect in effects[:before]:
        mnemonic = _unpredicated_mnemonic(
            str(effect.get("mnemonic", "")).lower(),
            _predicated_effect_condition(str(effect.get("mnemonic", "")).lower()),
        )
        if mnemonic not in {"uxtb", "uxth", "sxtb", "sxth"}:
            continue
        width = 8 if mnemonic.endswith("b") else 16
        values.update(
            {
                (1 << (width - 1)) - 1,
                1 << (width - 1),
                (1 << width) - 1,
                1 << width,
            }
        )
    return {value & 0xFFFF_FFFF for value in values}


def _future_register_comparison_preferred_value(
    effects: tuple[dict[str, Any], ...], after: int, register: str
) -> int | None:
    """Return the nearest later compare constant for one still-live register."""

    normalized = register.lower()
    for effect in effects[after + 1 :]:
        if _effect_writes_register(effect, normalized):
            return None
        mnemonic = str(effect.get("mnemonic", "")).lower()
        predicate = _predicated_effect_condition(mnemonic)
        operation = _unpredicated_mnemonic(mnemonic, predicate)
        if operation not in {"cmp", "cmn", "tst", "teq"}:
            continue
        operands = tuple(effect.get("operands") or ())
        if _operand_register(operands, 0) == normalized:
            immediate = _operand_immediate(operands, 1)
        elif _operand_register(operands, 1) == normalized:
            immediate = _operand_immediate(operands, 0)
        else:
            immediate = None
        if immediate is not None:
            return immediate & 0xFFFF_FFFF
    return None


def _constrained_register_value(
    effects: tuple[dict[str, Any], ...],
    before: int,
    register: str,
    overrides: Mapping[int, int],
    memory_overrides: Mapping[int, int] | None = None,
    seen: frozenset[tuple[int, str]] = frozenset(),
) -> int | None:
    """Return a local constant or an already-bound live-in register value."""

    marker = (before, register.lower())
    if marker in seen:
        return None
    if register.lower() == "sp" and not any(
        _effect_writes_register(effect, "sp") for effect in effects[:before]
    ):
        return _DIRECTED_GUEST_STACK_POINTER
    constant = _constant_register_value(effects, before, register, set())
    if constant is not None:
        return constant
    writer_index = _last_register_writer_index(effects, before, register)
    index = _arm_gpr_index(register)
    if writer_index is not None:
        writer = effects[writer_index]
        operands = tuple(writer.get("operands") or ())
        mnemonic = str(writer.get("mnemonic", "")).lower()
        source = _operand_register(operands, 1)
        immediate = _operand_immediate(operands, 2)
        next_seen = seen | {marker}
        if mnemonic in {"mov", "movs"} and source is not None:
            return _constrained_register_value(
                effects,
                writer_index,
                source,
                overrides,
                memory_overrides,
                next_seen,
            )
        if mnemonic.startswith(("add", "sub", "rsb")) and source is not None and immediate is not None:
            prior = _constrained_register_value(
                effects,
                writer_index,
                source,
                overrides,
                memory_overrides,
                next_seen,
            )
            if prior is not None:
                return (
                    prior + immediate
                    if mnemonic.startswith("add")
                    else immediate - prior
                    if mnemonic.startswith("rsb")
                    else prior - immediate
                ) & 0xFFFF_FFFF
        right = _operand_register(operands, 2)
        if (
            mnemonic.startswith(("add", "sub", "rsb"))
            and source is not None
            and right is not None
        ):
            left_value = _constrained_register_value(
                effects,
                writer_index,
                source,
                overrides,
                memory_overrides,
                next_seen,
            )
            right_value = _constrained_register_value(
                effects,
                writer_index,
                right,
                overrides,
                memory_overrides,
                next_seen,
            )
            shift_type, shift_value = _operand_shift(operands, 2)
            shifted_right = _shift_u32(right_value, shift_type, shift_value)
            if left_value is not None and shifted_right is not None:
                return (
                    left_value + shifted_right
                    if mnemonic.startswith("add")
                    else shifted_right - left_value
                    if mnemonic.startswith("rsb")
                    else left_value - shifted_right
                ) & 0xFFFF_FFFF
        if (
            mnemonic in {"ldr", "ldrb", "ldrsb", "ldrh", "ldrsh"}
            and memory_overrides is not None
        ):
            address = next(
                (
                    item
                    for item in operands
                    if isinstance(item, Mapping) and item.get("type") == "memory"
                ),
                None,
            )
            if isinstance(address, Mapping) and not bool(writer.get("writeback")):
                width = {
                    "ldrb": 1,
                    "ldrsb": 1,
                    "ldrh": 2,
                    "ldrsh": 2,
                    "ldr": 4,
                }[mnemonic]
                base_name = str(address.get("base", "")).lower()
                if base_name == "pc":
                    loaded = _immutable_elf_load_value(
                        writer=writer,
                        address=address,
                        width=width,
                    )
                    if loaded is not None:
                        return loaded
                    return None
                base = (
                    _DIRECTED_GUEST_STACK_POINTER
                    if base_name == "sp"
                    else _constrained_register_value(
                        effects,
                        writer_index,
                        base_name,
                        overrides,
                        memory_overrides,
                        next_seen,
                    )
                )
                index_name = str(address.get("index") or "").lower()
                index_value = (
                    0
                    if not index_name
                    else _constrained_register_value(
                        effects,
                        writer_index,
                        index_name,
                        overrides,
                        memory_overrides,
                        next_seen,
                    )
                )
                shifted_index = _shift_u32(
                    index_value,
                    int(address.get("shift_type", 0)),
                    int(address.get("shift_value", 0)),
                )
                if base is not None and shifted_index is not None:
                    absolute = (
                        base + int(address.get("displacement", 0))
                        + shifted_index * int(address.get("scale", 1))
                    ) & 0xFFFF_FFFF
                    immutable = _immutable_elf_value_at(
                        writer=writer,
                        address=absolute,
                        width=width,
                    )
                    if immutable is not None:
                        return immutable
                    tagged_offsets: list[int] = []
                    if base_name == "sp":
                        tagged_offsets.append(
                            _DIRECTED_GUEST_STACK_TAG
                            + absolute
                            - _DIRECTED_GUEST_STACK_BASE
                        )
                    if (
                        _DIRECTED_GUEST_DATA_BASE
                        <= absolute
                        < _DIRECTED_GUEST_DATA_BASE + _DIRECTED_GUEST_DATA_SIZE
                    ):
                        tagged_offsets.append(
                            absolute - _DIRECTED_GUEST_DATA_BASE
                        )
                    tagged_offsets.append(_DIRECTED_ELF_MEMORY_TAG + absolute)
                    mask = (1 << (width * 8)) - 1
                    for tagged in tagged_offsets:
                        word_offset = tagged & ~3
                        word = memory_overrides.get(word_offset)
                        shift = (tagged & 3) * 8
                        if word is None or shift + width * 8 > 32:
                            continue
                        loaded = (word >> shift) & mask
                        if (
                            mnemonic in {"ldrsb", "ldrsh"}
                            and loaded & (1 << (width * 8 - 1))
                        ):
                            loaded |= ~mask
                        return loaded & 0xFFFF_FFFF
        return None
    if index is None:
        return None
    if index in overrides:
        return overrides[index]
    used_as_prior_base = any(
        isinstance(operand, Mapping)
        and operand.get("type") == "memory"
        and _arm_gpr_index(str(operand.get("base", ""))) == index
        for effect in effects[:before]
        for operand in effect.get("operands") or ()
    )
    if used_as_prior_base:
        base_value = _DIRECTED_GUEST_DATA_BASE + _directed_gpr_base_offset(
            effects, before, index
        )
        if _directed_load_base_is_bounded(
            effects=effects,
            base_index=index,
            base_value=base_value,
            before=before - 1,
            gpr_overrides=overrides,
            memory_overrides=memory_overrides,
        ):
            return base_value
    return None


def _directed_gpr_base_offset(
    effects: tuple[dict[str, Any], ...], before: int, base_index: int
) -> int:
    """Allocate distinct bounded subslots for separate base-register lifetimes."""

    base_name = f"r{base_index}"
    writer_index = _last_register_writer_index(effects, before, base_name)
    load_mnemonics = {"ldr", "ldrb", "ldrh", "ldrd"}
    lifetime_offset = 0
    if (
        writer_index is not None
        and str(effects[writer_index].get("mnemonic", "")).lower()
        in load_mnemonics
    ):
        # Use the loaded-pointer lifetime ordinal, rather than the instruction
        # index or every scalar load into this register.  Only a load whose
        # result is subsequently used as a memory base owns a pointer slot.
        writer_indices = (
            effects.register_writers(base_name)
            if isinstance(effects, _DirectedEffects)
            else tuple(
                candidate
                for candidate in range(len(effects))
                if _effect_writes_register(effects[candidate], base_name)
            )
        )
        pointer_writers = []
        for writer_ordinal, candidate in enumerate(writer_indices):
            if candidate > writer_index:
                break
            if (
                str(effects[candidate].get("mnemonic", "")).lower()
                not in load_mnemonics
            ):
                continue
            next_writer = (
                writer_indices[writer_ordinal + 1]
                if writer_ordinal + 1 < len(writer_indices)
                else len(effects)
            )
            if any(
                isinstance(operand, Mapping)
                and operand.get("type") == "memory"
                and _arm_gpr_index(str(operand.get("base", ""))) == base_index
                # A load may consume the old base and replace the same
                # register in one instruction, so include the next writer's
                # read operands in the lifetime.
                for effect in effects[candidate + 1 : next_writer + 1]
                for operand in effect.get("operands") or ()
            ):
                pointer_writers.append(candidate)
        lifetime_ordinal = (
            pointer_writers.index(writer_index) + 1
            if writer_index in pointer_writers
            else 0
        )
        lifetime_offset = min(lifetime_ordinal, 15) * 0x100
    return (base_index + 1) * _DIRECTED_GPR_LOAD_SLOT_STRIDE + lifetime_offset


def _effect_writes_register(effect: Mapping[str, Any], register: str) -> bool:
    target_index = _arm_gpr_index(register)
    for item in effect.get("register_writes", ()):
        name = str(item).lower()
        if name == register.lower():
            return True
        if target_index is not None and _arm_gpr_index(name) == target_index:
            return True
    return False


def _last_register_writer_index(
    effects: tuple[dict[str, Any], ...], before: int, register: str
) -> int | None:
    if isinstance(effects, _DirectedEffects):
        return effects.last_register_writer(before, register)
    normalized = register.lower()
    return next(
        (
            candidate
            for candidate in range(before - 1, -1, -1)
            if _effect_writes_register(effects[candidate], normalized)
        ),
        None,
    )


def _last_flag_writer_index(
    effects: tuple[dict[str, Any], ...], before: int
) -> int | None:
    if isinstance(effects, _DirectedEffects):
        return effects.last_flag_writer(before)
    return next(
        (
            candidate
            for candidate in range(before - 1, -1, -1)
            if _effect_writes_flags(effects[candidate])
        ),
        None,
    )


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
    normalized = {
        "sb": "r9", "sl": "r10", "fp": "r11", "ip": "r12", "lr": "r14",
    }.get(
        name.lower(), name.lower()
    )
    if normalized.startswith("r") and normalized[1:].isdigit():
        value = int(normalized[1:])
        return value if 0 <= value <= 14 and value != 13 else None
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
