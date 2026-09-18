"""Shared plans and boundary contracts for pluggable translation engines."""

from __future__ import annotations

from abc import ABC, abstractmethod
from copy import deepcopy
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from .abi import IMPORT_LOWERINGS
from .address_profile import plan_address_profile, resolve_address_profile
from .contracts import TRANSLATION_ENGINE_CONTRACT_VERSION
from .io import stable_digest

ENGINE_CONTRACT_VERSION = TRANSLATION_ENGINE_CONTRACT_VERSION
FUNCTION_PLAN_SCHEMA_VERSION = 2
WIDE_FUNCTION_PLAN_SCHEMA_VERSION = 3
LLM_ENGINE_VERSION = "region-contract-2-v2"

EngineStatus = Literal["translated", "declined", "unavailable", "failed"]
EngineCapabilityStatus = Literal["supported", "declined", "unavailable"]


@dataclass(frozen=True, slots=True)
class EngineCapability:
    """Pure pre-translation decision for one exact engine request."""

    status: EngineCapabilityStatus
    reason_code: str | None = None
    label: str | None = None


@dataclass(frozen=True, slots=True)
class TranslationRegion:
    """One source region offered to an engine."""

    region_id: str
    kind: Literal["full_function", "basic_block", "instruction_run"]
    instruction_ids: tuple[str, ...]
    start_offset: int | None
    end_offset: int | None
    entry_state: str
    exit_state: str
    safe_boundary_evidence: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["instruction_ids"] = list(self.instruction_ids)
        value["safe_boundary_evidence"] = list(
            self.safe_boundary_evidence
        )
        return value


@dataclass(frozen=True, slots=True)
class EngineRequest:
    """Complete, provider-neutral input for one engine attempt."""

    packet: dict[str, Any]
    function_plan: dict[str, Any]
    region: TranslationRegion
    module_context: dict[str, Any]
    layout_facts: list[dict[str, Any]]
    target_style: str
    target: str
    address_profile: str = "compat32"
    prior_attempts: tuple[dict[str, Any], ...] = ()
    verifier_diagnostics: tuple[dict[str, Any], ...] = ()
    wide_plan: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        if (
            "schema_version" in self.function_plan
            and self.address_profile != plan_address_profile(self.function_plan)
        ):
            raise ValueError("engine request address profile disagrees with function plan")
        if self.wide_plan is not None and (
            self.address_profile != "wide_data64"
            or self.wide_plan.get("function_id") != self.packet.get("function_id")
            or self.wide_plan.get("contract_id")
            != self.function_plan.get("wide_contract_id")
        ):
            raise ValueError("engine request wide plan disagrees with function plan")
        if self.wide_plan is not None and (
            self.function_plan.get("layout_contract", {}).get("digest")
            != stable_digest(self.layout_facts)
        ):
            raise ValueError("engine request layout facts disagree with the frozen function plan")


@dataclass(slots=True)
class EngineResult:
    """Normalized result returned by every translation engine."""

    status: EngineStatus
    assembly: str | None = None
    analysis: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    diagnostics: list[str] = field(default_factory=list)
    repair_attempts: int = 0


class TranslationEngine(ABC):
    """Public extension point for deterministic, LLM, and import engines."""

    name: str
    version: str
    capabilities: tuple[str, ...]

    def check_capability(self, request: EngineRequest) -> EngineCapability:
        """Decide static support before translation or target construction."""

        decline = address_profile_capability(request, self)
        if decline is not None:
            return decline
        return EngineCapability(status="supported")

    @abstractmethod
    def translate(self, request: EngineRequest) -> EngineResult:
        """Translate or decline one region without mutating shared state."""

    def identity(self) -> dict[str, Any]:
        return {
            "contract_version": ENGINE_CONTRACT_VERSION,
            "name": self.name,
            "version": self.version,
            "capabilities": list(self.capabilities),
        }


def address_profile_capability(
    request: EngineRequest, engine: TranslationEngine
) -> EngineCapability | None:
    """Apply the profile gate even when an engine overrides capability checks."""

    if request.address_profile == "wide_data64" and (
        engine.name in {"mproj", "dynarmic_a32", "llm", "edge"}
        or not (
            "wide_data64" in engine.capabilities
            or (
                getattr(engine, "supports_wide_data64", False)
                and request.wide_plan is not None
            )
        )
    ):
        return EngineCapability(
            status="declined",
            reason_code="ADDRESS_PROFILE_UNSUPPORTED",
            label="engine has no verified wide_data64 lowering",
        )
    return None


def address_profile_decline_result(
    request: EngineRequest, engine: TranslationEngine
) -> EngineResult | None:
    """Fail closed for callers that invoke translate directly."""

    decline = address_profile_capability(request, engine)
    if decline is None:
        return None
    return EngineResult(
        status="declined",
        diagnostics=[str(decline.label)],
        metadata={"reason_codes": [str(decline.reason_code)]},
    )


def build_function_plan(
    *,
    packet: dict[str, Any],
    related_prototypes: dict[str, Any],
    layout_facts: list[dict[str, Any]],
    target_style: str,
    target: str,
    route: list[str],
    native_ownership: dict[str, Any] | None = None,
    address_profile: str | None = None,
    wide_contract_id: str | None = None,
) -> dict[str, Any]:
    """Build the stable whole-function plan used by all milestone-G engines."""

    selected_profile = resolve_address_profile(address_profile)
    credited_offsets = (
        {
            int(item)
            for item in native_ownership.get("credited_source_offsets", [])
        }
        if isinstance(native_ownership, dict)
        and isinstance(native_ownership.get("credited_source_offsets"), list)
        else None
    )
    instructions = sorted(
        (
            {
                "instruction_id": instruction_identity(packet, instruction),
                "offset": int(instruction.get("offset", 0)),
                "size": int(instruction.get("size", 0)),
                "mnemonic": str(instruction.get("mnemonic", "")),
            }
            for instruction in packet.get("instructions", [])
            if credited_offsets is None
            or int(instruction.get("offset", 0)) in credited_offsets
        ),
        key=lambda item: (item["offset"], item["instruction_id"]),
    )
    start_offset = instructions[0]["offset"] if instructions else None
    end_offset = (
        max(item["offset"] + item["size"] for item in instructions)
        if instructions
        else None
    )
    region_seed = {
        "function_id": packet["function_id"],
        "kind": "full_function",
        "instruction_ids": [item["instruction_id"] for item in instructions],
        "start_offset": start_offset,
        "end_offset": end_offset,
    }
    region = TranslationRegion(
        region_id=f"region-{stable_digest(region_seed)[:20]}",
        kind="full_function",
        instruction_ids=tuple(region_seed["instruction_ids"]),
        start_offset=start_offset,
        end_offset=end_offset,
        entry_state="aapcs64_function_entry",
        exit_state="aapcs64_function_exit",
        safe_boundary_evidence=("function_entry", "function_exit"),
    )
    symbol = str(packet["symbol"])
    own_prototype = related_prototypes.get(symbol.split("@", 1)[0])
    plan_body = {
        "schema_version": (
            FUNCTION_PLAN_SCHEMA_VERSION
            if address_profile is None
            else WIDE_FUNCTION_PLAN_SCHEMA_VERSION
        ),
        "engine_contract_version": ENGINE_CONTRACT_VERSION,
        "function_id": packet["function_id"],
        "symbol": symbol,
        "source_isa": packet.get("source_isa"),
        "classification": packet.get("classification") or {},
        "target": {
            "triple": target,
            "isa": "aarch64",
            "abi": "AAPCS64",
            "style": target_style,
        },
        "route": list(route),
        "entry_contract": {
            "abi": "AAPCS64",
            "prototype": own_prototype,
        },
        "return_contract": {
            "abi": "AAPCS64",
            "return_role": (
                own_prototype.get("return_role")
                if isinstance(own_prototype, dict)
                else None
            ),
        },
        "frame_contract": {
            "stack_alignment": 16,
            "callee_saved_policy": "AAPCS64",
            "planning_scope": "whole_function",
        },
        "native_ownership_contract": native_ownership or {},
        "symbolic_references": {
            "calls": sorted(str(item) for item in packet.get("calls", [])),
            "globals": sorted(
                str(item) for item in packet.get("global_references", [])
            ),
        },
        "layout_contract": {
            "digest": stable_digest(layout_facts),
            "object_families": sorted(
                str(item["object_family"])
                for item in layout_facts
                if item.get("object_family")
            ),
        },
        "instructions": instructions,
        "regions": [region.to_dict()],
        "composition_regions": (
            []
            if selected_profile == "wide_data64"
            or (
                isinstance(native_ownership, dict)
                and (
                    native_ownership.get("shared_tail_transfer")
                    or native_ownership.get("contract") == "multi_entry_group"
                    or native_ownership.get("stateful_entries")
                    or native_ownership.get("same_address_aliases")
                )
            )
            else _composition_regions(
                packet,
                instructions,
                related_prototypes=related_prototypes,
                layout_facts=layout_facts,
            )
        ),
    }
    if address_profile is not None:
        plan_body["address_profile"] = selected_profile
    if selected_profile == "wide_data64" and wide_contract_id is not None:
        plan_body["wide_contract_id"] = wide_contract_id
        # The whole-function wide rule consumes operands and register effects,
        # not just the instruction IDs in the ordinary region plan.  Bind the
        # complete consumed shape once at this plan boundary so a stale packet
        # cannot silently change an admitted site during lowering.
        plan_body["wide_source_instructions"] = [
            {
                "offset": int(instruction["offset"]),
                "size": int(instruction.get("size", 0)),
                "mnemonic": str(instruction.get("mnemonic", "")),
                "operands": deepcopy(instruction.get("operands", [])),
                "registers_read": deepcopy(instruction.get("registers_read", [])),
                "registers_written": deepcopy(instruction.get("registers_written", [])),
                "writeback": bool(instruction.get("writeback", False)),
            }
            for instruction in sorted(
                packet.get("instructions", []),
                key=lambda item: int(item["offset"]),
            )
        ]
    return {
        **plan_body,
        "plan_id": f"plan-{stable_digest(plan_body)[:20]}",
    }


def composition_regions_from_plan(
    plan: dict[str, Any],
) -> list[TranslationRegion]:
    """Return the optional, ordered regions proven safe for composition."""

    plan_address_profile(plan)
    result: list[TranslationRegion] = []
    for value in plan.get("composition_regions", []):
        if not isinstance(value, dict):
            raise ValueError("composition region must be an object")
        result.append(
            TranslationRegion(
                region_id=str(value["region_id"]),
                kind=str(value["kind"]),  # type: ignore[arg-type]
                instruction_ids=tuple(str(item) for item in value["instruction_ids"]),
                start_offset=value.get("start_offset"),
                end_offset=value.get("end_offset"),
                entry_state=str(value["entry_state"]),
                exit_state=str(value["exit_state"]),
                safe_boundary_evidence=tuple(
                    str(item) for item in value["safe_boundary_evidence"]
                ),
            )
        )
    return result


def _composition_regions(
    packet: dict[str, Any],
    instructions: list[dict[str, Any]],
    *,
    related_prototypes: dict[str, Any],
    layout_facts: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Plan basic blocks only when every shared boundary has an exact state."""

    if not instructions or packet.get("has_switch") or packet.get(
        "has_indirect_control_flow"
    ):
        return []
    mnemonics = [_normalized_mnemonic(str(item["mnemonic"])) for item in instructions]
    excluded = {
        "vpush", "vpop", "ldrex", "strex", "ldaex", "stlex",
        "tbb", "tbh", "rfe", "srs",
    }
    if any(
        mnemonic.startswith("it") or mnemonic in excluded
        for mnemonic in mnemonics
    ):
        return []

    source_instructions = sorted(
        (
            item
            for item in packet.get("instructions", [])
            if isinstance(item, dict)
        ),
        key=lambda item: int(item.get("offset", 0)),
    )
    if len(source_instructions) != len(instructions):
        return []
    frame = _composition_frame(source_instructions)
    if frame is False:
        return []
    if not _composition_calls_are_proven(
        packet,
        source_instructions,
        related_prototypes=related_prototypes,
        has_frame=isinstance(frame, dict),
    ):
        return []
    pointer_registers = _composition_pointer_registers(
        packet, related_prototypes
    )
    if pointer_registers is None or pointer_registers and packet.get("calls"):
        return []

    offsets = [int(item["offset"]) for item in instructions]
    offset_set = set(offsets)
    starts = {offsets[0]}
    terminators: set[int] = set()
    for index, (item, mnemonic) in enumerate(
        zip(source_instructions, mnemonics)
    ):
        if _is_source_control(mnemonic, item):
            terminators.add(offsets[index])
            if index + 1 < len(offsets):
                starts.add(offsets[index + 1])
            for operand in item.get("operands", []):
                label = operand.get("label") if isinstance(operand, dict) else None
                target = _source_label_offset(label)
                if target in offset_set:
                    starts.add(target)

    start_indices = sorted(offsets.index(offset) for offset in starts)
    regions: list[dict[str, Any]] = []
    stack_state = "entry"
    call_epoch = 0
    frame_id = (
        str(frame["frame_id"]) if isinstance(frame, dict) else None
    )
    live_pointer_registers = set(pointer_registers)
    layout_digest = stable_digest(layout_facts)[:16]

    def boundary_state() -> str:
        pointer_state = ",".join(sorted(live_pointer_registers)) or "none"
        return (
            "aapcs64_fixed_register_map_v2"
            f";sp={stack_state}"
            f";calls={call_epoch}"
            f";ptr={pointer_state}"
            f";layout={layout_digest}"
            ";nzcv=dead"
        )

    for ordinal, start_index in enumerate(start_indices):
        end_index = (
            start_indices[ordinal + 1]
            if ordinal + 1 < len(start_indices)
            else len(instructions)
        )
        members = instructions[start_index:end_index]
        if not members:
            continue
        first_mnemonic = mnemonics[start_index]
        if first_mnemonic in {
            "beq", "bne", "bhs", "bcs", "blo", "bcc", "bmi", "bpl",
            "bvs", "bvc", "bhi", "bls", "bge", "blt", "bgt", "ble",
        }:
            return []
        entry_state = boundary_state()
        for source_instruction in source_instructions[start_index:end_index]:
            member_mnemonic = _normalized_mnemonic(
                str(source_instruction.get("mnemonic", ""))
            )
            if member_mnemonic == "push":
                if frame_id is None or stack_state != "entry":
                    return []
                stack_state = f"frame:{frame_id}"
            elif member_mnemonic == "pop":
                if frame_id is None or stack_state != f"frame:{frame_id}":
                    return []
                stack_state = "entry"
            elif member_mnemonic in {"bl", "blx"}:
                call_epoch += 1
            written = _instruction_written_registers(source_instruction)
            live_pointer_registers.difference_update(
                {
                    item
                    for item in live_pointer_registers
                    if item.split(":", 1)[0] in written
                }
            )
        exit_state = boundary_state()
        exit_pointer_state = (
            ",".join(sorted(live_pointer_registers)) or "none"
        )
        member_ids = [str(item["instruction_id"]) for item in members]
        seed = {
            "function_id": packet["function_id"],
            "kind": "basic_block",
            "instruction_ids": member_ids,
            "entry_state": entry_state,
            "exit_state": exit_state,
        }
        regions.append(
            TranslationRegion(
                region_id=f"region-{stable_digest(seed)[:20]}",
                kind="basic_block",
                instruction_ids=tuple(member_ids),
                start_offset=int(members[0]["offset"]),
                end_offset=max(
                    int(item["offset"]) + int(item["size"]) for item in members
                ),
                entry_state=entry_state,
                exit_state=exit_state,
                safe_boundary_evidence=(
                    "canonical_basic_block",
                    "fixed_register_map_v1",
                    (
                        f"balanced_frame:{frame_id}"
                        if frame_id is not None
                        else "stack_unchanged"
                    ),
                    f"direct_call_epoch:{call_epoch}",
                    f"pointer_registers:{exit_pointer_state}",
                    f"layout_digest:{layout_digest}",
                    "nzcv_not_live_across_boundary",
                ),
            ).to_dict()
        )
    flattened = [item for region in regions for item in region["instruction_ids"]]
    expected = [str(item["instruction_id"]) for item in instructions]
    if frame_id is not None and stack_state != "entry":
        return []
    return regions if flattened == expected and len(regions) > 1 else []


def _composition_frame(
    instructions: list[dict[str, Any]],
) -> dict[str, Any] | None | Literal[False]:
    """Return a balanced save/restore contract, or False for unsafe stack use."""

    stack_users = [
        item
        for item in instructions
        if _normalized_mnemonic(str(item.get("mnemonic", "")))
        in {"push", "pop"}
        or "sp"
        in {
            *(str(value).lower() for value in item.get("registers_read", [])),
            *(str(value).lower() for value in item.get("registers_written", [])),
        }
    ]
    if not stack_users:
        return None
    pushes = [
        item
        for item in instructions
        if _normalized_mnemonic(str(item.get("mnemonic", ""))) == "push"
    ]
    pops = [
        item
        for item in instructions
        if _normalized_mnemonic(str(item.get("mnemonic", ""))) == "pop"
    ]
    if (
        len(pushes) != 1
        or len(pops) != 1
        or pushes[0] is not instructions[0]
        or pops[0] is not instructions[-1]
    ):
        return False
    push_names = _operand_registers(pushes[0])
    pop_names = _operand_registers(pops[0])
    saved = [item for item in push_names if item != "lr"]
    restored = [item for item in pop_names if item != "pc"]
    if (
        "lr" not in push_names
        or "pc" not in pop_names
        or saved != restored
        or any(item not in {f"r{number}" for number in range(4, 12)} for item in saved)
    ):
        return False
    permitted_offsets = {int(pushes[0]["offset"]), int(pops[0]["offset"])}
    for item in stack_users:
        if int(item.get("offset", 0)) in permitted_offsets:
            continue
        operands = item.get("operands", [])
        if not (
            _normalized_mnemonic(str(item.get("mnemonic", ""))) == "mov"
            and _operand_registers(item) == ["r7", "sp"]
            and not any(
                "r7"
                in {
                    str(register).lower()
                    for register in later.get("registers_read", [])
                }
                for later in instructions[instructions.index(item) + 1 :]
            )
            and isinstance(operands, list)
        ):
            return False
    seed = {"saved": saved, "return": "pc", "alignment": 16}
    return {**seed, "frame_id": stable_digest(seed)[:12]}


def _operand_registers(instruction: dict[str, Any]) -> list[str]:
    return [
        str(operand.get("name", "")).lower()
        for operand in instruction.get("operands", [])
        if isinstance(operand, dict) and operand.get("type") == "register"
    ]


def _instruction_written_registers(
    instruction: dict[str, Any],
) -> set[str]:
    result = {
        str(item).lower() for item in instruction.get("registers_written", [])
    }
    mnemonic = _normalized_mnemonic(str(instruction.get("mnemonic", "")))
    non_writing = {
        "b", "bl", "blx", "bx", "cbz", "cbnz", "cmp", "cmn", "nop",
        "push", "str", "strb", "strh", "tst",
        "beq", "bne", "bhs", "bcs", "blo", "bcc", "bmi", "bpl",
        "bvs", "bvc", "bhi", "bls", "bge", "blt", "bgt", "ble",
    }
    operands = _operand_registers(instruction)
    if mnemonic not in non_writing and operands:
        result.add(operands[0])
    return result


def _composition_calls_are_proven(
    packet: dict[str, Any],
    instructions: list[dict[str, Any]],
    *,
    related_prototypes: dict[str, Any],
    has_frame: bool,
) -> bool:
    expected = {str(item) for item in packet.get("calls", [])}
    if not expected:
        return not any(
            _normalized_mnemonic(str(item.get("mnemonic", "")))
            in {"bl", "blx"}
            for item in instructions
        )
    if packet.get("has_variadic_call"):
        return False
    found: set[str] = set()
    for item in instructions:
        mnemonic = _normalized_mnemonic(str(item.get("mnemonic", "")))
        if mnemonic not in {"b", "bl", "blx"}:
            continue
        operands = item.get("operands", [])
        target = operands[-1] if isinstance(operands, list) and operands else {}
        label = target.get("label") if isinstance(target, dict) else None
        if not isinstance(label, str) or _source_label_offset(label) is not None:
            continue
        if label not in expected or target.get("type") != "target":
            return False
        if mnemonic in {"bl", "blx"} and not has_frame:
            return False
        found.add(label)
    if found != expected:
        return False
    for target in found:
        normalized = target.split("@", 1)[0]
        prototype = related_prototypes.get(normalized)
        if target in IMPORT_LOWERINGS:
            continue
        if (
            not isinstance(prototype, dict)
            or not prototype.get("arguments_complete")
            or prototype.get("variadic")
        ):
            return False
    return True


def _composition_pointer_registers(
    packet: dict[str, Any], related_prototypes: dict[str, Any]
) -> set[str] | None:
    prototype = related_prototypes.get(str(packet["symbol"]).split("@", 1)[0])
    if prototype is None:
        return set()
    if not isinstance(prototype, dict):
        return None
    arguments = prototype.get("arguments", [])
    if not isinstance(arguments, list):
        return None
    result: set[str] = set()
    for index, argument in enumerate(arguments[:4]):
        if not isinstance(argument, dict):
            return None
        if argument.get("role") in {"pointer", "code_pointer"}:
            result.add(f"r{index}:x{index}")
    return result


def _normalized_mnemonic(value: str) -> str:
    lowered = value.lower()
    return lowered[:-2] if lowered.endswith((".w", ".n")) else lowered


def _is_source_control(mnemonic: str, instruction: dict[str, Any]) -> bool:
    if mnemonic in {
        "b", "bl", "blx", "bx", "cbz", "cbnz", "pop",
        "beq", "bne", "bhs", "bcs", "blo", "bcc", "bmi", "bpl",
        "bvs", "bvc", "bhi", "bls", "bge", "blt", "bgt", "ble",
    }:
        return True
    return any(
        str(register).lower() == "pc"
        for register in instruction.get("registers_written", [])
    )


def _source_label_offset(value: Any) -> int | None:
    if not isinstance(value, str) or not value.startswith(".Lsrc_"):
        return None
    try:
        return int(value[6:], 16)
    except ValueError:
        return None


def region_from_plan(plan: dict[str, Any]) -> TranslationRegion:
    """Return the single whole-function region currently emitted by the planner."""

    plan_address_profile(plan)
    regions = plan.get("regions", [])
    if len(regions) != 1 or not isinstance(regions[0], dict):
        raise ValueError("milestone-G function plan must contain one region")
    value = regions[0]
    return TranslationRegion(
        region_id=str(value["region_id"]),
        kind=str(value["kind"]),  # type: ignore[arg-type]
        instruction_ids=tuple(str(item) for item in value["instruction_ids"]),
        start_offset=value.get("start_offset"),
        end_offset=value.get("end_offset"),
        entry_state=str(value["entry_state"]),
        exit_state=str(value["exit_state"]),
        safe_boundary_evidence=tuple(
            str(item) for item in value["safe_boundary_evidence"]
        ),
    )


def instruction_identity(
    packet: dict[str, Any], instruction: dict[str, Any]
) -> str:
    """Build a stable ID without exposing a source virtual address."""

    seed = {
        "function_id": packet["function_id"],
        "offset": int(instruction.get("offset", 0)),
        "size": int(instruction.get("size", 0)),
        "mnemonic": str(instruction.get("mnemonic", "")),
    }
    return f"insn-{stable_digest(seed)[:20]}"
