"""Exact deterministic translations for common ARM/Thumb instructions."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .abi import IMPORT_LOWERINGS
from .io import stable_digest
from .translation_engine import EngineRequest, EngineResult, TranslationEngine

RULE_ENGINE_VERSION = "exact-composable-v19"
_SCRATCH = "w13"
_SHIFT_MASK_SCRATCH = "w17"
_SHIFT_VALUE_SCRATCH = "w14"
_SHIFT_AUX_SCRATCH = "w12"
_SHIFT_SIGN_SCRATCH = "w15"
_SYMBOL_NAME = re.compile(r"^[A-Za-z_.$][A-Za-z0-9_.$]*$")
_SHIFT_TYPES = {1: "asr", 2: "lsl", 3: "lsr", 4: "ror"}
_REGISTER_SHIFT_TYPES = {6: "asr", 7: "lsl", 8: "lsr", 9: "ror"}
_CONDITIONS = {
    "beq": "eq",
    "bne": "ne",
    "bhs": "hs",
    "bcs": "hs",
    "blo": "lo",
    "bcc": "lo",
    "bmi": "mi",
    "bpl": "pl",
    "bvs": "vs",
    "bvc": "vc",
    "bhi": "hi",
    "bls": "ls",
    "bge": "ge",
    "blt": "lt",
    "bgt": "gt",
    "ble": "le",
}
_INVERSE_CONDITION = {
    "eq": "ne", "ne": "eq", "hs": "lo", "lo": "hs",
    "mi": "pl", "pl": "mi", "vs": "vc", "vc": "vs",
    "hi": "ls", "ls": "hi", "ge": "lt", "lt": "ge",
    "gt": "le", "le": "gt",
}
_PREDICATE_CONDITIONS = {
    "eq": "eq", "ne": "ne", "cs": "hs", "hs": "hs",
    "cc": "lo", "lo": "lo", "mi": "mi", "pl": "pl",
    "vs": "vs", "vc": "vc", "hi": "hi", "ls": "ls",
    "ge": "ge", "lt": "lt", "gt": "gt", "le": "le",
}
_PREDICATED_BASES = {
    "add", "and", "asr", "bfc", "bfi", "bic", "clz", "eor",
    "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "lsl", "lsr",
    "mla", "mls", "mov", "movt", "movw", "mul", "mvn", "neg", "orr", "rbit",
    "rev", "rev16", "revsh", "ror", "rsb", "sbfx", "str", "strb",
    "strh", "sub", "sxtb", "sxth", "ubfx", "uxtb", "uxth",
}
_DEAD_FLAG_FORMS = {
    "adds": "add",
    "ands": "and",
    "asrs": "asr",
    "bics": "bic",
    "eors": "eor",
    "lsls": "lsl",
    "lsrs": "lsr",
    "movs": "mov",
    "muls": "mul",
    "negs": "neg",
    "orrs": "orr",
    "rors": "ror",
    "rsbs": "rsb",
    "subs": "sub",
}
SUPPORTED_RULE_MNEMONICS = frozenset(
    {
        "add",
        "adc",
        "and",
        "asr",
        "b",
        "bfc",
        "bfi",
        "bic",
        "bl",
        "blx",
        "bx",
        "cbnz",
        "cbz",
        "clz",
        "cmn",
        "cmp",
        "eor",
        "ldr",
        "ldrb",
        "ldrh",
        "ldrsb",
        "ldrsh",
        "lsl",
        "lsr",
        "mla",
        "mls",
        "mov",
        "movt",
        "movw",
        "mul",
        "mvn",
        "neg",
        "nop",
        "orr",
        "pop",
        "push",
        "rbit",
        "rev",
        "rev16",
        "revsh",
        "ror",
        "rsc",
        "rsb",
        "sbfx",
        "sdiv",
        "str",
        "strb",
        "strh",
        "sub",
        "sxtb",
        "sxth",
        "tst",
        "ubfx",
        "udiv",
        "uxtb",
        "uxth",
        *_CONDITIONS,
        *_DEAD_FLAG_FORMS,
        *(
            f"{base}{condition}"
            for base in _PREDICATED_BASES
            for condition in _PREDICATE_CONDITIONS
        ),
        *(f"pop{condition}" for condition in _PREDICATE_CONDITIONS),
        *(f"bx{condition}" for condition in _PREDICATE_CONDITIONS),
    }
)


@dataclass(frozen=True, slots=True)
class _RuleDecline(Exception):
    code: str
    message: str


@dataclass(frozen=True, slots=True)
class _RuleContext:
    instruction_offsets: frozenset[int]
    local_labels: dict[int, str]
    pointer_registers_at_offset: dict[int, frozenset[str]]
    memory_evidence: dict[int, dict[str, Any]]
    flags_unobservable: bool
    call_targets: frozenset[str]
    call_lowerings: dict[str, dict[str, str]]
    direct_call_rules: dict[int, tuple[str, list[str]]]
    stack_rules: dict[int, tuple[str, list[str]]]
    global_rules: dict[int, tuple[str, list[str]]]
    jump_rules: dict[int, tuple[str, list[str]]]
    shared_tail_rules: dict[int, tuple[str, list[str]]]
    synthesized_tail: tuple[str, list[str]] | None
    skipped_offsets: frozenset[int]
    flag_consumers: dict[int, frozenset[str]]
    carry_producers: dict[int, int]
    recorded_shifter_carry_producers: frozenset[int]


class RuleTranslationEngine(TranslationEngine):
    """Translate complete functions and independently safe instruction regions."""

    name = "rules"
    version = RULE_ENGINE_VERSION
    capabilities = (
        "full_function",
        "instruction_run",
        "deterministic",
        "scalar",
        "local_control_flow",
        "proven_memory",
        "proven_stack",
        "direct_calls",
        "relocation_globals",
        "compiler_helpers",
    )

    def translate(self, request: EngineRequest) -> EngineResult:
        try:
            if request.region.kind == "full_function":
                assembly, matches = _translate_exact_function(request)
                function_kind = "deterministic_exact_function"
                assembly_kind = "complete_function"
            else:
                assembly, matches = _translate_exact_region(request)
                function_kind = "deterministic_exact_region"
                assembly_kind = "region_body"
        except _RuleDecline as decline:
            return EngineResult(
                status="declined",
                metadata={
                    "rule_set": RULE_ENGINE_VERSION,
                    "reason_codes": [decline.code],
                },
                diagnostics=[f"{decline.code}: {decline.message}"],
            )
        metadata = {
            "rule_set": RULE_ENGINE_VERSION,
            "matched_rules": matches,
            "deterministic": True,
            "assembly_kind": assembly_kind,
            "boundary_contract": {
                "entry_state": request.region.entry_state,
                "exit_state": request.region.exit_state,
            },
        }
        if any(
            item.get("rule_id") == "control.a32_bounded_jump_table"
            for item in matches
        ):
            tables = request.packet.get("extraction_evidence", {}).get(
                "jump_tables", []
            )
            metadata["native_control_flow_contract"] = {
                "kind": "exact_bounded_a32_jump_table_v1",
                "approved_indirect_mnemonics": ["br"],
                "source_proof_digest": stable_digest(tables),
            }
        native_ownership = request.function_plan.get(
            "native_ownership_contract", {}
        )
        native_entries = _validated_native_entries(request)
        stateful_entries = _validated_stateful_entries(request)
        aliases = _validated_same_address_aliases(request)
        if native_entries or stateful_entries or aliases or (
            isinstance(native_ownership, dict)
            and native_ownership.get("shared_tail_transfer")
        ):
            metadata["native_ownership_contract"] = {
                "kind": "exact_native_ownership_group_v1",
                "plan_id": request.module_context.get(
                    "native_ownership_plan", {}
                ).get("plan_id"),
                "function_contract_digest": stable_digest(native_ownership),
                "entry_symbols": sorted(
                    str(entry["name"])
                    for entries in native_entries.values()
                    for entry in entries
                ),
                "stateful_entry_symbols": sorted(
                    str(entry["name"])
                    for entries in stateful_entries.values()
                    for entry in entries
                ),
                "alias_symbols": sorted(str(item["name"]) for item in aliases),
                "shared_tail_target": (
                    native_ownership.get("shared_tail_transfer", {}).get(
                        "target_symbol"
                    )
                    if isinstance(native_ownership, dict)
                    else None
                ),
            }
        return EngineResult(
            status="translated",
            assembly=assembly,
            analysis={
                "function_kind": function_kind,
                "argument_roles": {},
                "control_flow_changes": [],
                "layout_facts_used": [],
                "assumptions": [],
                "rules": matches,
            },
            metadata=metadata,
        )


def _translate_exact_region(
    request: EngineRequest,
) -> tuple[str, list[dict[str, Any]]]:
    if request.region.kind not in {"basic_block", "instruction_run"}:
        _decline("RULE_REGION_UNSUPPORTED", "region kind is not composable")
    planned = {
        str(item.get("region_id")): item
        for item in request.function_plan.get("composition_regions", [])
        if isinstance(item, dict)
    }.get(request.region.region_id)
    if not planned or tuple(planned.get("instruction_ids", [])) != request.region.instruction_ids:
        _decline(
            "RULE_REGION_CONTRACT_MISMATCH",
            "the requested region is not an exact member of the function plan",
        )
    if "fixed_register_map_v1" not in request.region.safe_boundary_evidence:
        _decline(
            "RULE_REGION_BOUNDARY_UNPROVEN",
            "the region lacks the fixed register-map boundary proof",
        )
    classification = request.packet.get("classification") or {}
    if request.layout_facts or classification.get("layout_sensitive"):
        _decline(
            "RULE_LAYOUT_SENSITIVE",
            "the current rule set does not rewrite object layouts",
        )
    packet_instructions = request.packet.get("instructions", [])
    plan_instructions = request.function_plan.get("instructions", [])
    if len(packet_instructions) != len(plan_instructions):
        _decline("RULE_PLAN_MISMATCH", "instruction plan length changed")
    packet_by_id = {
        str(plan["instruction_id"]): instruction
        for plan, instruction in zip(plan_instructions, packet_instructions)
    }
    try:
        instructions = [packet_by_id[item] for item in request.region.instruction_ids]
    except KeyError:
        _decline("RULE_PLAN_MISMATCH", "region references an unknown instruction")

    pointer_arguments = _pointer_arguments(request, packet_instructions)
    context = _build_context(request, packet_instructions, pointer_arguments)
    body: list[str] = []
    matches: list[dict[str, Any]] = []
    for instruction_id, instruction in zip(
        request.region.instruction_ids, instructions
    ):
        mnemonic = _mnemonic(instruction)
        offset = int(instruction.get("offset", 0))
        if offset in context.skipped_offsets:
            matches.append(
                {
                    "instruction_id": instruction_id,
                    "source_offset": offset,
                    "source_mnemonic": mnemonic,
                    "rule_id": "idiom.consumed",
                }
            )
            continue
        if offset in context.local_labels:
            body.append(f"{context.local_labels[offset]}:")
        if offset in context.direct_call_rules:
            rule_id, emitted = context.direct_call_rules[offset]
        elif offset in context.stack_rules:
            rule_id, emitted = context.stack_rules[offset]
        elif offset in context.global_rules:
            rule_id, emitted = context.global_rules[offset]
        elif offset in context.jump_rules:
            rule_id, emitted = context.jump_rules[offset]
        elif _conditional_lr_return_condition(instruction) is not None:
            rule_id, emitted = _translate_conditional_return(instruction)
        elif _split_predicated_mnemonic(mnemonic) is not None:
            rule_id, emitted = _translate_predicated(instruction, context)
        elif _is_return(instruction):
            rule_id, emitted = _translate_return(instruction)
        elif _is_call_mnemonic(mnemonic):
            rule_id, emitted = _translate_call(instruction, context)
        elif _is_branch_mnemonic(mnemonic):
            rule_id, emitted = _translate_branch(instruction, context)
        elif _is_memory_mnemonic(mnemonic):
            rule_id, emitted = _translate_memory(instruction, context)
        else:
            rule_id, emitted = _translate_scalar(instruction, context)
        body.extend(f"    {line}" for line in emitted)
        matches.append(
            {
                "instruction_id": instruction_id,
                "source_offset": offset,
                "source_mnemonic": mnemonic,
                "rule_id": rule_id,
            }
        )
    return "\n".join(body) + "\n", matches


def _translate_exact_function(
    request: EngineRequest,
) -> tuple[str, list[dict[str, Any]]]:
    packet = request.packet
    if request.region.kind != "full_function":
        _decline(
            "RULE_REGION_UNSUPPORTED",
            "region fragments must use the region translation entry point",
        )
    if packet.get("source_isa") not in {"arm", "thumb1", "thumb2"}:
        _decline("RULE_SOURCE_ISA_UNSUPPORTED", "source ISA is not ARM or Thumb")
    classification = packet.get("classification") or {}
    if classification.get("lane") != "direct":
        _decline(
            "RULE_LANE_UNSUPPORTED",
            "the current rule set accepts direct-lane functions only",
        )
    if request.layout_facts or classification.get("layout_sensitive"):
        _decline(
            "RULE_LAYOUT_SENSITIVE",
            "the current rule set does not rewrite object layouts",
        )
    if packet.get("embedded_data") and not _pic_literals_cover_embedded_data(packet):
        _decline(
            "RULE_EMBEDDED_DATA_UNSUPPORTED",
            "embedded ARM data is not fully consumed by proven PIC/GOT address pairs",
        )

    packet_instructions = packet.get("instructions")
    if not isinstance(packet_instructions, list) or not packet_instructions:
        _decline("RULE_EMPTY_FUNCTION", "there are no canonical instructions")
    if not all(isinstance(item, dict) for item in packet_instructions):
        _decline("RULE_INSTRUCTION_INVALID", "an instruction is not an object")
    plan_instructions = request.function_plan.get("instructions", [])
    if len(plan_instructions) != len(request.region.instruction_ids):
        _decline(
            "RULE_PLAN_MISMATCH",
            "the function plan and canonical instruction stream disagree",
        )
    packet_by_offset = {
        int(item.get("offset", -1)): item for item in packet_instructions
    }
    try:
        instructions = [
            packet_by_offset[int(item["offset"])] for item in plan_instructions
        ]
    except (KeyError, TypeError, ValueError):
        _decline(
            "RULE_PLAN_MISMATCH",
            "the native ownership plan references an unknown instruction",
        )
    if any(
        str(plan.get("instruction_id")) != str(instruction_id)
        for plan, instruction_id in zip(
            plan_instructions, request.region.instruction_ids
        )
    ):
        _decline(
            "RULE_PLAN_MISMATCH",
            "the function plan instruction identities changed",
        )

    pointer_arguments = _pointer_arguments(request, instructions)
    if pointer_arguments and int(packet.get("basic_blocks", 1)) != 1:
        _decline(
            "RULE_WIDE_CONTROL_FLOW_UNSUPPORTED",
            "pointer-width state is not yet merged across control-flow joins",
        )
    context = _build_context(request, instructions, pointer_arguments)
    native_entries = _validated_native_entries(request)
    stateful_entries = _validated_stateful_entries(request)
    aliases = _validated_same_address_aliases(request)

    body: list[str] = []
    matches: list[dict[str, Any]] = []
    saw_return = False
    for index, instruction in enumerate(instructions):
        mnemonic = _mnemonic(instruction)
        offset = int(instruction.get("offset", 0))
        for entry in native_entries.get(offset, []):
            body.extend(_native_entry_directives(entry))
        for entry in stateful_entries.get(offset, []):
            body.extend(_stateful_entry_directives(entry))
        if offset in context.skipped_offsets:
            matches.append(
                {
                    "instruction_id": request.region.instruction_ids[index],
                    "source_offset": offset,
                    "source_mnemonic": mnemonic,
                    "rule_id": "idiom.consumed",
                }
            )
            continue
        if offset in context.local_labels:
            body.append(f"{context.local_labels[offset]}:")
        if offset in context.shared_tail_rules:
            rule_id, emitted = context.shared_tail_rules[offset]
            saw_return = True
        elif offset in context.direct_call_rules:
            rule_id, emitted = context.direct_call_rules[offset]
        elif offset in context.stack_rules:
            rule_id, emitted = context.stack_rules[offset]
            saw_return = saw_return or rule_id.startswith("return.")
        elif offset in context.global_rules:
            rule_id, emitted = context.global_rules[offset]
        elif offset in context.jump_rules:
            rule_id, emitted = context.jump_rules[offset]
        elif _conditional_lr_return_condition(instruction) is not None:
            rule_id, emitted = _translate_conditional_return(instruction)
            saw_return = True
        elif _split_predicated_mnemonic(mnemonic) is not None:
            rule_id, emitted = _translate_predicated(instruction, context)
        elif _is_return(instruction):
            rule_id, emitted = _translate_return(instruction)
            saw_return = True
        elif _is_call_mnemonic(mnemonic):
            rule_id, emitted = _translate_call(instruction, context)
        elif _is_branch_mnemonic(mnemonic):
            rule_id, emitted = _translate_branch(instruction, context)
            saw_return = saw_return or rule_id.startswith("call.") and rule_id.endswith(
                ".tail"
            )
        elif _is_memory_mnemonic(mnemonic):
            rule_id, emitted = _translate_memory(instruction, context)
        else:
            rule_id, emitted = _translate_scalar(instruction, context)
        body.extend(f"    {line}" for line in emitted)
        matches.append(
            {
                "instruction_id": request.region.instruction_ids[index],
                "source_offset": offset,
                "source_mnemonic": mnemonic,
                "rule_id": rule_id,
            }
        )
    if context.synthesized_tail is not None:
        rule_id, emitted = context.synthesized_tail
        body.extend(f"    {line}" for line in emitted)
        saw_return = True
    if not saw_return:
        _decline("RULE_RETURN_UNSUPPORTED", "no ordinary return was proven")

    symbol = str(packet["symbol"])
    visibility = [] if packet.get("exported") else [f".hidden {symbol}"]
    lines = [
        ".text",
        ".p2align 2",
        f".global {symbol}",
        *visibility,
        f".type {symbol}, %function",
        f"{symbol}:",
        *(
            directive
            for alias in aliases
            for directive in _same_address_alias_directives(alias)
        ),
        *body,
        f".size {symbol}, .-{symbol}",
        *(f".size {alias['name']}, .-{alias['name']}" for alias in aliases),
        *(
            f".size {entry['name']}, .-{entry['name']}"
            for entries in native_entries.values()
            for entry in entries
        ),
    ]
    return "\n".join(lines) + "\n", matches


def _validated_native_entries(
    request: EngineRequest,
) -> dict[int, list[dict[str, Any]]]:
    """Return internal entry symbols only after plan/source agreement."""

    extraction = request.packet.get("extraction_evidence", {}).get(
        "ownership", {}
    )
    source_entries = extraction.get("entries", []) if isinstance(extraction, dict) else []
    if not isinstance(source_entries, list):
        _decline(
            "RULE_NATIVE_OWNERSHIP_INVALID",
            "extraction ownership entries are malformed",
        )
    contract = request.function_plan.get("native_ownership_contract", {})
    module_plan = request.module_context.get("native_ownership_plan", {})
    module_contract = (
        module_plan.get("functions", {}).get(str(request.packet["function_id"]))
        if isinstance(module_plan, dict)
        else None
    )
    if isinstance(module_contract, dict) and (
        not _native_ownership_plan_is_valid(module_plan)
        or contract != module_contract
    ):
        _decline(
            "RULE_NATIVE_OWNERSHIP_MISMATCH",
            "function and module ownership contracts disagree",
        )
    planned_entries = (
        contract.get("native_entries", [])
        if isinstance(contract, dict) and contract
        else source_entries
    )
    if not isinstance(planned_entries, list):
        _decline(
            "RULE_NATIVE_OWNERSHIP_INVALID",
            "native entry contracts are malformed",
        )
    source_by_offset = {
        int(item["offset"]): item
        for item in source_entries
        if isinstance(item, dict) and isinstance(item.get("offset"), int)
    }
    credited = {
        int(item.get("offset", -1))
        for item in request.function_plan.get("instructions", [])
        if isinstance(item, dict)
    }
    result: dict[int, list[dict[str, Any]]] = {}
    seen_names: set[str] = {str(request.packet["symbol"])}
    current_function_id = str(request.packet["function_id"])
    for entry in planned_entries:
        if not isinstance(entry, dict):
            _decline(
                "RULE_NATIVE_OWNERSHIP_INVALID",
                "a native entry contract is not an object",
            )
        offset = int(entry.get("offset", -1))
        if offset == 0 or entry.get("native_kind") in {"primary", "external_owner"}:
            continue
        source = source_by_offset.get(offset)
        name = str(entry.get("name", ""))
        donor_function_id = entry.get("source_owner_function_id")
        donor_offset = entry.get("source_owner_offset")
        donor_contract = (
            module_plan.get("functions", {}).get(str(donor_function_id), {})
            if isinstance(module_plan, dict) and isinstance(donor_function_id, str)
            else {}
        )
        donor_match = any(
            isinstance(item, dict)
            and item.get("name") == name
            and item.get("mode") == entry.get("mode")
            and item.get("native_kind") == "external_owner"
            and item.get("target_function_id") == current_function_id
            and item.get("target_source_offset") == offset
            and item.get("proof")
            == "identical_shared_suffix_instruction_boundary_v1"
            and item.get("offset") == donor_offset
            for item in (
                donor_contract.get("native_entries", [])
                if isinstance(donor_contract, dict)
                else []
            )
        )
        mapped_entry = bool(
            entry.get("kind") == "shared_suffix_mapped_entry"
            and entry.get("proof")
            == "identical_shared_suffix_instruction_boundary_v1"
            and isinstance(donor_function_id, str)
            and isinstance(donor_offset, int)
            and donor_match
        )
        source_entry = bool(
            source is not None
            and source.get("name") == name
            and source.get("mode") == entry.get("mode")
        )
        if (
            offset not in credited
            or not (source_entry or mapped_entry)
            or not _SYMBOL_NAME.fullmatch(name)
            or name in seen_names
        ):
            _decline(
                "RULE_NATIVE_OWNERSHIP_MISMATCH",
                "an internal entry lacks one exact source instruction boundary",
            )
        seen_names.add(name)
        result.setdefault(offset, []).append(dict(entry))
    return result


def _validated_stateful_entries(
    request: EngineRequest,
) -> dict[int, list[dict[str, Any]]]:
    """Return hidden join labels without treating them as clean ABI entries."""

    contract = request.function_plan.get("native_ownership_contract", {})
    module_plan = request.module_context.get("native_ownership_plan", {})
    module_contract = (
        module_plan.get("functions", {}).get(str(request.packet["function_id"]))
        if isinstance(module_plan, dict)
        else None
    )
    raw = contract.get("stateful_entries", []) if isinstance(contract, dict) else []
    if not raw:
        return {}
    if (
        not isinstance(raw, list)
        or not _native_ownership_plan_is_valid(module_plan)
        or module_contract != contract
    ):
        _decline(
            "RULE_NATIVE_OWNERSHIP_MISMATCH",
            "stateful entries are not the hash-bound module contract",
        )
    credited = {
        int(item.get("offset", -1))
        for item in request.function_plan.get("instructions", [])
        if isinstance(item, dict)
    }
    result: dict[int, list[dict[str, Any]]] = {}
    names: set[str] = set()
    for entry in raw:
        if not isinstance(entry, dict):
            _decline(
                "RULE_STATEFUL_JOIN_INVALID", "a stateful entry is malformed"
            )
        offset = int(entry.get("source_offset", -1))
        name = str(entry.get("name", ""))
        live = entry.get("live_in_registers")
        native = entry.get("native_registers")
        if (
            entry.get("kind") != "stateful_internal_join"
            or entry.get("proof") != "cfg_live_in_and_exact_prefix_edge_v1"
            or entry.get("flags_live") is not False
            or offset <= 0
            or offset not in credited
            or not _SYMBOL_NAME.fullmatch(name)
            or name in names
            or not isinstance(live, list)
            or not isinstance(native, list)
            or len(live) != len(native)
        ):
            _decline(
                "RULE_STATEFUL_JOIN_INVALID",
                "stateful entry lacks one exact instruction/live-in contract",
            )
        names.add(name)
        result.setdefault(offset, []).append(dict(entry))
    return result


def _validated_same_address_aliases(request: EngineRequest) -> list[dict[str, Any]]:
    contract = request.function_plan.get("native_ownership_contract", {})
    module_plan = request.module_context.get("native_ownership_plan", {})
    module_contract = (
        module_plan.get("functions", {}).get(str(request.packet["function_id"]))
        if isinstance(module_plan, dict)
        else None
    )
    raw = contract.get("same_address_aliases", []) if isinstance(contract, dict) else []
    if not raw:
        return []
    if (
        not isinstance(raw, list)
        or not _native_ownership_plan_is_valid(module_plan)
        or module_contract != contract
    ):
        _decline(
            "RULE_NATIVE_OWNERSHIP_MISMATCH",
            "function aliases are not the hash-bound module contract",
        )
    seen = {str(request.packet["symbol"])}
    result: list[dict[str, Any]] = []
    for alias in raw:
        name = str(alias.get("name", "")) if isinstance(alias, dict) else ""
        if (
            not isinstance(alias, dict)
            or alias.get("proof") != "same_section_value_and_stt_func_v1"
            or alias.get("binding") not in {"STB_GLOBAL", "STB_WEAK"}
            or alias.get("visibility")
            not in {"STV_DEFAULT", "STV_HIDDEN", "STV_PROTECTED"}
            or not _SYMBOL_NAME.fullmatch(name)
            or name in seen
        ):
            _decline(
                "RULE_FUNCTION_ALIAS_INVALID",
                "same-address alias lacks exact ELF symbol evidence",
            )
        seen.add(name)
        result.append(dict(alias))
    return sorted(result, key=lambda item: item["name"])


def _native_entry_directives(entry: dict[str, Any]) -> list[str]:
    name = str(entry["name"])
    return [
        f".global {name}",
        *([] if entry.get("exported") else [f".hidden {name}"]),
        f".type {name}, %function",
        f"{name}:",
    ]


def _stateful_entry_directives(entry: dict[str, Any]) -> list[str]:
    name = str(entry["name"])
    return [f".global {name}", f".hidden {name}", f".type {name}, %notype", f"{name}:"]


def _same_address_alias_directives(entry: dict[str, Any]) -> list[str]:
    name = str(entry["name"])
    binding = ".weak" if entry.get("binding") == "STB_WEAK" else ".global"
    visibility = {
        "STV_HIDDEN": f".hidden {name}",
        "STV_PROTECTED": f".protected {name}",
    }.get(str(entry.get("visibility")))
    return [
        f"{binding} {name}",
        *([visibility] if visibility else []),
        f".type {name}, %function",
        f"{name}:",
    ]


def _native_ownership_plan_is_valid(plan: Any) -> bool:
    if not isinstance(plan, dict) or plan.get("schema_version") != 2:
        return False
    body = {key: value for key, value in plan.items() if key != "plan_id"}
    return plan.get("plan_id") == stable_digest(body)


def _pointer_arguments(
    request: EngineRequest, instructions: list[dict[str, Any]]
) -> frozenset[str]:
    symbol = str(request.packet["symbol"]).split("@", 1)[0]
    prototypes = request.module_context.get("known_prototypes", {})
    prototype = prototypes.get(symbol, {}) if isinstance(prototypes, dict) else {}
    if not isinstance(prototype, dict):
        _decline("RULE_SIGNATURE_INVALID", "the function signature is malformed")
    arguments = prototype.get("arguments", [])
    if not isinstance(arguments, list):
        _decline("RULE_SIGNATURE_INVALID", "signature arguments are malformed")
    wide_unsupported = {
        "size",
        "signed_integer_64",
        "unsigned_integer_64",
        "floating_point",
    }
    if any(
        not isinstance(argument, dict)
        or argument.get("role") in wide_unsupported
        for argument in arguments
    ):
        _decline(
            "RULE_WIDE_SIGNATURE_UNSUPPORTED",
            "the rule set cannot yet preserve this wide AAPCS64 argument",
        )
    return_role = prototype.get("return_role")
    if return_role in wide_unsupported:
        _decline(
            "RULE_WIDE_SIGNATURE_UNSUPPORTED",
            "the rule set cannot yet preserve this wide AAPCS64 return",
        )
    pointer_arguments = frozenset(
        f"r{index}"
        for index, argument in enumerate(arguments[:4])
        if argument.get("role") in {"pointer", "code_pointer"}
    )
    if return_role in {"pointer", "code_pointer"}:
        if not _pointer_return_is_proven(instructions, pointer_arguments):
            _decline(
                "RULE_WIDE_SIGNATURE_UNSUPPORTED",
                "the x0 pointer return does not have a proven width-preserving source",
            )
    return pointer_arguments


def _pointer_return_is_proven(
    instructions: list[dict[str, Any]], pointer_arguments: frozenset[str]
) -> bool:
    writes: list[dict[str, Any]] = []
    for instruction in instructions:
        explicit = {
            str(register).lower()
            for register in instruction.get("registers_written", [])
        }
        operands = _operands(instruction)
        implicit_destination = (
            _mnemonic(instruction)
            not in {"cmp", "cmn", "tst", "str", "strb", "strh", "push"}
            and bool(operands)
            and _register(operands[0]) == "r0"
        )
        if "r0" in explicit or implicit_destination:
            writes.append(instruction)
    if not writes:
        return "r0" in pointer_arguments
    return bool(
        len(writes) == 2
        and [_mnemonic(item) for item in writes] == ["movw", "movt"]
        and isinstance(writes[0].get("relocation"), str)
        and writes[0].get("relocation") == writes[1].get("relocation")
    )


def _build_context(
    request: EngineRequest,
    instructions: list[dict[str, Any]],
    pointer_arguments: frozenset[str],
) -> _RuleContext:
    packet = request.packet
    native_contract = request.function_plan.get(
        "native_ownership_contract", {}
    )
    if isinstance(native_contract, dict) and native_contract:
        packet = {
            **packet,
            "calls": list(
                native_contract.get("source_calls", packet.get("calls", []))
            ),
            "global_references": list(
                native_contract.get(
                    "source_globals", packet.get("global_references", [])
                )
            ),
        }
    offsets = frozenset(int(item.get("offset", 0)) for item in instructions)
    if len(offsets) != len(instructions):
        _decline("RULE_PLAN_MISMATCH", "instruction offsets are not unique")
    shared_tail_rules, synthesized_tail, shared_transfer_offset = (
        _plan_shared_tail_rules(request, instructions)
    )
    labels: dict[int, str] = {}
    for instruction in instructions:
        mnemonic = _mnemonic(instruction)
        if not _is_branch_mnemonic(mnemonic):
            continue
        if int(instruction.get("offset", -1)) == shared_transfer_offset:
            continue
        target = _branch_target(_operands(instruction), mnemonic, int(instruction["offset"]))
        target_offset = _local_target_offset(target)
        if target_offset is None:
            if mnemonic == "b" and target in set(packet.get("calls", [])):
                continue
            _decline(
                "RULE_BRANCH_TARGET_UNSUPPORTED",
                f"branch target {target!r} is not a local instruction boundary",
            )
        if target_offset not in offsets:
            _decline(
                "RULE_BRANCH_TARGET_UNSUPPORTED",
                f"branch target {target!r} is not a local instruction boundary",
            )
        labels[target_offset] = target

    flag_consumers: dict[int, set[str]] = {}
    carry_producers: dict[int, int] = {}
    recorded_shifter_carry_producers: set[int] = set()
    for index, instruction in enumerate(instructions):
        mnemonic = _mnemonic(instruction)
        offset = int(instruction.get("offset", 0))
        is_conditional_branch = mnemonic in _CONDITIONS
        predicate = _split_predicated_mnemonic(mnemonic)
        conditional_pop = _conditional_pop_condition(mnemonic)
        conditional_return = _conditional_lr_return_condition(instruction)
        if (
            not is_conditional_branch
            and predicate is None
            and conditional_pop is None
            and conditional_return is None
        ):
            continue
        if offset in labels:
            _decline(
                "RULE_FLAG_PROVENANCE_UNSUPPORTED",
                f"conditional instruction at source offset {offset} has another control-flow predecessor",
            )
        producer = _flag_producer_for_branch(instructions, index, labels)
        if producer is None:
            _decline(
                "RULE_FLAG_PROVENANCE_UNSUPPORTED",
                f"{mnemonic} at source offset {offset} lacks one unbroken cmp/cmn/tst flag source",
            )
        producer_offset = int(producer.get("offset", -1))
        flag_consumers.setdefault(producer_offset, set()).add(mnemonic)

    for index, instruction in enumerate(instructions):
        mnemonic = _mnemonic(instruction)
        if mnemonic not in {"adc", "rsc"}:
            continue
        producer = _flag_producer_for_branch(instructions, index, labels)
        if producer is None:
            _decline(
                "RULE_FLAG_PROVENANCE_UNSUPPORTED",
                f"{mnemonic} at source offset {instruction.get('offset')} lacks one unbroken carry source",
            )
        producer_offset = int(producer.get("offset", -1))
        consumer_offset = int(instruction.get("offset", -1))
        flag_consumers.setdefault(producer_offset, set()).add(mnemonic)
        carry_producers[consumer_offset] = producer_offset
        if _mnemonic(producer) == "orrs":
            recorded_shifter_carry_producers.add(producer_offset)

    global_rules, global_skips, global_pointer_writes = _plan_global_rules(
        packet, instructions
    )
    jump_rules, jump_skips = _plan_a32_jump_table_rules(packet, instructions)
    pointer_at_offset: dict[int, frozenset[str]] = {}
    live_pointers = set(pointer_arguments)
    for instruction in instructions:
        offset = int(instruction.get("offset", 0))
        pointer_at_offset[offset] = frozenset(live_pointers)
        for register in _written_registers(instruction):
            live_pointers.discard(str(register).lower())
        global_pointer = global_pointer_writes.get(offset)
        if global_pointer is not None:
            live_pointers.add(global_pointer)

    memory_records = packet.get("memory_accesses", [])
    if not isinstance(memory_records, list):
        _decline("RULE_MEMORY_EVIDENCE_MISSING", "memory evidence is malformed")
    memory_evidence: dict[int, dict[str, Any]] = {}
    for record in memory_records:
        if not isinstance(record, dict):
            _decline("RULE_MEMORY_EVIDENCE_MISSING", "memory evidence is malformed")
        offset = int(record.get("instruction_offset", -1))
        if offset in memory_evidence:
            _decline(
                "RULE_MEMORY_SHAPE_UNSUPPORTED",
                f"multiple memory accesses occur at source offset {offset}",
            )
        memory_evidence[offset] = record
    stack_rules = _plan_stack_rules(packet, instructions)
    call_targets = frozenset(str(item) for item in packet.get("calls", []))
    call_lowerings = _call_lowerings(request, call_targets)
    direct_call_rules, direct_call_skips, legacy_call_branches = (
        _plan_a32_mov_lr_pc_call_rules(
            packet,
            instructions,
            call_targets=call_targets,
            call_lowerings=call_lowerings,
        )
    )
    _validate_calls(
        request,
        instructions,
        call_targets,
        stack_rules,
        legacy_call_branches=legacy_call_branches,
        shared_transfer_offset=shared_transfer_offset,
    )
    return _RuleContext(
        offsets,
        labels,
        pointer_at_offset,
        memory_evidence,
        int(packet.get("basic_blocks", 1)) == 1 and not labels,
        call_targets,
        call_lowerings,
        direct_call_rules,
        stack_rules,
        global_rules,
        jump_rules,
        shared_tail_rules,
        synthesized_tail,
        frozenset(global_skips | jump_skips | direct_call_skips),
        {
            offset: frozenset(values)
            for offset, values in sorted(flag_consumers.items())
        },
        carry_producers,
        frozenset(recorded_shifter_carry_producers),
    )


def _plan_shared_tail_rules(
    request: EngineRequest,
    instructions: list[dict[str, Any]],
) -> tuple[
    dict[int, tuple[str, list[str]]],
    tuple[str, list[str]] | None,
    int | None,
]:
    contract = request.function_plan.get("native_ownership_contract", {})
    transfer = (
        contract.get("shared_tail_transfer")
        if isinstance(contract, dict)
        else None
    )
    if not isinstance(transfer, dict):
        return {}, None, None
    module_contract = (
        request.module_context.get("native_ownership_plan", {})
        .get("functions", {})
        .get(str(request.packet["function_id"]))
    )
    if (
        not _native_ownership_plan_is_valid(
            request.module_context.get("native_ownership_plan", {})
        )
        or module_contract != contract
    ):
        _decline(
            "RULE_NATIVE_OWNERSHIP_MISMATCH",
            "shared-tail contract is not the hash-bound module plan",
        )
    transfer_kind = transfer.get("transfer_kind")
    proof = transfer.get("proof")
    if (
        (
            transfer_kind in {"direct_branch", "fallthrough"}
            and proof != "contiguous_exact_shared_suffix_v1"
        )
        or (
            transfer_kind == "stateful_direct_branch"
            and proof != "contiguous_exact_shared_suffix_stateful_join_v1"
        )
        or transfer_kind
        not in {"direct_branch", "fallthrough", "stateful_direct_branch"}
        or not isinstance(transfer.get("target_symbol"), str)
        or not _SYMBOL_NAME.fullmatch(str(transfer["target_symbol"]))
    ):
        _decline(
            "RULE_SHARED_TAIL_CONTRACT_INVALID",
            "shared-tail transfer lacks its exact suffix proof",
        )
    target = str(transfer["target_symbol"])
    shared_start = int(transfer.get("shared_start_offset", -1))
    if not instructions:
        _decline(
            "RULE_SHARED_TAIL_CONTRACT_INVALID",
            "shared-tail wrapper has no owned prefix",
        )
    last = instructions[-1]
    last_offset = int(last.get("offset", -1))
    last_end = last_offset + int(last.get("size", 0))
    if transfer_kind == "fallthrough":
        if transfer.get("transfer_instruction_offset") is not None or last_end != shared_start:
            _decline(
                "RULE_SHARED_TAIL_CONTRACT_MISMATCH",
                "shared-tail fallthrough no longer ends at the shared suffix",
            )
        return {}, ("call.shared_tail.fallthrough", [f"b {target}"]), None
    transfer_offset = int(transfer.get("transfer_instruction_offset", -1))
    operands = _operands(last)
    expected_target = (
        int(transfer.get("source_target_offset", -1))
        if transfer_kind == "stateful_direct_branch"
        else shared_start
    )
    incoming = transfer.get("incoming_state")
    if transfer_kind == "stateful_direct_branch" and (
        not isinstance(incoming, dict)
        or incoming.get("kind") != "stateful_internal_join"
        or incoming.get("name") != target
        or incoming.get("proof") != "cfg_live_in_and_exact_prefix_edge_v1"
        or incoming.get("flags_live") is not False
    ):
        _decline(
            "RULE_STATEFUL_JOIN_INVALID",
            "stateful transfer lacks its exact incoming-register contract",
        )
    if (
        transfer_offset != last_offset
        or _mnemonic(last) != "b"
        or len(operands) != 1
        or operands[0].get("type") != "target"
        or _local_target_offset(str(operands[0].get("label", "")))
        != expected_target
    ):
        _decline(
            "RULE_SHARED_TAIL_CONTRACT_MISMATCH",
            "shared-tail direct branch no longer names the suffix entry",
        )
    rule = (
        "call.shared_tail.stateful_direct"
        if transfer_kind == "stateful_direct_branch"
        else "call.shared_tail.direct"
    )
    return {
        transfer_offset: (rule, [f"b {target}"])
    }, None, transfer_offset


def _flag_producer_for_branch(
    instructions: list[dict[str, Any]],
    branch_index: int,
    labels: dict[int, str],
) -> dict[str, Any] | None:
    """Walk one basic block across instructions proven not to change NZCV."""

    for candidate in reversed(instructions[:branch_index]):
        offset = int(candidate.get("offset", -1))
        mnemonic = _mnemonic(candidate)
        if (
            _is_call_mnemonic(mnemonic)
            or _is_branch_mnemonic(mnemonic)
            or _is_return(candidate)
        ):
            return None
        writes = {
            str(item).lower()
            for item in candidate.get("registers_written", [])
        }
        if mnemonic in {"cmp", "cmn", "tst", "teq", *_DEAD_FLAG_FORMS}:
            return (
                candidate
                if mnemonic
                in {
                    "cmp",
                    "cmn",
                    "tst",
                    "adds",
                    "ands",
                    "movs",
                    "orrs",
                    "rsbs",
                    "subs",
                }
                else None
            )
        # A label is a control-flow join only on entry to its instruction.  A
        # compare at that boundary replaces every incoming flag state, so it
        # is an exact producer for later consumers in the same basic block.
        # Stop only after examining the labelled instruction itself.
        if offset in labels:
            return None
    return None


def _written_registers(instruction: dict[str, Any]) -> set[str]:
    result = {
        str(item).lower() for item in instruction.get("registers_written", [])
    }
    mnemonic = _mnemonic(instruction)
    non_writing = {
        "b", "bl", "blx", "bx", "cbz", "cbnz", "cmp", "cmn", "nop",
        "push", "str", "strb", "strh", "tst",
        *_CONDITIONS,
    }
    operands = _operands(instruction)
    if mnemonic not in non_writing and operands:
        destination = _register(operands[0])
        if destination is not None:
            result.add(destination)
    return result


def _plan_stack_rules(
    packet: dict[str, Any],
    instructions: list[dict[str, Any]],
) -> dict[int, tuple[str, list[str]]]:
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
        return {}
    post_indexed_return = _plan_post_indexed_stack_return(
        packet, instructions, stack_users
    )
    if post_indexed_return is not None:
        return post_indexed_return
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
    return rules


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


def _plan_a32_jump_table_rules(
    packet: dict[str, Any],
    instructions: list[dict[str, Any]],
) -> tuple[dict[int, tuple[str, list[str]]], frozenset[int]]:
    """Rebuild exact A32 ADDls-PC tables as symbolic AArch64 veneers."""

    raw_tables = packet.get("extraction_evidence", {}).get("jump_tables", [])
    if not packet.get("has_switch"):
        return {}, frozenset()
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
    return rules, frozenset(skipped)


def _plan_global_rules(
    packet: dict[str, Any], instructions: list[dict[str, Any]]
) -> tuple[
    dict[int, tuple[str, list[str]]],
    frozenset[int],
    dict[int, str],
]:
    globals_expected = {
        str(item) for item in packet.get("global_references", [])
    }
    if not globals_expected:
        return {}, frozenset(), {}
    rules: dict[int, tuple[str, list[str]]] = {}
    skipped: set[int] = set()
    pointer_writes: dict[int, str] = {}
    used: set[str] = set()
    for left, right in zip(instructions, instructions[1:]):
        if _mnemonic(left) != "movw" or _mnemonic(right) != "movt":
            continue
        symbol = left.get("relocation")
        if not isinstance(symbol, str) or right.get("relocation") != symbol:
            continue
        left_operands = _operands(left)
        right_operands = _operands(right)
        if (
            len(left_operands) != 2
            or len(right_operands) != 2
            or _register(left_operands[0]) != _register(right_operands[0])
        ):
            continue
        destination = _address_register(
            _register(left_operands[0]), "global address", int(left["offset"])
        )
        rules[int(left["offset"])] = (
            "global.movw_movt.address",
            [f"adrp {destination}, {symbol}", f"add {destination}, {destination}, :lo12:{symbol}"],
        )
        skipped.add(int(right["offset"]))
        pointer_writes[int(left["offset"])] = str(_register(left_operands[0]))
        used.add(symbol)

    by_offset = {int(item.get("offset", -1)): item for item in instructions}
    references = packet.get("extraction_evidence", {}).get(
        "pic_global_references", []
    )
    if not isinstance(references, list):
        _decline(
            "RULE_PIC_GOT_EVIDENCE_INVALID",
            "PIC/GOT extraction evidence is malformed",
        )
    for reference in references:
        if not isinstance(reference, dict):
            _decline(
                "RULE_PIC_GOT_EVIDENCE_INVALID",
                "PIC/GOT extraction evidence is malformed",
            )
        producer_offset = int(reference.get("producer_instruction_offset", -1))
        consumer_offset = int(reference.get("consumer_instruction_offset", -1))
        producer = by_offset.get(producer_offset)
        consumer = by_offset.get(consumer_offset)
        symbol = reference.get("symbol")
        if (
            producer is None
            or consumer is None
            or not isinstance(symbol, str)
            or not symbol
            or reference.get("kind") != "pc_indexed_got_address"
            or reference.get("proof")
            != "fallthrough_literal_offset_and_exact_elf_relocation"
            or reference.get("relocation_type")
            not in {
                "R_ARM_ABS32",
                "R_ARM_GLOB_DAT",
                "R_ARM_JUMP_SLOT",
                "R_ARM_RELATIVE",
                "R_ARM_TARGET1",
            }
            or reference.get("slot_section") not in {".got", ".got.plt"}
        ):
            _decline(
                "RULE_PIC_GOT_EVIDENCE_INVALID",
                "PIC/GOT reference lacks its exact relocation proof",
            )
        producer_operands = _operands(producer)
        consumer_operands = _operands(consumer)
        producer_memory = (
            producer_operands[1] if len(producer_operands) == 2 else {}
        )
        consumer_memory = (
            consumer_operands[1] if len(consumer_operands) == 2 else {}
        )
        index_register = str(reference.get("index_register", "")).lower()
        destination_register = str(
            reference.get("destination_register", "")
        ).lower()
        temporary_is_private = _pic_offset_temporary_is_private(
            instructions,
            producer_offset=producer_offset,
            consumer_offset=consumer_offset,
            index_register=index_register,
            destination_register=destination_register,
        )
        if (
            len(producer_operands) != 2
            or len(consumer_operands) != 2
            or _mnemonic(producer) != "ldr"
            or _mnemonic(consumer) != "ldr"
            or _register(producer_operands[0]) != index_register
            or producer_memory.get("type") != "memory"
            or producer_memory.get("base") != "pc"
            or producer_memory.get("index")
            or _register(consumer_operands[0]) != destination_register
            or consumer_memory.get("type") != "memory"
            or consumer_memory.get("base") != "pc"
            or consumer_memory.get("index") != index_register
            or producer.get("writeback")
            or consumer.get("writeback")
            or not temporary_is_private
        ):
            _decline(
                "RULE_PIC_GOT_EVIDENCE_MISMATCH",
                "canonical instructions do not match PIC/GOT extraction evidence",
            )
        target = _address_register(
            destination_register, "PIC/GOT address", consumer_offset
        )
        rules[consumer_offset] = (
            "global.pic_got.address",
            [
                f"adrp {target}, {symbol}",
                f"add {target}, {target}, :lo12:{symbol}",
            ],
        )
        skipped.add(producer_offset)
        pointer_writes[consumer_offset] = destination_register
        used.add(symbol)
    if used != globals_expected:
        missing = ", ".join(sorted(globals_expected - used))
        _decline(
            "RULE_GLOBALS_UNSUPPORTED",
            f"global references lack a complete relocation-backed address pair: {missing}",
        )
    return rules, frozenset(skipped), pointer_writes


def _pic_literals_cover_embedded_data(packet: dict[str, Any]) -> bool:
    embedded = packet.get("embedded_data", [])
    references = packet.get("extraction_evidence", {}).get(
        "pic_global_references", []
    )
    if not isinstance(embedded, list) or not isinstance(references, list):
        return False
    owned: set[int] = set()
    for item in embedded:
        if not isinstance(item, dict):
            return False
        start = item.get("offset")
        size = item.get("size")
        if not isinstance(start, int) or not isinstance(size, int) or size <= 0:
            return False
        owned.update(range(start, start + size))
    consumed: set[int] = set()
    for item in references:
        if not isinstance(item, dict):
            return False
        start = item.get("literal_offset")
        size = item.get("literal_size")
        if not isinstance(start, int) or start < 0 or size != 4:
            return False
        consumed.update(range(start, start + 4))
    return bool(owned) and owned == consumed


def _pic_offset_temporary_is_private(
    instructions: list[dict[str, Any]],
    *,
    producer_offset: int,
    consumer_offset: int,
    index_register: str,
    destination_register: str,
) -> bool:
    positions = {
        int(item.get("offset", -1)): index
        for index, item in enumerate(instructions)
    }
    producer_index = positions.get(producer_offset)
    consumer_index = positions.get(consumer_offset)
    if (
        producer_index is None
        or consumer_index is None
        or producer_index >= consumer_index
    ):
        return False
    for item in instructions[producer_index + 1 : consumer_index]:
        if index_register in {
            str(register).lower()
            for register in item.get("registers_read", [])
        }:
            return False
    if destination_register == index_register:
        return True
    for item in instructions[consumer_index + 1 :]:
        reads = {
            str(register).lower()
            for register in item.get("registers_read", [])
        }
        if index_register in reads:
            return False
        writes = {
            str(register).lower()
            for register in item.get("registers_written", [])
        }
        if index_register in writes:
            return True
    return True


def _call_lowerings(
    request: EngineRequest, call_targets: frozenset[str]
) -> dict[str, dict[str, str]]:
    configured = request.module_context.get("import_lowerings", {})
    result: dict[str, dict[str, str]] = {}
    for target in call_targets:
        value = configured.get(target) if isinstance(configured, dict) else None
        if not isinstance(value, dict):
            value = IMPORT_LOWERINGS.get(target)
        if isinstance(value, dict) and value.get("target") and value.get("kind"):
            result[target] = {
                "target": str(value["target"]),
                "kind": str(value["kind"]),
            }
    return result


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
]:
    """Lower an extraction-proved A32 MOV LR,PC / B pair as one BL."""

    raw = packet.get("extraction_evidence", {}).get("direct_call_idioms", [])
    if not isinstance(raw, list):
        _decline(
            "RULE_DIRECT_CALL_EVIDENCE_INVALID",
            "direct-call idiom evidence is malformed",
        )
    if not raw:
        return {}, frozenset(), frozenset()
    by_offset = {
        int(item.get("offset", -1)): item
        for item in instructions
        if isinstance(item, dict)
    }
    rules: dict[int, tuple[str, list[str]]] = {}
    skipped: set[int] = set()
    branches: set[int] = set()
    for evidence in raw:
        if (
            not isinstance(evidence, dict)
            or evidence.get("kind") != "a32_mov_lr_pc_branch_call"
            or evidence.get("proof")
            != "adjacent_unconditional_a32_mov_lr_pc_and_branch"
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
            or _mnemonic(producer) != "mov"
            or _mnemonic(branch) != "b"
            or int(producer.get("size", 0)) != 4
            or int(branch.get("size", 0)) != 4
            or producer_offset + 4 != branch_offset
            or branch_offset + 4 != return_offset
            or [_register(item) for item in _operands(producer)] != ["lr", "pc"]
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
            f"call.a32_mov_lr_pc.{family}",
            emitted,
        )
        skipped.add(branch_offset)
        branches.add(branch_offset)
    return rules, frozenset(skipped), frozenset(branches)


def _validate_calls(
    request: EngineRequest,
    instructions: list[dict[str, Any]],
    call_targets: frozenset[str],
    stack_rules: dict[int, tuple[str, list[str]]],
    *,
    legacy_call_branches: frozenset[int] = frozenset(),
    shared_transfer_offset: int | None = None,
) -> None:
    if not call_targets:
        return
    instruction_targets = {
        str(_operands(item)[-1].get("label"))
        for item in instructions
        if int(item.get("offset", -1)) != shared_transfer_offset
        if (_is_call_mnemonic(_mnemonic(item)) or _mnemonic(item) == "b")
        and _operands(item)
        and _operands(item)[-1].get("type") == "target"
        and _local_target_offset(str(_operands(item)[-1].get("label"))) is None
    }
    native_contract = request.function_plan.get(
        "native_ownership_contract", {}
    )
    transfer = (
        native_contract.get("shared_tail_transfer")
        if isinstance(native_contract, dict)
        else None
    )
    if isinstance(transfer, dict):
        instruction_targets.add(str(transfer.get("target_symbol", "")))
    if instruction_targets != call_targets:
        _decline(
            "RULE_CALL_EVIDENCE_MISMATCH",
            "canonical call targets and packet call evidence disagree",
        )
    known = request.module_context.get("known_prototypes", {})
    for item in instructions:
        if int(item.get("offset", -1)) == shared_transfer_offset:
            continue
        mnemonic = _mnemonic(item)
        if not (_is_call_mnemonic(mnemonic) or mnemonic == "b"):
            continue
        operands = _operands(item)
        if not operands or operands[-1].get("type") != "target":
            continue
        target = str(operands[-1].get("label"))
        if target not in call_targets:
            continue
        lowering = IMPORT_LOWERINGS.get(target)
        if lowering is None:
            prototype = known.get(target.split("@", 1)[0], {}) if isinstance(known, dict) else {}
            arguments = prototype.get("arguments", []) if isinstance(prototype, dict) else []
            roles = [argument.get("role") for argument in arguments if isinstance(argument, dict)]
            if (
                not isinstance(prototype, dict)
                or not prototype.get("arguments_complete")
                or prototype.get("variadic")
                or len(roles) != len(arguments)
                or any(role not in {"signed_integer", "unsigned_integer"} for role in roles)
                or prototype.get("return_role") in {
                    "pointer", "code_pointer", "size", "signed_integer_64",
                    "unsigned_integer_64", "floating_point",
                }
            ):
                _decline(
                    "RULE_CALL_SIGNATURE_UNSUPPORTED",
                    f"call target {target!r} lacks a complete scalar AAPCS64 signature",
                )
        if (
            mnemonic in {"bl", "blx"}
            or int(item.get("offset", -1)) in legacy_call_branches
        ) and not stack_rules:
            _decline(
                "RULE_CALL_FRAME_UNSUPPORTED",
                f"non-tail call to {target!r} has no proven LR save/restore frame",
            )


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


def _translate_conditional_return(
    instruction: dict[str, Any],
) -> tuple[str, list[str]]:
    condition = _conditional_lr_return_condition(instruction)
    if condition is None:
        _decline(
            "RULE_RETURN_UNSUPPORTED",
            f"return form {_mnemonic(instruction)!r} is not a conditional LR return",
        )
    offset = int(instruction.get("offset", 0))
    continuation = f".Lconditional_return_continue_{offset:x}"
    return (
        f"return.bx_lr.{condition}",
        [
            f"b.{_INVERSE_CONDITION[condition]} {continuation}",
            "ret",
            f"{continuation}:",
        ],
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


def _translate_predicated(
    instruction: dict[str, Any], context: _RuleContext
) -> tuple[str, list[str]]:
    mnemonic = _mnemonic(instruction)
    split = _split_predicated_mnemonic(mnemonic)
    if split is None:
        _decline(
            "RULE_PREDICATE_UNSUPPORTED",
            f"instruction {mnemonic!r} is not an exact predicated rule family",
        )
    base, condition = split
    lowered = dict(instruction)
    lowered["mnemonic"] = base
    if _is_memory_mnemonic(base):
        inner_rule, body = _translate_memory(lowered, context)
    else:
        inner_rule, body = _translate_scalar(lowered, context)
    offset = int(instruction.get("offset", 0))
    label = f".Lrule_predicate_{offset:04x}"
    inverse = _INVERSE_CONDITION[condition]
    return (
        f"predicate.{condition}.{inner_rule}",
        [f"b.{inverse} {label}", *body, f"{label}:"]
    )


def _translate_scalar(
    instruction: dict[str, Any], context: _RuleContext
) -> tuple[str, list[str]]:
    mnemonic = _mnemonic(instruction)
    operands = _operands(instruction)
    offset = int(instruction.get("offset", 0))
    if mnemonic in _DEAD_FLAG_FORMS:
        if not context.flags_unobservable:
            if mnemonic in {"adds", "subs"}:
                return _translate_flag_setting_add_sub(
                    mnemonic, operands, offset, context
                )
            if mnemonic in {"ands", "movs", "orrs", "rsbs"}:
                return _translate_observed_flag_form(
                    mnemonic, operands, offset, context
                )
            _decline(
                "RULE_FLAG_PROVENANCE_UNSUPPORTED",
                f"flags written by {mnemonic} at source offset {offset} may be observed",
            )
        replacement = dict(instruction)
        replacement["mnemonic"] = _DEAD_FLAG_FORMS[mnemonic]
        rule_id, emitted = _translate_scalar(replacement, context)
        return f"{rule_id}.dead_flags", emitted
    if instruction.get("writeback"):
        _decline("RULE_WRITEBACK_UNSUPPORTED", f"writeback at source offset {offset}")
    if mnemonic in {"mov", "movw", "movt", "mvn"}:
        return _translate_move(mnemonic, operands, offset, context)
    if mnemonic in {"add", "sub", "and", "orr", "eor", "bic", "rsb"}:
        return _translate_binary(mnemonic, operands, offset, context)
    if mnemonic in {"adc", "rsc"}:
        return _translate_carry_arithmetic(
            mnemonic, operands, offset, context
        )
    if mnemonic in {"lsl", "lsr", "asr", "ror"}:
        return _translate_shift(mnemonic, operands, offset, context)
    if mnemonic in {"cmp", "cmn", "tst"}:
        return _translate_compare(mnemonic, operands, offset, context)
    if mnemonic in {"mul", "sdiv", "udiv"}:
        return _translate_multiply(mnemonic, operands, offset, context)
    if mnemonic in {"mla", "mls"}:
        return _translate_multiply_accumulate(mnemonic, operands, offset, context)
    if mnemonic in {"clz", "rbit", "rev", "rev16", "revsh", "uxtb", "uxth", "sxtb", "sxth", "neg"}:
        return _translate_unary(mnemonic, operands, offset, context)
    if mnemonic in {"ubfx", "sbfx", "bfi", "bfc"}:
        return _translate_bitfield(mnemonic, operands, offset, context)
    if mnemonic == "nop" and not operands:
        return "scalar.nop", ["nop"]
    _decline(
        "RULE_INSTRUCTION_UNSUPPORTED",
        f"{mnemonic!r} at source offset {offset} has no exact rule",
    )


def _translate_observed_flag_form(
    mnemonic: str,
    operands: list[dict[str, Any]],
    offset: int,
    context: _RuleContext,
) -> tuple[str, list[str]]:
    consumers = context.flag_consumers.get(offset, frozenset())
    condition_consumers = {
        item
        for item in consumers
        if item not in {"adc", "rsc"}
    }
    conditions = {
        (
            _CONDITIONS[item]
            if item in _CONDITIONS
            else _conditional_suffix(item)
        )
        for item in condition_consumers
    }
    required = set().union(*(_condition_flags(item) for item in conditions))
    if mnemonic in {"ands", "movs", "orrs"} and not required <= {"n", "z"}:
        _decline(
            "RULE_FLAG_PROVENANCE_UNSUPPORTED",
            f"{mnemonic} at source offset {offset} cannot preserve the observed {sorted(required)} flags",
        )
    if mnemonic == "rsbs":
        if len(operands) == 2:
            operands = [operands[0], operands[0], operands[1]]
        if len(operands) != 3 or _immediate(operands[2]) != 0:
            _decline(
                "RULE_FLAG_PROVENANCE_UNSUPPORTED",
                f"rsbs at source offset {offset} is not exact 32-bit negation",
            )
        destination = _work_register(
            operands[0], mnemonic, offset, context, allow_pointer_write=True
        )
        source = _work_register(operands[1], mnemonic, offset, context)
        return "flags.rsbs.zero", [f"negs {destination}, {source}"]
    if mnemonic == "movs":
        if len(operands) != 2:
            _operand_shape(mnemonic, offset)
        destination = _work_register(
            operands[0], mnemonic, offset, context, allow_pointer_write=True
        )
        source = _optional_shifted_register(
            operands[1], mnemonic, offset, context
        )
        if source is None or source[1] is not None:
            _decline(
                "RULE_FLAG_PROVENANCE_UNSUPPORTED",
                f"movs at source offset {offset} needs an unshifted register source",
            )
        return "flags.movs.register.nz", [
            f"mov {destination}, {source[0]}",
            f"tst {destination}, {destination}",
        ]
    if len(operands) == 2:
        operands = [operands[0], operands[0], operands[1]]
    if len(operands) != 3:
        _operand_shape(mnemonic, offset)
    destination = _work_register(
        operands[0], mnemonic, offset, context, allow_pointer_write=True
    )
    left = _work_register(operands[1], mnemonic, offset, context)
    right = _optional_shifted_register(operands[2], mnemonic, offset, context)
    target = "and" if mnemonic == "ands" else "orr"
    emitted: list[str]
    if right is not None:
        register, shift = right
        if shift is None:
            emitted = [f"{target} {destination}, {left}, {register}"]
        elif isinstance(shift[1], int):
            emitted = [
                f"{target} {destination}, {left}, {register}, {shift[0]} #{shift[1]}"
            ]
        else:
            emitted = [
                *_exact_variable_shift(
                    shift[0],
                    _SHIFT_VALUE_SCRATCH,
                    register,
                    _raw_work_register(shift[1], mnemonic, offset),
                ),
                f"{target} {destination}, {left}, {_SHIFT_VALUE_SCRATCH}",
            ]
    else:
        immediate = _require_32_bit_immediate(operands[2], mnemonic, offset)
        emitted = [
            *_constant_load(_SHIFT_VALUE_SCRATCH, immediate),
            f"{target} {destination}, {left}, {_SHIFT_VALUE_SCRATCH}",
        ]
    if mnemonic == "orrs" and {"adc", "rsc"} & consumers:
        shifted = right[1] if right is not None else None
        if (
            shifted is None
            or not isinstance(shifted[1], int)
            or shifted[0] not in {"lsl", "lsr", "asr", "ror"}
            or shifted[1] == 0
        ):
            _decline(
                "RULE_FLAG_PROVENANCE_UNSUPPORTED",
                f"orrs carry at source offset {offset} lacks an exact immediate shifter source",
            )
        shift_name, amount = shifted
        carry_shift = {
            "lsl": 32 - amount,
            "lsr": amount - 1,
            "asr": amount - 1,
            "ror": amount - 1,
        }[shift_name]
        emitted.insert(0, f"lsr {_SHIFT_MASK_SCRATCH}, {right[0]}, #{carry_shift}")
        emitted.insert(1, f"and {_SHIFT_MASK_SCRATCH}, {_SHIFT_MASK_SCRATCH}, #1")
    emitted.append(f"tst {destination}, {destination}")
    return f"flags.{mnemonic}.observed", emitted


def _translate_carry_arithmetic(
    mnemonic: str,
    operands: list[dict[str, Any]],
    offset: int,
    context: _RuleContext,
) -> tuple[str, list[str]]:
    if len(operands) == 2:
        operands = [operands[0], operands[0], operands[1]]
    if len(operands) != 3:
        _operand_shape(mnemonic, offset)
    destination = _work_register(
        operands[0], mnemonic, offset, context, allow_pointer_write=True
    )
    left = _work_register(operands[1], mnemonic, offset, context)
    right = _optional_shifted_register(operands[2], mnemonic, offset, context)
    producer_offset = context.carry_producers.get(offset)
    if producer_offset is None:
        _decline(
            "RULE_FLAG_PROVENANCE_UNSUPPORTED",
            f"{mnemonic} at source offset {offset} has no exact carry producer",
        )
    emitted: list[str] = []
    if right is None:
        immediate = _require_32_bit_immediate(operands[2], mnemonic, offset)
        emitted.extend(_constant_load(_SHIFT_VALUE_SCRATCH, immediate))
        right_register = _SHIFT_VALUE_SCRATCH
    else:
        right_register, shift = right
        if shift is not None:
            if isinstance(shift[1], int):
                emitted.append(
                    f"{shift[0]} {_SHIFT_VALUE_SCRATCH}, {right_register}, #{shift[1]}"
                )
            else:
                emitted.extend(
                    _exact_variable_shift(
                        shift[0],
                        _SHIFT_VALUE_SCRATCH,
                        right_register,
                        _raw_work_register(shift[1], mnemonic, offset),
                        mask_scratch=(
                            _SHIFT_AUX_SCRATCH
                            if producer_offset
                            in context.recorded_shifter_carry_producers
                            else _SHIFT_MASK_SCRATCH
                        ),
                    )
                )
            right_register = _SHIFT_VALUE_SCRATCH
    if mnemonic == "adc" and producer_offset in context.recorded_shifter_carry_producers:
        # Logical-S lowering records its source carry in w17 because TST is
        # used independently to preserve the observed N/Z result.
        emitted.extend(
            [
                f"add {destination}, {left}, {right_register}",
                f"add {destination}, {destination}, {_SHIFT_MASK_SCRATCH}",
            ]
        )
        return "scalar.adc.recorded_shifter_carry", emitted
    target = "adc" if mnemonic == "adc" else "sbc"
    if mnemonic == "rsc":
        emitted.append(f"{target} {destination}, {right_register}, {left}")
    else:
        emitted.append(f"{target} {destination}, {left}, {right_register}")
    return f"scalar.{mnemonic}.carry", emitted


def _conditional_suffix(mnemonic: str) -> str:
    conditional_return = _conditional_lr_return_condition(
        {"mnemonic": mnemonic, "operands": [{"type": "register", "name": "lr"}]}
    )
    if conditional_return is not None:
        return conditional_return
    split = _split_predicated_mnemonic(mnemonic)
    if split is not None:
        return split[1]
    conditional_pop = _conditional_pop_condition(mnemonic)
    if conditional_pop is not None:
        return conditional_pop
    return ""


def _condition_flags(condition: str) -> set[str]:
    return {
        "eq": {"z"}, "ne": {"z"},
        "mi": {"n"}, "pl": {"n"},
        "hs": {"c"}, "lo": {"c"},
        "vs": {"v"}, "vc": {"v"},
        "hi": {"c", "z"}, "ls": {"c", "z"},
        "ge": {"n", "v"}, "lt": {"n", "v"},
        "gt": {"n", "v", "z"}, "le": {"n", "v", "z"},
    }.get(condition, set())


def _translate_flag_setting_add_sub(
    mnemonic: str,
    operands: list[dict[str, Any]],
    offset: int,
    context: _RuleContext,
) -> tuple[str, list[str]]:
    """Preserve all A32 NZCV results for ordinary 32-bit ADD/SUB-S."""

    if len(operands) == 2:
        operands = [operands[0], operands[0], operands[1]]
    if len(operands) != 3:
        _operand_shape(mnemonic, offset)
    destination = _work_register(
        operands[0], mnemonic, offset, context, allow_pointer_write=True
    )
    left = _work_register(operands[1], mnemonic, offset, context)
    right = _optional_shifted_register(operands[2], mnemonic, offset, context)
    if right is not None:
        register, shift = right
        if shift and isinstance(shift[1], str):
            amount = _raw_work_register(shift[1], mnemonic, offset)
            setup = _exact_variable_shift(
                shift[0], _SHIFT_VALUE_SCRATCH, register, amount
            )
            target = _DEAD_FLAG_FORMS.get(mnemonic, mnemonic)
            if target == "rsb":
                return "scalar.rsb.register_shift", [
                    *setup,
                    f"sub {destination}, {_SHIFT_VALUE_SCRATCH}, {left}",
                ]
            return f"scalar.{target}.register_shift", [
                *setup,
                f"{target} {destination}, {left}, {_SHIFT_VALUE_SCRATCH}",
            ]
        if shift and shift[0] == "ror":
            _decline(
                "RULE_SHIFTED_OPERAND_UNSUPPORTED",
                f"{mnemonic} does not accept ror at source offset {offset}",
            )
        suffix = f", {shift[0]} #{shift[1]}" if shift else ""
        return f"scalar.{mnemonic}.register", [
            f"{mnemonic} {destination}, {left}, {register}{suffix}"
        ]
    immediate = _require_32_bit_immediate(operands[2], mnemonic, offset)
    if immediate <= 4095:
        return f"scalar.{mnemonic}.immediate", [
            f"{mnemonic} {destination}, {left}, #{immediate}"
        ]
    return f"scalar.{mnemonic}.materialized_immediate", [
        *_constant_load(_SCRATCH, immediate),
        f"{mnemonic} {destination}, {left}, {_SCRATCH}",
    ]


def _translate_move(
    mnemonic: str,
    operands: list[dict[str, Any]],
    offset: int,
    context: _RuleContext,
) -> tuple[str, list[str]]:
    if len(operands) != 2:
        _operand_shape(mnemonic, offset)
    destination = _work_register(
        operands[0], mnemonic, offset, context, allow_pointer_write=True
    )
    source = _optional_shifted_register(operands[1], mnemonic, offset, context)
    if source is not None:
        source_register, shift = source
        if mnemonic == "mov":
            if shift:
                shift_name, amount = shift
                if isinstance(amount, str):
                    return f"scalar.mov.{shift_name}.register", _exact_variable_shift(
                        shift_name,
                        destination,
                        source_register,
                        _raw_work_register(amount, mnemonic, offset),
                    )
                return f"scalar.mov.{shift_name}", [
                    f"{shift_name} {destination}, {source_register}, #{amount}"
                ]
            return "scalar.mov.register", [f"mov {destination}, {source_register}"]
        if mnemonic == "mvn":
            suffix = f", {shift[0]} #{shift[1]}" if shift else ""
            return "scalar.mvn.register", [
                f"mvn {destination}, {source_register}{suffix}"
            ]
        _operand_shape(mnemonic, offset)
    immediate = _require_32_bit_immediate(operands[1], mnemonic, offset)
    if mnemonic == "mov":
        return "scalar.mov.constant", _constant_load(destination, immediate)
    if mnemonic in {"movw", "movt"} and immediate > 0xFFFF:
        _decline(
            "RULE_IMMEDIATE_RANGE",
            f"{mnemonic} immediate at source offset {offset} exceeds 16 bits",
        )
    if mnemonic == "movw":
        return "scalar.movw", [f"movz {destination}, #{immediate}"]
    if mnemonic == "movt":
        return "scalar.movt", [f"movk {destination}, #{immediate}, lsl #16"]
    if mnemonic == "mvn":
        return "scalar.mvn.constant", _constant_load(
            destination, (~immediate) & 0xFFFFFFFF
        )
    _operand_shape(mnemonic, offset)


def _translate_binary(
    mnemonic: str,
    operands: list[dict[str, Any]],
    offset: int,
    context: _RuleContext,
) -> tuple[str, list[str]]:
    if len(operands) == 2:
        operands = [operands[0], operands[0], operands[1]]
    if len(operands) != 3:
        _operand_shape(mnemonic, offset)
    destination = _work_register(
        operands[0], mnemonic, offset, context, allow_pointer_write=True
    )
    left = _work_register(operands[1], mnemonic, offset, context)
    right = _optional_shifted_register(operands[2], mnemonic, offset, context)
    if right is not None:
        register, shift = right
        if shift and isinstance(shift[1], str):
            amount = _raw_work_register(shift[1], mnemonic, offset)
            setup = _exact_variable_shift(
                shift[0], _SHIFT_VALUE_SCRATCH, register, amount
            )
            if mnemonic == "rsb":
                return "scalar.rsb.register_shift", [
                    *setup,
                    f"sub {destination}, {_SHIFT_VALUE_SCRATCH}, {left}",
                ]
            return f"scalar.{mnemonic}.register_shift", [
                *setup,
                f"{mnemonic} {destination}, {left}, {_SHIFT_VALUE_SCRATCH}",
            ]
        if mnemonic == "rsb":
            if shift:
                _decline(
                    "RULE_SHIFTED_OPERAND_UNSUPPORTED",
                    f"shifted rsb at source offset {offset} needs a dedicated proof",
                )
            return "scalar.rsb.register", [f"sub {destination}, {register}, {left}"]
        if shift and mnemonic in {"add", "sub"} and shift[0] == "ror":
            _decline(
                "RULE_SHIFTED_OPERAND_UNSUPPORTED",
                f"{mnemonic} does not accept ror at source offset {offset}",
            )
        suffix = f", {shift[0]} #{shift[1]}" if shift else ""
        return f"scalar.{mnemonic}.register", [
            f"{mnemonic} {destination}, {left}, {register}{suffix}"
        ]
    immediate = _require_32_bit_immediate(operands[2], mnemonic, offset)
    if mnemonic == "rsb":
        return "scalar.rsb.immediate", [
            *_constant_load(_SCRATCH, immediate),
            f"sub {destination}, {_SCRATCH}, {left}",
        ]
    if mnemonic in {"add", "sub"} and 0 <= immediate <= 4095:
        return f"scalar.{mnemonic}.immediate", [
            f"{mnemonic} {destination}, {left}, #{immediate}"
        ]
    return f"scalar.{mnemonic}.materialized_immediate", [
        *_constant_load(_SCRATCH, immediate),
        f"{mnemonic} {destination}, {left}, {_SCRATCH}",
    ]


def _translate_shift(
    mnemonic: str,
    operands: list[dict[str, Any]],
    offset: int,
    context: _RuleContext,
) -> tuple[str, list[str]]:
    if len(operands) == 2:
        operands = [operands[0], operands[0], operands[1]]
    if len(operands) != 3:
        _operand_shape(mnemonic, offset)
    destination = _work_register(
        operands[0], mnemonic, offset, context, allow_pointer_write=True
    )
    source = _work_register(operands[1], mnemonic, offset, context)
    amount = _immediate(operands[2])
    if amount is None:
        amount_name = _register(operands[2])
        if amount_name is None:
            _operand_shape(mnemonic, offset)
        amount_register = _work_register(
            {"type": "register", "name": amount_name},
            mnemonic,
            offset,
            context,
        )
        return f"scalar.{mnemonic}.register_exact", _exact_variable_shift(
            mnemonic, destination, source, amount_register
        )
    if not 0 <= amount <= 31:
        _decline(
            "RULE_SHIFT_RANGE",
            f"shift at source offset {offset} is outside 0..31",
        )
    return f"scalar.{mnemonic}.immediate", [
        f"{mnemonic} {destination}, {source}, #{amount}"
    ]


def _translate_compare(
    mnemonic: str,
    operands: list[dict[str, Any]],
    offset: int,
    context: _RuleContext,
) -> tuple[str, list[str]]:
    if len(operands) != 2:
        _operand_shape(mnemonic, offset)
    left = _work_register(operands[0], mnemonic, offset, context)
    right = _optional_shifted_register(operands[1], mnemonic, offset, context)
    if right is not None:
        register, shift = right
        if shift and isinstance(shift[1], str):
            amount = _raw_work_register(shift[1], mnemonic, offset)
            setup = _exact_variable_shift(
                shift[0], _SHIFT_VALUE_SCRATCH, register, amount
            )
            return f"flags.{mnemonic}.register_shift", [
                *setup,
                f"{mnemonic} {left}, {_SHIFT_VALUE_SCRATCH}",
            ]
        if shift and mnemonic in {"cmp", "cmn"} and shift[0] == "ror":
            _decline(
                "RULE_SHIFTED_OPERAND_UNSUPPORTED",
                f"{mnemonic} does not accept ror at source offset {offset}",
            )
        suffix = f", {shift[0]} #{shift[1]}" if shift else ""
        return f"flags.{mnemonic}.register", [f"{mnemonic} {left}, {register}{suffix}"]
    immediate = _require_32_bit_immediate(operands[1], mnemonic, offset)
    if mnemonic in {"cmp", "cmn"} and 0 <= immediate <= 4095:
        return f"flags.{mnemonic}.immediate", [f"{mnemonic} {left}, #{immediate}"]
    return f"flags.{mnemonic}.materialized_immediate", [
        *_constant_load(_SCRATCH, immediate),
        f"{mnemonic} {left}, {_SCRATCH}",
    ]


def _translate_multiply(
    mnemonic: str,
    operands: list[dict[str, Any]],
    offset: int,
    context: _RuleContext,
) -> tuple[str, list[str]]:
    if len(operands) == 2 and mnemonic == "mul":
        operands = [operands[0], operands[0], operands[1]]
    if len(operands) != 3:
        _operand_shape(mnemonic, offset)
    registers = [
        _work_register(
            operand,
            mnemonic,
            offset,
            context,
            allow_pointer_write=index == 0,
        )
        for index, operand in enumerate(operands)
    ]
    return f"scalar.{mnemonic}", [f"{mnemonic} " + ", ".join(registers)]


def _translate_multiply_accumulate(
    mnemonic: str,
    operands: list[dict[str, Any]],
    offset: int,
    context: _RuleContext,
) -> tuple[str, list[str]]:
    if len(operands) != 4:
        _operand_shape(mnemonic, offset)
    registers = [
        _work_register(
            operand,
            mnemonic,
            offset,
            context,
            allow_pointer_write=index == 0,
        )
        for index, operand in enumerate(operands)
    ]
    target = "madd" if mnemonic == "mla" else "msub"
    return f"scalar.{mnemonic}", [f"{target} " + ", ".join(registers)]


def _translate_unary(
    mnemonic: str,
    operands: list[dict[str, Any]],
    offset: int,
    context: _RuleContext,
) -> tuple[str, list[str]]:
    if len(operands) != 2:
        _operand_shape(mnemonic, offset)
    destination = _work_register(
        operands[0], mnemonic, offset, context, allow_pointer_write=True
    )
    source = _work_register(operands[1], mnemonic, offset, context)
    if mnemonic == "revsh":
        return "scalar.revsh", [
            f"rev16 {_SCRATCH}, {source}",
            f"sxth {destination}, {_SCRATCH}",
        ]
    return f"scalar.{mnemonic}", [f"{mnemonic} {destination}, {source}"]


def _translate_bitfield(
    mnemonic: str,
    operands: list[dict[str, Any]],
    offset: int,
    context: _RuleContext,
) -> tuple[str, list[str]]:
    expected = 3 if mnemonic == "bfc" else 4
    if len(operands) != expected:
        _operand_shape(mnemonic, offset)
    destination = _work_register(
        operands[0], mnemonic, offset, context, allow_pointer_write=True
    )
    emitted_operands = [destination]
    immediate_start = 1
    if mnemonic != "bfc":
        emitted_operands.append(_work_register(operands[1], mnemonic, offset, context))
        immediate_start = 2
    lsb = _immediate(operands[immediate_start])
    width = _immediate(operands[immediate_start + 1])
    if lsb is None or width is None:
        _operand_shape(mnemonic, offset)
    if not 0 <= lsb <= 31 or not 1 <= width <= 32 - lsb:
        _decline(
            "RULE_BITFIELD_RANGE",
            f"{mnemonic} range at source offset {offset} is outside 32 bits",
        )
    emitted_operands.extend((f"#{lsb}", f"#{width}"))
    return f"scalar.{mnemonic}", [f"{mnemonic} " + ", ".join(emitted_operands)]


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


def _translate_memory(
    instruction: dict[str, Any], context: _RuleContext
) -> tuple[str, list[str]]:
    mnemonic = _mnemonic(instruction)
    operands = _operands(instruction)
    offset = int(instruction.get("offset", 0))
    if len(operands) != 2 or instruction.get("writeback"):
        _decline(
            "RULE_MEMORY_SHAPE_UNSUPPORTED",
            f"{mnemonic} at source offset {offset} is not a base-plus-constant access",
        )
    data_name = _register(operands[0])
    memory = operands[1]
    if data_name is None or memory.get("type") != "memory":
        _operand_shape(mnemonic, offset)
    base = str(memory.get("base", "")).lower()
    if base not in context.pointer_registers_at_offset.get(offset, frozenset()):
        _decline(
            "RULE_MEMORY_BASE_UNPROVEN",
            f"memory base {base!r} at source offset {offset} is not an unchanged proven pointer",
        )
    if memory.get("index") or int(memory.get("shift_type", 0)) or int(memory.get("shift_value", 0)):
        _decline(
            "RULE_MEMORY_INDEX_UNSUPPORTED",
            f"indexed memory at source offset {offset} needs pointer-width dataflow",
        )
    displacement = int(memory.get("displacement", 0))
    widths = {
        "ldr": (4, "read"),
        "str": (4, "write"),
        "ldrb": (1, "read"),
        "strb": (1, "write"),
        "ldrh": (2, "read"),
        "strh": (2, "write"),
        "ldrsb": (1, "read"),
        "ldrsh": (2, "read"),
    }
    width, direction = widths[mnemonic]
    if (
        direction == "write"
        and data_name in context.pointer_registers_at_offset.get(offset, frozenset())
    ):
        _decline(
            "RULE_POINTER_OPERATION_UNSUPPORTED",
            f"32-bit {mnemonic} would truncate proven pointer register {data_name}",
        )
    evidence = context.memory_evidence.get(offset)
    if not evidence or any(
        (
            str(evidence.get("base", "")).lower() != base,
            int(evidence.get("offset", 0)) != displacement,
            int(evidence.get("width", 0)) != width,
            str(evidence.get("direction", "")) != direction,
            bool(evidence.get("writeback")),
        )
    ):
        _decline(
            "RULE_MEMORY_EVIDENCE_MISMATCH",
            f"canonical operands and memory evidence disagree at source offset {offset}",
        )
    data = _raw_work_register(data_name, mnemonic, offset)
    address = f"[x{int(base[1:])}" + (f", #{displacement}" if displacement else "") + "]"
    target_mnemonic = mnemonic
    if displacement < 0 or displacement % width or displacement > 4095 * width:
        if not -256 <= displacement <= 255:
            _decline(
                "RULE_MEMORY_OFFSET_RANGE",
                f"memory displacement at source offset {offset} is not encodable",
            )
        target_mnemonic = {
            "ldr": "ldur",
            "str": "stur",
            "ldrb": "ldurb",
            "strb": "sturb",
            "ldrh": "ldurh",
            "strh": "sturh",
            "ldrsb": "ldursb",
            "ldrsh": "ldursh",
        }[mnemonic]
    return f"memory.{mnemonic}.proven_pointer", [
        f"{target_mnemonic} {data}, {address}"
    ]


def _constant_load(register: str, value: int) -> list[str]:
    value &= 0xFFFFFFFF
    low = value & 0xFFFF
    high = (value >> 16) & 0xFFFF
    if value == 0:
        return [f"mov {register}, wzr"]
    if high == 0:
        return [f"movz {register}, #{low}"]
    if low == 0:
        return [f"movz {register}, #{high}, lsl #16"]
    return [f"movz {register}, #{low}", f"movk {register}, #{high}, lsl #16"]


def _work_register(
    operand: dict[str, Any],
    mnemonic: str,
    offset: int,
    context: _RuleContext,
    *,
    allow_pointer_write: bool = False,
) -> str:
    name = _register(operand)
    if name is None or _shift(operand, mnemonic, offset) is not None:
        _operand_shape(mnemonic, offset)
    if (
        not allow_pointer_write
        and name in context.pointer_registers_at_offset.get(offset, frozenset())
    ):
        _decline(
            "RULE_POINTER_OPERATION_UNSUPPORTED",
            f"32-bit {mnemonic} would truncate proven pointer register {name}",
        )
    return _raw_work_register(name, mnemonic, offset)


def _raw_work_register(name: str, mnemonic: str, offset: int) -> str:
    if name == "ip":
        return "w16"
    if name.startswith("r") and name[1:].isdigit():
        number = int(name[1:])
        if 0 <= number <= 3 or number == 12:
            return f"w{number}"
        if 4 <= number <= 11:
            return f"w{number + 15}"
    _decline(
        "RULE_REGISTER_UNSUPPORTED",
        f"register {name!r} in {mnemonic} at source offset {offset} is outside the proven set",
    )


def _optional_shifted_register(
    operand: dict[str, Any],
    mnemonic: str,
    offset: int,
    context: _RuleContext,
) -> tuple[str, tuple[str, int | str] | None] | None:
    name = _register(operand)
    if name is None:
        return None
    register = _work_register(
        {"type": "register", "name": name}, mnemonic, offset, context
    )
    return register, _shift(operand, mnemonic, offset)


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


def _shift(
    operand: dict[str, Any], mnemonic: str, offset: int
) -> tuple[str, int | str] | None:
    shift_type = int(operand.get("shift_type", 0))
    shift_value = operand.get("shift_value")
    shift_register = operand.get("shift_register")
    if not shift_type and shift_value is None and shift_register is None:
        return None
    if shift_type in _REGISTER_SHIFT_TYPES:
        if (
            not isinstance(shift_register, str)
            or not shift_register
            or shift_value is not None
        ):
            _decline(
                "RULE_SHIFTED_OPERAND_UNSUPPORTED",
                f"register shift in {mnemonic} at source offset {offset} lacks a canonical shift register",
            )
        return _REGISTER_SHIFT_TYPES[shift_type], shift_register.lower()
    name = _SHIFT_TYPES.get(shift_type)
    if (
        name is None
        or not isinstance(shift_value, int)
        or shift_register is not None
        or not 0 <= shift_value <= 31
    ):
        _decline(
            "RULE_SHIFTED_OPERAND_UNSUPPORTED",
            f"shifted register in {mnemonic} at source offset {offset} is not an exact 32-bit immediate shift",
        )
    return name, shift_value


def _exact_variable_shift(
    kind: str,
    destination: str,
    source: str,
    amount: str,
    *,
    mask_scratch: str = _SHIFT_MASK_SCRATCH,
) -> list[str]:
    """Lower A32 register shifts, whose low-byte saturation differs from A64."""

    if kind == "ror":
        return [f"rorv {destination}, {source}, {amount}"]
    if kind not in {"lsl", "lsr", "asr"}:
        _decline(
            "RULE_VARIABLE_SHIFT_UNSUPPORTED",
            f"ARM register shift {kind!r} has no exact lowering",
        )
    # ARM uses Rs[7:0]. For LSL/LSR, any of bits 5..7 makes the result zero;
    # A64 instead masks the count modulo 32. Build an all-ones/all-zero mask
    # with flag-neutral operations so source NZCV remains intact.
    lines = [
        f"and {mask_scratch}, {amount}, #0xe0",
        f"sub {mask_scratch}, {mask_scratch}, #1",
        f"asr {mask_scratch}, {mask_scratch}, #31",
    ]
    target = {"lsl": "lslv", "lsr": "lsrv", "asr": "asrv"}[kind]
    lines.append(f"{target} {destination}, {source}, {amount}")
    if kind in {"lsl", "lsr"}:
        lines.append(
            f"and {destination}, {destination}, {mask_scratch}"
        )
        return lines
    # ASR counts >=32 produce the source sign word rather than zero.
    lines.extend(
        [
            f"asr {_SHIFT_SIGN_SCRATCH}, {source}, #31",
            f"eor {destination}, {destination}, {_SHIFT_SIGN_SCRATCH}",
            f"and {destination}, {destination}, {mask_scratch}",
            f"eor {destination}, {destination}, {_SHIFT_SIGN_SCRATCH}",
        ]
    )
    return lines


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


def _local_target_offset(label: str) -> int | None:
    if not label.startswith(".Lsrc_"):
        return None
    try:
        return int(label[6:], 16)
    except ValueError:
        return None


def _require_32_bit_immediate(
    operand: dict[str, Any], mnemonic: str, offset: int
) -> int:
    immediate = _immediate(operand)
    if immediate is None:
        _operand_shape(mnemonic, offset)
    if not -(1 << 31) <= immediate <= 0xFFFFFFFF:
        _decline(
            "RULE_IMMEDIATE_RANGE",
            f"{mnemonic} immediate at source offset {offset} is not a 32-bit value",
        )
    return immediate & 0xFFFFFFFF


def _operands(instruction: dict[str, Any]) -> list[dict[str, Any]]:
    value = instruction.get("operands")
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        _decline(
            "RULE_OPERAND_SHAPE",
            f"invalid operands at source offset {instruction.get('offset', 0)}",
        )
    return value


def _mnemonic(instruction: dict[str, Any]) -> str:
    return normalize_rule_mnemonic(str(instruction.get("mnemonic", "")))


def normalize_rule_mnemonic(value: str) -> str:
    """Normalize width suffixes for coverage tools and exact dispatch."""

    lowered = value.lower()
    return lowered[:-2] if lowered.endswith((".w", ".n")) else lowered


def _split_predicated_mnemonic(mnemonic: str) -> tuple[str, str] | None:
    if len(mnemonic) <= 2:
        return None
    suffix = mnemonic[-2:]
    base = mnemonic[:-2]
    condition = _PREDICATE_CONDITIONS.get(suffix)
    if condition is None or base not in _PREDICATED_BASES:
        return None
    return base, condition


def _conditional_pop_condition(mnemonic: str) -> str | None:
    if not mnemonic.startswith("pop") or mnemonic == "pop":
        return None
    return _PREDICATE_CONDITIONS.get(mnemonic[3:])


def _conditional_lr_return_condition(instruction: dict[str, Any]) -> str | None:
    mnemonic = _mnemonic(instruction)
    if not mnemonic.startswith("bx") or mnemonic == "bx":
        return None
    condition = _PREDICATE_CONDITIONS.get(mnemonic[2:])
    operands = instruction.get("operands", [])
    if (
        condition is None
        or len(operands) != 1
        or _register(operands[0]) != "lr"
        or instruction.get("writeback")
    ):
        return None
    return condition


def _is_return(instruction: dict[str, Any]) -> bool:
    mnemonic = _mnemonic(instruction)
    operands = instruction.get("operands", [])
    return bool(
        (mnemonic == "bx" and operands and _register(operands[0]) == "lr")
        or (
            mnemonic == "pop"
            and any(_register(operand) == "pc" for operand in operands)
        )
        or (
            mnemonic == "mov"
            and len(operands) == 2
            and _register(operands[0]) == "pc"
            and _register(operands[1]) == "lr"
        )
    )


def _is_branch_mnemonic(mnemonic: str) -> bool:
    return mnemonic == "b" or mnemonic in _CONDITIONS or mnemonic in {"cbz", "cbnz"}


def _is_call_mnemonic(mnemonic: str) -> bool:
    return mnemonic in {"bl", "blx"}


def _is_memory_mnemonic(mnemonic: str) -> bool:
    return mnemonic in {"ldr", "str", "ldrb", "strb", "ldrh", "strh", "ldrsb", "ldrsh"}


def _register(operand: Any) -> str | None:
    if not isinstance(operand, dict) or operand.get("type") != "register":
        return None
    return str(operand.get("name", "")).lower()


def _address_register(name: str | None, mnemonic: str, offset: int) -> str:
    if name is None:
        _operand_shape(mnemonic, offset)
    if name == "ip":
        return "x16"
    if name.startswith("r") and name[1:].isdigit():
        number = int(name[1:])
        if 0 <= number <= 3:
            return f"x{number}"
        if 4 <= number <= 11:
            return f"x{number + 15}"
        if number == 12:
            return "x16"
    _decline(
        "RULE_REGISTER_UNSUPPORTED",
        f"register {name!r} in {mnemonic} at source offset {offset} is outside the proven set",
    )


def _immediate(operand: dict[str, Any]) -> int | None:
    if operand.get("type") != "immediate":
        return None
    value = operand.get("value")
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _operand_shape(mnemonic: str, offset: int) -> None:
    _decline(
        "RULE_OPERAND_SHAPE",
        f"{mnemonic} operands at source offset {offset} do not match an exact rule",
    )


def _decline(code: str, message: str) -> None:
    raise _RuleDecline(code, message)
