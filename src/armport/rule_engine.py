"""Exact deterministic translations for common ARM/Thumb instructions."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .abi import IMPORT_LOWERINGS
from .io import stable_digest
from .rule_operands import (
    _CONDITIONS,
    _INVERSE_CONDITION,
    _PREDICATED_BASES,
    _PREDICATE_CONDITIONS,
    _RuleContext,
    _RuleDecline,
    _conditional_lr_return_condition,
    _conditional_pop_condition,
    _decline,
    _immediate,
    _is_branch_mnemonic,
    _is_call_mnemonic,
    _is_return,
    _local_target_offset,
    _mnemonic,
    _operand_shape,
    _operands,
    _register,
    _split_predicated_mnemonic,
    _written_registers,
    normalize_rule_mnemonic,
)
from .rule_memory import (
    _address_register,
    _pic_offset_temporary_is_private,
    _plan_global_rules,
    _translate_memory,
)
from .rule_control import (
    _branch_register,
    _branch_target,
    _emit_call_target,
    _plan_a32_jump_table_rules,
    _plan_a32_mov_lr_pc_call_rules,
    _translate_branch,
    _translate_call,
)
from .rule_stack import (
    _is_stack_load_return_instruction,
    _plan_post_indexed_stack_return,
    _plan_stack_rules,
    _saved_target_register,
    _stack_load_return_condition,
    _translate_return,
)
from .rule_scalar import (
    _DEAD_FLAG_FORMS,
    _REGISTER_SHIFT_TYPES,
    _SCRATCH,
    _SHIFT_AUX_SCRATCH,
    _SHIFT_MASK_SCRATCH,
    _SHIFT_SIGN_SCRATCH,
    _SHIFT_TYPES,
    _SHIFT_VALUE_SCRATCH,
    _condition_flags,
    _conditional_suffix,
    _constant_load,
    _exact_variable_shift,
    _optional_shifted_register,
    _raw_work_register,
    _require_32_bit_immediate,
    _shift,
    _translate_binary,
    _translate_bitfield,
    _translate_carry_arithmetic,
    _translate_compare,
    _translate_flag_setting_add_sub,
    _translate_multiply,
    _translate_multiply_accumulate,
    _translate_move,
    _translate_observed_flag_form,
    _translate_scalar,
    _translate_shift,
    _translate_unary,
    _work_register,
)
from .translation_engine import (
    EngineRequest,
    EngineResult,
    TranslationEngine,
    address_profile_decline_result,
)

RULE_ENGINE_VERSION = "exact-composable-v19"
_SYMBOL_NAME = re.compile(r"^[A-Za-z_.$][A-Za-z0-9_.$]*$")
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
class _RuleEmission:
    instruction_id: str
    source_offset: int
    prefix: tuple[str, ...]
    instructions: tuple[str, ...]


class RuleTranslationEngine(TranslationEngine):
    """Translate complete functions and independently safe instruction regions."""

    name = "rules"
    version = RULE_ENGINE_VERSION
    supports_wide_data64 = True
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

    def __init__(self, *, retain_target_maps: bool = False) -> None:
        self.retain_target_maps = bool(retain_target_maps)

    def identity(self) -> dict[str, Any]:
        identity = super().identity()
        if self.retain_target_maps:
            identity["configuration"] = {"retain_target_maps": True}
        return identity

    def translate(self, request: EngineRequest) -> EngineResult:
        profile_decline = address_profile_decline_result(request, self)
        if profile_decline is not None:
            return profile_decline
        try:
            if request.address_profile == "wide_data64":
                from .rule_wide import lower_wide_function

                assembly, matches, wide_site_maps, wide_frame_contract, target_maps = (
                    lower_wide_function(
                        request, retain_target_maps=self.retain_target_maps
                    )
                )
                function_kind = "deterministic_wide_function"
                assembly_kind = "complete_function"
            elif request.region.kind == "full_function":
                assembly, matches, target_maps = _translate_exact_function(
                    request,
                    retain_target_maps=self.retain_target_maps,
                )
                function_kind = "deterministic_exact_function"
                assembly_kind = "complete_function"
            else:
                assembly, matches, target_maps = _translate_exact_region(
                    request,
                    retain_target_maps=self.retain_target_maps,
                )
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
        if request.address_profile == "wide_data64":
            metadata["wide_contract_id"] = request.wide_plan["contract_id"]
            metadata["wide_site_maps"] = wide_site_maps
            metadata["wide_frame_contract"] = wide_frame_contract
        if self.retain_target_maps:
            metadata["target_maps"] = target_maps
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
                "layout_facts_used": (
                    [item["object_family"] for item in request.layout_facts]
                    if request.address_profile == "wide_data64" else []
                ),
                "assumptions": [],
                "rules": matches,
            },
            metadata=metadata,
        )


def _translate_exact_region(
    request: EngineRequest,
    *,
    retain_target_maps: bool = False,
) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]]]:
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
    emissions: list[_RuleEmission] = []
    matches: list[dict[str, Any]] = []
    for instruction_id, instruction in zip(
        request.region.instruction_ids, instructions
    ):
        mnemonic = _mnemonic(instruction)
        offset = int(instruction.get("offset", 0))
        if offset in context.skipped_offsets:
            emissions.append(
                _RuleEmission(instruction_id, offset, (), ())
            )
            matches.append(
                {
                    "instruction_id": instruction_id,
                    "source_offset": offset,
                    "source_mnemonic": mnemonic,
                    "rule_id": "idiom.consumed",
                }
            )
            continue
        prefix = (
            (f"{context.local_labels[offset]}:",)
            if offset in context.local_labels
            else ()
        )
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
        emissions.append(
            _RuleEmission(
                instruction_id,
                offset,
                prefix,
                tuple(emitted),
            )
        )
        matches.append(
            {
                "instruction_id": instruction_id,
                "source_offset": offset,
                "source_mnemonic": mnemonic,
                "rule_id": rule_id,
            }
        )
    body, target_maps = _render_emission_groups(
        region_id=request.region.region_id,
        emissions=emissions,
        emission_owners=context.emission_owners,
        synthesized_tail=None,
        retain_target_maps=retain_target_maps,
    )
    return "\n".join(body) + "\n", matches, target_maps


def _translate_exact_function(
    request: EngineRequest,
    *,
    retain_target_maps: bool = False,
) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]]]:
    packet = request.packet
    if request.region.kind != "full_function":
        _decline(
            "RULE_REGION_UNSUPPORTED",
            "region fragments must use the region translation entry point",
        )
    if packet.get("source_isa") not in {"arm", "thumb1", "thumb2"}:
        _decline("RULE_SOURCE_ISA_UNSUPPORTED", "source ISA is not ARM or Thumb")
    classification = packet.get("classification") or {}
    fixed_pointer_lane = _fixed_pointer_access_lane_is_supported(request)
    if classification.get("lane") != "direct" and not fixed_pointer_lane:
        _decline(
            "RULE_LANE_UNSUPPORTED",
            "the current rule set accepts direct-lane functions only",
        )
    if request.layout_facts or (
        classification.get("layout_sensitive") and not fixed_pointer_lane
    ):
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

    emissions: list[_RuleEmission] = []
    matches: list[dict[str, Any]] = []
    saw_return = False
    for index, instruction in enumerate(instructions):
        mnemonic = _mnemonic(instruction)
        offset = int(instruction.get("offset", 0))
        prefix: list[str] = []
        for entry in native_entries.get(offset, []):
            prefix.extend(_native_entry_directives(entry))
        for entry in stateful_entries.get(offset, []):
            prefix.extend(_stateful_entry_directives(entry))
        if offset in context.skipped_offsets:
            emissions.append(
                _RuleEmission(
                    request.region.instruction_ids[index],
                    offset,
                    tuple(prefix),
                    (),
                )
            )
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
            prefix.append(f"{context.local_labels[offset]}:")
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
        emissions.append(
            _RuleEmission(
                request.region.instruction_ids[index],
                offset,
                tuple(prefix),
                tuple(emitted),
            )
        )
        matches.append(
            {
                "instruction_id": request.region.instruction_ids[index],
                "source_offset": offset,
                "source_mnemonic": mnemonic,
                "rule_id": rule_id,
            }
        )
    synthesized_tail: tuple[str, ...] | None = None
    if context.synthesized_tail is not None:
        rule_id, emitted = context.synthesized_tail
        synthesized_tail = tuple(emitted)
        saw_return = True
    if not saw_return:
        _decline("RULE_RETURN_UNSUPPORTED", "no ordinary return was proven")

    body, target_maps = _render_emission_groups(
        region_id=request.region.region_id,
        emissions=emissions,
        emission_owners=context.emission_owners,
        synthesized_tail=synthesized_tail,
        retain_target_maps=retain_target_maps,
    )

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
    return "\n".join(lines) + "\n", matches, target_maps


def _render_emission_groups(
    *,
    region_id: str,
    emissions: list[_RuleEmission],
    emission_owners: dict[int, int],
    synthesized_tail: tuple[str, ...] | None,
    retain_target_maps: bool,
) -> tuple[list[str], list[dict[str, Any]]]:
    """Render selected rule emissions and optionally retain exact map labels."""

    if not retain_target_maps:
        body = [
            line
            for emission in emissions
            for line in (
                *emission.prefix,
                *(f"    {item}" for item in emission.instructions),
            )
        ]
        body.extend(f"    {item}" for item in synthesized_tail or ())
        return body, []

    by_offset = {emission.source_offset: emission for emission in emissions}
    if len(by_offset) != len(emissions):
        _decline(
            "RULE_TARGET_MAP_COVER_UNPROVEN",
            "mapped emission has duplicate source offsets",
        )
    source_index = {
        emission.source_offset: index for index, emission in enumerate(emissions)
    }
    owner_for_offset: dict[int, int] = {}
    for index, emission in enumerate(emissions):
        if emission.instructions:
            owner_for_offset[emission.source_offset] = emission.source_offset
            continue
        owner = emission_owners.get(emission.source_offset)
        if owner is None:
            adjacent = [
                candidate.source_offset
                for candidate in (
                    emissions[index - 1] if index else None,
                    emissions[index + 1] if index + 1 < len(emissions) else None,
                )
                if candidate is not None and candidate.instructions
            ]
            if len(adjacent) == 1 and not emission.prefix:
                owner = adjacent[0]
        if (
            owner is None
            or owner not in by_offset
            or not by_offset[owner].instructions
            or emission.prefix
        ):
            _decline(
                "RULE_TARGET_MAP_COVER_UNPROVEN",
                "an empty or consumed rule lacks one proven emitting owner",
            )
        owner_for_offset[emission.source_offset] = owner

    grouped_offsets: dict[int, list[int]] = {}
    for emission in emissions:
        grouped_offsets.setdefault(
            owner_for_offset[emission.source_offset], []
        ).append(emission.source_offset)
    ordered_owners = sorted(
        grouped_offsets,
        key=lambda owner: min(source_index[item] for item in grouped_offsets[owner]),
    )
    flattened = [
        offset
        for owner in ordered_owners
        for offset in sorted(grouped_offsets[owner], key=source_index.__getitem__)
    ]
    if flattened != [emission.source_offset for emission in emissions]:
        _decline(
            "RULE_TARGET_MAP_COVER_UNPROVEN",
            "emission owners do not form a contiguous source-order cover",
        )
    if [source_index[owner] for owner in ordered_owners] != sorted(
        source_index[owner] for owner in ordered_owners
    ):
        _decline(
            "RULE_TARGET_MAP_COVER_UNPROVEN",
            "emission owner order disagrees with source order",
        )
    if synthesized_tail and not ordered_owners:
        _decline(
            "RULE_TARGET_MAP_TAIL_UNPROVEN",
            "a synthesized tail has no final emitting owner",
        )

    sanitized_region = re.sub(r"[^A-Za-z0-9_]", "_", region_id)
    if not sanitized_region:
        _decline("RULE_TARGET_MAP_NAME_INVALID", "region ID has no safe label form")
    body: list[str] = []
    target_maps: list[dict[str, Any]] = []
    names: set[str] = set()
    for ordinal, owner in enumerate(ordered_owners):
        emission = by_offset[owner]
        start_label = (
            f"__armport_rule_map_{sanitized_region}_{ordinal}_begin"
        )
        end_label = f"__armport_rule_map_{sanitized_region}_{ordinal}_end"
        mapping_id = f"rule-map-{sanitized_region}-{ordinal}"
        declared_names = {start_label, end_label, mapping_id}
        if len(declared_names) != 3 or names & declared_names:
            _decline(
                "RULE_TARGET_MAP_NAME_COLLISION",
                "sanitized rule-map names collide",
            )
        names.update(declared_names)
        body.extend(emission.prefix)
        body.append(f"{start_label}:")
        body.extend(f"    {item}" for item in emission.instructions)
        includes_tail = bool(
            synthesized_tail and ordinal == len(ordered_owners) - 1
        )
        if includes_tail:
            body.extend(f"    {item}" for item in synthesized_tail or ())
        body.append(f"{end_label}:")
        target_maps.append(
            {
                "mapping_id": mapping_id,
                "region_id": region_id,
                "source_instruction_ids": [
                    by_offset[offset].instruction_id
                    for offset in sorted(
                        grouped_offsets[owner], key=source_index.__getitem__
                    )
                ],
                "start_label": start_label,
                "end_label": end_label,
                "includes_synthesized_tail": includes_tail,
            }
        )
    return body, target_maps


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


def _fixed_pointer_access_lane_is_supported(request: EngineRequest) -> bool:
    classification = request.packet.get("classification") or {}
    accesses = request.packet.get("memory_accesses")
    if (
        classification.get("lane") != "context_sensitive"
        or set(classification.get("reasons", []))
        != {"fixed-offset access through a proven origin"}
        or classification.get("layout_sensitive") is not True
        or request.layout_facts
        or not isinstance(accesses, list)
        or not accesses
    ):
        return False
    symbol = str(request.packet.get("symbol", "")).split("@", 1)[0]
    prototypes = request.module_context.get("known_prototypes", {})
    prototype = prototypes.get(symbol) if isinstance(prototypes, dict) else None
    arguments = prototype.get("arguments") if isinstance(prototype, dict) else None
    pointer_arguments = {
        f"r{index}"
        for index, argument in enumerate(arguments[:4])
        if isinstance(argument, dict) and argument.get("role") == "pointer"
    } if isinstance(arguments, list) else set()
    return all(
        isinstance(item, dict)
        and str(item.get("base", "")).lower() in pointer_arguments
        and item.get("index") is None
        and item.get("writeback") is False
        and isinstance(item.get("offset"), int)
        and isinstance(item.get("width"), int)
        and item.get("width") in {1, 2, 4}
        and item.get("direction") in {"read", "write"}
        for item in accesses
    )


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

    (
        global_rules,
        global_skips,
        global_pointer_writes,
        global_emission_owners,
    ) = _plan_global_rules(packet, instructions)
    jump_rules, jump_skips, jump_emission_owners = (
        _plan_a32_jump_table_rules(packet, instructions)
    )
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
    stack_rules, stack_emission_owners = _plan_stack_rules(
        packet, instructions
    )
    call_targets = frozenset(str(item) for item in packet.get("calls", []))
    call_lowerings = _call_lowerings(request, call_targets)
    (
        direct_call_rules,
        direct_call_skips,
        legacy_call_branches,
        direct_call_emission_owners,
    ) = (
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
            **global_emission_owners,
            **jump_emission_owners,
            **direct_call_emission_owners,
            **stack_emission_owners,
        },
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




def _is_memory_mnemonic(mnemonic: str) -> bool:
    return mnemonic in {"ldr", "str", "ldrb", "strb", "ldrh", "strh", "ldrsb", "ldrsh"}
