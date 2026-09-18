"""Role-aware lowering for an admitted wide-data function in the rule engine."""

from __future__ import annotations

from collections import deque
from typing import Any

from .errors import ProviderError
from .layout import map_wide_source_offset
from .memory_calls import COPY_ARGUMENTS
from .provenance import _build_blocks
from .rule_operands import _decline, _mnemonic, _operands, _register
from .translation_engine import EngineRequest


def lower_wide_function(
    request: EngineRequest, *, retain_target_maps: bool = False,
) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]], dict[str, Any], list[dict[str, Any]]]:
    plan = request.wide_plan
    if (request.region.kind != "full_function" or not isinstance(plan, dict)
            or plan.get("address_profile") != "wide_data64"
            or not isinstance(plan.get("sites"), list)):
        _decline("WIDE_PLAN_MISSING", "wide lowering needs an admitted whole-function plan")
    packet = request.packet
    instructions = packet.get("instructions")
    planned = request.function_plan.get("instructions")
    if (not isinstance(instructions, list) or not instructions
            or not isinstance(planned, list) or len(instructions) != len(planned)
            or len(instructions) != len(request.region.instruction_ids)):
        _decline("WIDE_PLAN_MISMATCH", "canonical instruction cover changed")
    by_offset = {int(item["offset"]): item for item in instructions}
    if len(by_offset) != len(instructions):
        _decline("WIDE_PLAN_MISMATCH", "source instruction offsets are duplicated")
    ordered = [by_offset.get(int(item["offset"])) for item in planned]
    if any(item is None for item in ordered) or any(
        str(item.get("instruction_id")) != instruction_id
        for item, instruction_id in zip(planned, request.region.instruction_ids)
    ):
        _decline("WIDE_PLAN_MISMATCH", "function plan instruction IDs changed")
    instructions = ordered
    frozen_source = request.function_plan.get("wide_source_instructions")
    current_source = [
        {
            "offset": int(instruction["offset"]),
            "size": int(instruction.get("size", 0)),
            "mnemonic": str(instruction.get("mnemonic", "")),
            "operands": instruction.get("operands", []),
            "registers_read": instruction.get("registers_read", []),
            "registers_written": instruction.get("registers_written", []),
            "writeback": bool(instruction.get("writeback", False)),
        }
        for instruction in instructions
    ]
    if frozen_source != current_source:
        _decline("WIDE_PLAN_MISMATCH", "source instruction operands or effects changed")
    sites = _site_index(plan, packet, by_offset)
    layouts = {str(item["object_family"]): item for item in request.layout_facts}
    references = {str(item["object_family"]): item
                  for item in plan.get("family_references", [])}
    if set(layouts) != set(references) or any(
        reference.get("ledger_version") != 3
        or [(field["armv7_offset"], field["role"])
            for field in layouts[name].get("fields", [])]
        != [(field["armv7_offset"], field["role"])
            for field in reference.get("field_references", [])]
        for name, reference in references.items()
    ):
        _decline("WIDE_LAYOUT_CONTRACT_MISMATCH", "wide plan and layout families disagree")
    if any(item.get("outcome") == "native_lp64" for item in layouts.values()):
        _decline("WIDE_LAYOUT_VERSION_UNSUPPORTED", "version-2 LP64 is not wide data proof")
    prototypes = request.module_context.get("known_prototypes", {})
    if not isinstance(prototypes, dict):
        _decline("WIDE_SIGNATURE_MISSING", "known prototypes are malformed")
    own = _prototype(prototypes, str(packet["symbol"]).split("@", 1)[0])
    states = _role_states(instructions, sites, layouts, prototypes, own)
    labels = _branch_labels(instructions)
    saved = sorted({
        _mapped_name(str(reg).lower(), "x")
        for instruction in instructions
        for reg in instruction.get("registers_written", [])
        if str(reg).lower() in {f"r{index}" for index in range(4, 12)}
    }, key=lambda value: int(value[1:]))
    prologue = ["stp x29, x30, [sp, #-16]!", "mov x29, sp"]
    epilogue = []
    for register in saved:
        prologue.append(f"str {register}, [sp, #-16]!")
    for register in reversed(saved):
        epilogue.append(f"ldr {register}, [sp], #16")
    epilogue.extend(["ldp x29, x30, [sp], #16", "ret"])
    symbol = str(packet["symbol"])
    lines = [".text", ".p2align 2", f".global {symbol}",
             *([] if packet.get("exported") else [f".hidden {symbol}"]),
             f".type {symbol}, %function", f"{symbol}:",
             *(["__armport_wide_map_0_start:"] if retain_target_maps else []),
             *(f"    {line}" for line in prologue)]
    rules: list[dict[str, Any]] = []
    site_maps: list[dict[str, Any]] = []
    target_maps: list[dict[str, Any]] = []
    code_offset = len(prologue) * 4
    for ordinal, (instruction_id, instruction) in enumerate(
        zip(request.region.instruction_ids, instructions)
    ):
        offset = int(instruction["offset"])
        if retain_target_maps and ordinal:
            lines.append(f"__armport_wide_map_{ordinal - 1}_end:")
            lines.append(f"__armport_wide_map_{ordinal}_start:")
        if offset in labels:
            lines.append(f".Lsrc_{offset:x}:")
        rule_id, emitted = _emit_instruction(
            instruction, states[offset], sites.get(offset, []), layouts,
            prototypes, own, packet, request,
        )
        code_size = 4 * sum(not line.endswith(":") for line in emitted)
        site_map = {
            "source_instruction_id": instruction_id,
            "source_offset": offset,
            "start_offset": code_offset,
            "end_offset": code_offset + code_size,
            "rule_id": rule_id,
            "object_families": sorted({
                name for site in sites.get(offset, [])
                for name in site.get("object_families", [])
            }),
        }
        if rule_id == "wide.move":
            operands = _operands(instruction)
            source = _register(operands[1])
            if source is None:
                _decline("WIDE_MOVE_SHAPE", "mapped move lacks a source register")
            width = "x" if states[offset].get(source) == "pointer" else "w"
            site_map["move_contract"] = {
                "source_register": source,
                "destination_register": _register(operands[0]),
                "width": width,
            }
        if rule_id == "wide.pointer_bias":
            operands = _operands(instruction)
            site_map["pointer_bias_contract"] = {
                "destination_register": _register(operands[0]),
                "source_register": _register(operands[1]),
                "target_delta": int(emitted[0].rsplit("#", 1)[1]),
            }
        if _mnemonic(instruction) in {"ldr", "str"}:
            data_role, target_offset, stride, owner_family = _memory_role_and_offset(
                instruction, sites.get(offset, []), layouts,
            )
            accesses = [site["source_record"] for site in sites.get(offset, [])
                        if str(site.get("record_id", "")).startswith(
                            ("wide_field_accesses:", "wide_array_accesses:"))]
            if len(accesses) != 1:
                _decline("WIDE_MEMORY_SITE_MISSING", "memory site has no exact source access")
            access = accesses[0]
            site_map["memory_contract"] = {
                "role": data_role,
                "object_family": owner_family,
                "target_offset": target_offset,
                "target_stride": stride["aarch64_stride"] if stride else None,
                "source_layout_offset": access.get("source_offset"),
                "source_base_bias": access.get("origin", {}).get("bias"),
            }
        if _mnemonic(instruction) == "bl":
            target = str(_operands(instruction)[0].get("label", ""))
            site_map["boundary_contract"] = _wide_call_edge(
                request, packet=packet, offset=offset, target=target,
            )
            if target in {"malloc", "calloc", "realloc", "free"}:
                call_contract = _wide_runtime_call_contract(
                    request, target=target, sites=sites.get(offset, []),
                    layouts=layouts, packet=packet, offset=offset,
                )
                site_map["call_contract"] = call_contract
            if target in {"malloc", "calloc", "realloc"}:
                allocation_id = f"{packet['function_id']}:allocation:{offset}"
                owners = [(family, fact) for family in layouts.values()
                          for fact in family.get("allocation_facts", [])
                          if fact["site_id"] == allocation_id]
                if len(owners) == 1 and owners[0][0].get("target_padding"):
                    family, fact = owners[0]
                    site_map["padding_contract"] = {
                        "object_family": family["object_family"],
                        "element_count": fact["target_size_expression"]["element_count"],
                        "target_stride": family["aarch64_size"],
                        "ranges": family["target_padding"],
                        "program": emitted[
                            emitted.index(f"bl {call_contract['runtime_symbol']}") + 1:
                        ],
                    }
        site_maps.append(site_map)
        code_offset += code_size
        lines.extend(f"    {line}" if not line.endswith(":") else line
                     for line in emitted)
        rules.append({"instruction_id": instruction_id, "source_offset": offset,
                      "source_mnemonic": _mnemonic(instruction), "rule_id": rule_id})
        if retain_target_maps:
            target_maps.append({
                "mapping_id": f"wide:{ordinal}",
                "region_id": request.region.region_id,
                "source_instruction_ids": [instruction_id],
                "start_label": f"__armport_wide_map_{ordinal}_start",
                "end_label": f"__armport_wide_map_{ordinal}_end",
                "includes_synthesized_tail": ordinal == len(instructions) - 1,
            })
    lines.append(".Lwide_epilogue:")
    lines.extend(f"    {line}" for line in epilogue)
    if retain_target_maps:
        lines.append(f"__armport_wide_map_{len(instructions) - 1}_end:")
    lines.append(f".size {symbol}, .-{symbol}")
    return "\n".join(lines) + "\n", rules, site_maps, {
        "kind": "callee_save_only_v1",
        "saved_registers": saved,
        "source_addressable_slots": [],
        "compiler_spills": [],
    }, target_maps


def _site_index(
    plan: dict[str, Any], packet: dict[str, Any], by_offset: dict[int, Any]
) -> dict[int, list[dict[str, Any]]]:
    result: dict[int, list[dict[str, Any]]] = {}
    function_id = str(packet["function_id"])
    for site in plan["sites"]:
        if not isinstance(site, dict) or site.get("status") != "admitted":
            _decline("WIDE_SITE_UNADMITTED", "wide site is not admitted")
        instruction_id = site.get("instruction_id")
        if instruction_id is None:
            continue
        prefix = f"{function_id}:instruction:"
        if not isinstance(instruction_id, str) or not instruction_id.startswith(prefix):
            _decline("WIDE_SITE_MISMATCH", "wide site names another function")
        try:
            offset = int(instruction_id[len(prefix):])
        except ValueError:
            _decline("WIDE_SITE_MISMATCH", "wide site has an invalid instruction ID")
        instruction = by_offset.get(offset)
        if instruction is None:
            _decline("WIDE_SITE_MISMATCH", "wide site names an absent instruction")
        source = site.get("source_record", {})
        operation = source.get("operation") if isinstance(source, dict) else None
        if operation and operation in {"mov", "add", "sub", "cmp", "ldr", "str", "bl", "bx"}:
            if operation != _mnemonic(instruction):
                _decline("WIDE_SITE_MISMATCH", "wide site operation changed")
        if _mnemonic(instruction) == "bl" and isinstance(source, dict):
            target = source.get("target")
            operands = _operands(instruction)
            actual = operands[0].get("label") if len(operands) == 1 else None
            if target is not None and target != actual:
                _decline("WIDE_SITE_MISMATCH", "wide call target changed")
        if operation == "mov" and isinstance(source, dict):
            operands = _operands(instruction)
            if len(operands) != 2:
                _decline("WIDE_SITE_MISMATCH", "wide move shape changed")
            destination = source.get("destination_register", source.get("destination"))
            if destination is not None and destination != _register(operands[0]):
                _decline("WIDE_SITE_MISMATCH", "wide move destination changed")
            if source.get("register") is not None and source["register"] != _register(operands[1]):
                _decline("WIDE_SITE_MISMATCH", "wide move source changed")
        result.setdefault(offset, []).append(site)
    return result


def _prototype(prototypes: dict[str, Any], symbol: str) -> dict[str, Any]:
    value = prototypes.get(symbol)
    if (not isinstance(value, dict) or value.get("arguments_complete") is not True
            or value.get("variadic") or not isinstance(value.get("arguments"), list)):
        _decline("WIDE_SIGNATURE_MISSING", f"{symbol}: complete nonvariadic signature is required")
    if any(not isinstance(argument, dict) or argument.get("role") not in {
        "pointer", "signed_integer", "unsigned_integer", "size"
    } for argument in value["arguments"]):
        _decline("WIDE_SIGNATURE_MISSING", f"{symbol}: unsupported argument role")
    if len(value["arguments"]) > 4:
        _decline("WIDE_SIGNATURE_MISSING", f"{symbol}: stack arguments are unsupported")
    if value.get("return_role") not in {None, "void", "pointer", "signed_integer", "unsigned_integer", "size"}:
        _decline("WIDE_SIGNATURE_MISSING", f"{symbol}: unsupported return role")
    return value


def _role_states(
    instructions: list[dict[str, Any]], sites: dict[int, list[dict[str, Any]]],
    layouts: dict[str, dict[str, Any]], prototypes: dict[str, Any], own: dict[str, Any],
) -> dict[int, dict[str, str]]:
    blocks, successors = _build_blocks(instructions)
    initial = {
        f"r{index}": "pointer" if argument["role"] == "pointer" else "scalar"
        for index, argument in enumerate(own["arguments"])
    }
    entry = min(blocks)
    incoming: dict[int, dict[str, str]] = {entry: initial}
    states: dict[int, dict[str, str]] = {}
    queue = deque([entry])
    while queue:
        block = queue.popleft()
        state = dict(incoming[block])
        for instruction in blocks[block]:
            offset = int(instruction["offset"])
            previous = states.get(offset)
            if previous is not None and previous != state:
                _decline("WIDE_ROLE_JOIN_CONFLICT", "instruction has conflicting register roles")
            states[offset] = dict(state)
            _validate_pointer_uses(instruction, state, sites.get(offset, []))
            _transfer_role(instruction, state, sites.get(offset, []), layouts, prototypes, own)
        for successor in successors[block]:
            previous = incoming.get(successor)
            if previous is None:
                incoming[successor] = dict(state)
                queue.append(successor)
            elif previous != state:
                _decline("WIDE_ROLE_JOIN_CONFLICT", "control-flow join changes a register role")
    if set(states) != {int(item["offset"]) for item in instructions}:
        _decline("WIDE_UNREACHABLE_INSTRUCTION", "wide function has an unproved instruction path")
    return states


def _validate_pointer_uses(
    instruction: dict[str, Any], state: dict[str, str], sites: list[dict[str, Any]]
) -> None:
    covered = {
        str(record.get("register"))
        for site in sites for record in (site.get("source_record"),)
        if isinstance(record, dict) and record.get("register")
        and site.get("role") == "pointer"
    }
    offset = int(instruction["offset"])
    for site in sites:
        source = site.get("source_record")
        if isinstance(source, dict) and source.get("register") and site.get("role") == "pointer":
            if state.get(str(source["register"])) != "pointer":
                _decline("WIDE_ROLE_CONFLICT", f"pointer role disagrees at source offset {offset}")
    reads = instruction.get("registers_read", [])
    if _mnemonic(instruction) == "bl":
        reads = [name for name in reads
                 if str(name).lower() in covered]
    for register in reads:
        name = str(register).lower()
        if state.get(name) == "pointer" and name not in covered:
            _decline("WIDE_SITE_MISSING", f"pointer use at source offset {offset} lacks a site")


def _transfer_role(
    instruction: dict[str, Any], state: dict[str, str], sites: list[dict[str, Any]],
    layouts: dict[str, dict[str, Any]], prototypes: dict[str, Any], own: dict[str, Any],
) -> None:
    mnemonic = _mnemonic(instruction)
    operands = _operands(instruction)
    destination = _register(operands[0]) if operands else None
    if mnemonic == "mov" and destination:
        source = _register(operands[1]) if len(operands) > 1 else None
        state[destination] = (
            state.get(source, "scalar") if source else
            "pointer" if destination == "r0" and own.get("return_role") == "pointer"
            and len(operands) == 2 and operands[1].get("value") == 0 else "scalar"
        )
    elif mnemonic == "ldr" and destination:
        role, _, _, _ = _memory_role_and_offset(instruction, sites, layouts)
        state[destination] = "pointer" if role == "pointer" else "scalar"
    elif mnemonic in {"add", "sub"} and destination:
        difference = any(site.get("pointer_difference") for site in sites)
        pointer = not difference and any(
            site["use_kind"] in {"comparison_arithmetic", "alias_transfer"}
            and site.get("role") == "pointer" for site in sites
        )
        state[destination] = "pointer" if pointer else "scalar"
    elif mnemonic == "bl":
        target = str(operands[0].get("label", "")).split("@", 1)[0]
        prototype = _prototype(prototypes, target)
        for index, argument in enumerate(prototype["arguments"]):
            role = "pointer" if argument["role"] == "pointer" else "scalar"
            if state.get(f"r{index}") != role:
                _decline("WIDE_CALL_ROLE_CONFLICT", f"{target}: argument role disagrees")
        for index in range(4):
            state.pop(f"r{index}", None)
        state.pop("r12", None)
        if prototype.get("return_role") not in {None, "void"}:
            state["r0"] = (
                "pointer" if prototype["return_role"] == "pointer" else "scalar"
            )
    elif destination and mnemonic not in {"str", "cmp", "bx", "beq", "bne", "b"}:
        if state.get(destination) == "pointer":
            _decline("WIDE_POINTER_W_WRITE", "unplanned instruction writes a live pointer")
        state[destination] = "scalar"


def _memory_role_and_offset(
    instruction: dict[str, Any], sites: list[dict[str, Any]],
    layouts: dict[str, dict[str, Any]],
) -> tuple[str, int, dict[str, Any] | None, str]:
    operands = _operands(instruction)
    if len(operands) != 2 or operands[1].get("type") != "memory":
        _decline("WIDE_MEMORY_SHAPE", "memory operands changed")
    memory = operands[1]
    if instruction.get("writeback"):
        _decline("WIDE_MEMORY_SHAPE", "source writeback has no wide layout rule")
    base = str(memory.get("base", "")).lower()
    index = memory.get("index")
    displacement = memory.get("displacement", 0)
    if type(displacement) is not int:
        _decline("WIDE_MEMORY_SITE_MISMATCH", "source displacement is not an integer")
    raw_matches = [site for site in sites
               if site.get("use_kind") in {"field_access", "array_access"}
               and str(site.get("record_id", "")).startswith(
                   ("wide_field_accesses:", "wide_array_accesses:")
               )
               and site.get("source_record", {}).get("register") == base]
    matches = list({
        (site["source_record"].get("site_id"), tuple(site.get("object_families", []))): site
        for site in raw_matches
    }.values())
    if len(matches) != 1:
        _decline("WIDE_MEMORY_SITE_MISSING", "memory base lacks one exact layout site")
    site = matches[0]
    source = site["source_record"]
    origin = source.get("origin")
    base_bias = origin.get("bias", 0) if isinstance(origin, dict) else None
    if (type(base_bias) is not int or source.get("operation") != _mnemonic(instruction)
            or source.get("index_register") != index
            or source.get("direction") != ("read" if _mnemonic(instruction).startswith("ldr") else "write")
            or source.get("source_offset") != base_bias + displacement
            or source.get("access_width") != 4):
        _decline("WIDE_MEMORY_SITE_MISMATCH", "canonical memory operands changed")
    if index is None:
        names = [name for name in site.get("object_families", [])
                 if name in layouts and any(
                     field["armv7_offset"] == source["source_offset"]
                     for field in layouts[name]["fields"]
                 )]
        if len(names) != 1:
            _decline("WIDE_LAYOUT_FAMILY_MISSING", "field site lacks one frozen family")
        family = layouts[names[0]]
        fields = [field for field in family["fields"]
                  if field["armv7_offset"] == source["source_offset"]]
        if len(fields) != 1:
            _decline("WIDE_FIELD_MISSING", "source field lacks a target offset")
        field = fields[0]
        try:
            target_base_bias = map_wide_source_offset(family, base_bias)
        except ProviderError as error:
            _decline("WIDE_POINTER_BIAS_RANGE", str(error))
        return field["role"], field["aarch64_offset"] - target_base_bias, None, names[0]
    stride_id = f"{source['function_id']}:stride:{instruction['offset']}"
    names = [name for name in site.get("object_families", [])
             if name in layouts and any(
                 fact["site_id"] == stride_id
                 for fact in layouts[name]["stride_facts"]
             )]
    if len(names) != 1:
        _decline("WIDE_LAYOUT_FAMILY_MISSING", "array site lacks one frozen family")
    family = layouts[names[0]]
    strides = [fact for fact in family["stride_facts"]
               if fact["site_id"] == stride_id]
    if len(strides) != 1 or strides[0]["armv7_stride"] != source.get("source_stride"):
        _decline("WIDE_ARRAY_STRIDE_MISMATCH", "indexed site lacks frozen stride")
    if strides[0]["role"] not in {"pointer_array", "record_array"}:
        _decline("WIDE_ARRAY_ROLE_UNSUPPORTED", "indexed array role is unsupported")
    try:
        target_base_bias = map_wide_source_offset(family, base_bias)
        target_element = map_wide_source_offset(family, base_bias + displacement)
    except ProviderError as error:
        _decline("WIDE_POINTER_BIAS_RANGE", str(error))
    if strides[0]["role"] == "pointer_array":
        return "pointer", target_element - target_base_bias, strides[0], names[0]
    fields = [field for field in family["fields"]
              if field["armv7_offset"] == source["source_offset"]
              and field["armv7_width"] == source["access_width"]]
    if len(fields) != 1:
        _decline("WIDE_RECORD_FIELD_MISSING", "indexed record field has no frozen width")
    return fields[0]["role"], fields[0]["aarch64_offset"] - target_base_bias, strides[0], names[0]


def _mapped_name(register: str, width: str) -> str:
    if register in {"ip", "r12"}:
        return f"{width}16"
    if register.startswith("r") and register[1:].isdigit():
        number = int(register[1:])
        if 0 <= number <= 3:
            return f"{width}{number}"
        if 4 <= number <= 11:
            return f"{width}{number + 15}"
    _decline("WIDE_REGISTER_UNSUPPORTED", f"source register {register!r} has no target mapping")


def _scratch_registers(state: dict[str, str], count: int) -> list[str]:
    """Allocate scratch X views without touching mapped live source values."""
    live = {_mapped_name(register, "x") for register in state
            if register == "ip" or register.startswith("r") and register[1:].isdigit()}
    available = [register for register in ("x17", "x15", "x14", "x13", "x12", "x11")
                 if register not in live]
    if len(available) < count:
        _decline("WIDE_SCRATCH_UNAVAILABLE", "no safe scratch registers remain")
    return available[:count]


def _branch_labels(instructions: list[dict[str, Any]]) -> set[int]:
    offsets = {int(item["offset"]) for item in instructions}
    targets = set()
    for instruction in instructions:
        if _mnemonic(instruction) not in {"b", "beq", "bne"}:
            continue
        operand = _operands(instruction)[0]
        label = operand.get("label")
        if not isinstance(label, str) or not label.startswith(".Lsrc_"):
            _decline("WIDE_BRANCH_TARGET", "branch target is not local")
        try:
            target = int(label[6:], 16)
        except ValueError:
            _decline("WIDE_BRANCH_TARGET", "branch target is malformed")
        if target not in offsets:
            _decline("WIDE_BRANCH_TARGET", "branch target has no source instruction")
        targets.add(target)
    return targets


def _wide_runtime_call_contract(
    request: EngineRequest,
    *,
    target: str,
    sites: list[dict[str, Any]],
    layouts: dict[str, dict[str, Any]],
    packet: dict[str, Any],
    offset: int,
) -> dict[str, Any]:
    """Bind one source allocator edge to one runtime symbol and family tag."""

    runtime = request.wide_plan.get("wide_runtime", {}) if request.wide_plan else {}
    runtime_call = runtime.get("calls", {}).get(target)
    adapters = [
        item for item in request.wide_plan.get("call_adapters", [])
        if item.get("target") == target
    ] if request.wide_plan else []
    if (
        not isinstance(runtime_call, dict)
        or not isinstance(runtime_call.get("runtime_symbol"), str)
        or len(adapters) != 1
        or adapters[0].get("runtime_symbol") != runtime_call["runtime_symbol"]
        or adapters[0].get("runtime_contract_id") != runtime.get("contract_id")
    ):
        _decline("WIDE_RUNTIME_CONTRACT_MISSING", f"{target}: runtime binding is absent")

    allocation_id = f"{packet['function_id']}:allocation:{offset}"
    owners = [
        (name, fact)
        for name, family in layouts.items()
        for fact in family.get("allocation_facts", [])
        if fact.get("site_id") == allocation_id
    ]
    if target in {"malloc", "calloc", "realloc"}:
        if len(owners) != 1:
            _decline("WIDE_ALLOCATION_LAYOUT_MISSING", "runtime call has no unique family")
        family_name, fact = owners[0]
        target_expression = fact.get("target_size_expression")
        source_expression = fact.get("element_count_provenance")
        if not isinstance(target_expression, dict) or not isinstance(source_expression, dict):
            _decline("WIDE_ALLOCATION_LAYOUT_MISSING", "runtime size expressions are absent")
    else:
        family_names = {
            str(name)
            for site in sites
            for name in site.get("object_families", [])
            if name in layouts
        }
        if len(family_names) != 1:
            _decline("WIDE_ALLOCATION_LAYOUT_MISSING", "free has no unique family")
        family_name = next(iter(family_names))
        source_expression = None
        target_expression = None

    tags = {
        str(item.get("name")): item.get("tag")
        for item in runtime.get("families", [])
        if isinstance(item, dict)
    }
    family_tag = tags.get(family_name)
    flags = runtime.get("flags", {}).get("zero_returns_null")
    if type(family_tag) is not int or family_tag <= 0 or type(flags) is not int:
        _decline("WIDE_RUNTIME_CONTRACT_MISSING", "runtime family or flags are absent")
    return {
        "runtime_contract_id": runtime["contract_id"],
        "original_symbol": target,
        "runtime_symbol": runtime_call["runtime_symbol"],
        "source_size_expression": source_expression,
        "target_size_expression": target_expression,
        "null_failure_convention": runtime.get("zero_size_policy"),
        "object_family": family_name,
        "family_tag": family_tag,
        "flags": flags,
    }


def _wide_call_edge(
    request: EngineRequest, *, packet: dict[str, Any], offset: int, target: str,
) -> dict[str, Any]:
    edges = [
        item for item in (request.wide_plan or {}).get("call_edges", [])
        if item.get("function_id") == packet.get("function_id")
        and item.get("source_offset") == offset
    ]
    if (len(edges) != 1 or edges[0].get("source_symbol") != target
            or edges[0].get("boundary_class") not in {
                "translated_wide_internal", "native_pointer_only", "native_layout_adapter",
            }
            or not isinstance(edges[0].get("target_symbol"), str)
            or not edges[0]["target_symbol"]):
        _decline("WIDE_CALL_BOUNDARY_MISSING", "call has no admitted exact boundary")
    return edges[0]


def _emit_instruction(
    instruction: dict[str, Any], state: dict[str, str], sites: list[dict[str, Any]],
    layouts: dict[str, dict[str, Any]], prototypes: dict[str, Any], own: dict[str, Any],
    packet: dict[str, Any], request: EngineRequest,
) -> tuple[str, list[str]]:
    mnemonic = _mnemonic(instruction)
    operands = _operands(instruction)
    offset = int(instruction["offset"])
    if mnemonic == "bx" and len(operands) == 1 and _register(operands[0]) == "lr":
        expected = own.get("return_role")
        if expected == "pointer" and state.get("r0") != "pointer":
            _decline("WIDE_RETURN_ROLE_CONFLICT", "pointer return lost its X value")
        return "wide.return", ["b .Lwide_epilogue"]
    if mnemonic in {"b", "beq", "bne"}:
        operand = operands[0] if len(operands) == 1 else {}
        label = operand.get("label")
        if not isinstance(label, str) or not label.startswith(".Lsrc_"):
            _decline("WIDE_BRANCH_TARGET", "branch target changed")
        try:
            target_offset = int(label[6:], 16)
        except ValueError:
            _decline("WIDE_BRANCH_TARGET", "branch target changed")
        suffix = "" if mnemonic == "b" else f".{mnemonic[1:]}"
        return "wide.branch", [f"b{suffix} .Lsrc_{target_offset:x}"]
    if mnemonic == "bl":
        target = str(operands[0].get("label", "")) if len(operands) == 1 else ""
        if target not in packet.get("calls", []):
            _decline("WIDE_CALL_TARGET_MISMATCH", "call target changed")
        edge = _wide_call_edge(request, packet=packet, offset=offset, target=target)
        prototype = _prototype(prototypes, target.split("@", 1)[0])
        source_signature = {
            "arguments": [item["role"] for item in prototype["arguments"]],
            "return_role": prototype.get("return_role"),
        }
        if edge.get("source_signature") != source_signature:
            _decline("WIDE_CALL_SIGNATURE_MISMATCH", "call prototype differs from the frozen edge")
        for index, argument in enumerate(prototype["arguments"]):
            expected = "pointer" if argument["role"] == "pointer" else "scalar"
            if state.get(f"r{index}") != expected:
                _decline("WIDE_CALL_ROLE_CONFLICT", "call argument role changed")
        setup = []
        call_contract = None
        if target in {"malloc", "calloc", "realloc", "free"}:
            call_contract = _wide_runtime_call_contract(
                request, target=target, sites=sites, layouts=layouts,
                packet=packet, offset=offset,
            )
        if target in {"malloc", "calloc", "realloc"}:
            facts = [(family, fact) for family in layouts.values()
                     for fact in family.get("allocation_facts", [])
                     if fact["site_id"] == f"{packet['function_id']}:allocation:{offset}"]
            if len(facts) != 1:
                _decline("WIDE_ALLOCATION_LAYOUT_MISSING", "allocator has no frozen size")
            family, fact = facts[0]
            expression = fact.get("target_size_expression", {})
            if target == "calloc":
                count = expression.get("element_count")
                element_size = expression.get("target_element_size")
                if (type(count) is not int or type(element_size) is not int
                        or count <= 0 or element_size <= 0
                        or count * element_size != fact.get("aarch64_size")):
                    _decline("WIDE_ALLOCATION_LAYOUT_MISSING", "calloc extent is not frozen")
                setup.extend(_load_constant("x0", count))
                setup.extend(_load_constant("x1", element_size))
                setup.extend(_load_constant("x2", call_contract["family_tag"]))
                setup.extend(_load_constant("x3", call_contract["flags"]))
            else:
                size_register = "x0" if target == "malloc" else "x1"
                setup.extend(_load_constant(size_register, fact["aarch64_size"]))
                family_register = "x1" if target == "malloc" else "x2"
                flags_register = "x2" if target == "malloc" else "x3"
                setup.extend(_load_constant(family_register, call_contract["family_tag"]))
                setup.extend(_load_constant(flags_register, call_contract["flags"]))
            padding = _initialize_target_padding(
                family, fact, offset
            ) if family.get("target_padding") else []
        else:
            padding = []
        if target == "free":
            setup.extend(_load_constant("x1", call_contract["family_tag"]))
        if edge["boundary_class"] in {"native_pointer_only", "native_layout_adapter"} and target not in {"malloc", "calloc", "realloc", "free"}:
            signature = edge.get("target_signature")
            if not isinstance(signature, dict):
                _decline("WIDE_CALL_SIGNATURE_MISMATCH", "external target signature is absent")
            for index, role in enumerate(signature.get("arguments", [])):
                if role == "native_size":
                    if edge.get("size_argument") == index:
                        count = edge.get("source_byte_count")
                        maximum = edge.get("max_bytes")
                        if (type(count) is not int or type(maximum) is not int
                                or not 0 <= count <= maximum <= 0xffffffff):
                            _decline("WIDE_CALL_SIZE_UNBOUND", "native size has no frozen source count")
                        setup.extend(_load_constant(f"w{index}", count))
                    setup.append(f"uxtw x{index}, w{index}")
        if target in COPY_ARGUMENTS:
            copy_sites = [site for site in sites
                          if site.get("record_id", "").startswith("wide_copy_uses:")
                          and site.get("source_record", {}).get("operation") == target]
            if len(copy_sites) != 1 or copy_sites[0].get("status") != "admitted":
                _decline("LAYOUT_COPY_UNSUPPORTED", "copy has no admitted site")
            site = copy_sites[0]
            families = site.get("object_families", [])
            if len(families) != 1 or families[0] not in layouts:
                _decline("LAYOUT_COPY_UNSUPPORTED", "copy has no unique frozen family")
            facts = [fact for fact in layouts[families[0]].get("copy_facts", [])
                     if fact.get("site_id") == site.get("site_id")]
            if len(facts) != 1 or facts[0].get("source_family") != families[0] or facts[0].get("destination_family") != families[0]:
                _decline("LAYOUT_COPY_UNSUPPORTED", "copy size is not bound to both objects")
            count = site["source_record"].get("byte_count")
            if (not isinstance(count, dict) or count.get("kind") != "constant"
                    or count.get("value") != facts[0].get("element_count_provenance", {}).get("source_size")):
                _decline("LAYOUT_COPY_UNSUPPORTED", "source count changed")
            setup.extend(_load_constant("x2", facts[0]["aarch64_size"]))
        call_target = edge["target_symbol"]
        if call_contract is not None and call_target != call_contract["runtime_symbol"]:
            _decline("WIDE_CALL_BOUNDARY_MISMATCH", "runtime target differs from frozen edge")
        return "wide.call", [*setup, f"bl {call_target}", *padding]
    if mnemonic in {"ldr", "str"}:
        role, target_offset, stride, _ = _memory_role_and_offset(instruction, sites, layouts)
        data = _register(operands[0])
        memory = operands[1]
        base = _mapped_name(str(memory["base"]).lower(), "x")
        value = _mapped_name(str(data), "x" if role == "pointer" else "w")
        if stride is None:
            width = 8 if role == "pointer" else 4
            if (target_offset < 0 or target_offset > 4095 * width
                    or target_offset % width):
                _decline("WIDE_FIELD_OFFSET_RANGE", "target field offset is not encodable")
            address = f"[{base}, #{target_offset}]"
            return f"wide.memory.{role}", [f"{mnemonic} {value}, {address}"]
        index = str(memory["index"]).lower()
        source_shift = memory.get("shift_value")
        if (type(source_shift) is not int or not 0 <= source_shift <= 31
                or (1 << source_shift) != stride["armv7_stride"]
                or memory.get("shift_type", 0) not in {0, 2}):
            _decline("WIDE_ARRAY_INDEX_UNSUPPORTED", "source index expression changed")
        families = [layout for layout in layouts.values()
                    if any(fact["site_id"] == stride["site_id"]
                           for fact in layout.get("stride_facts", []))]
        if len(families) != 1:
            _decline("WIDE_ARRAY_LAYOUT_MISSING", "array extent is ambiguous")
        array_sources = [site["source_record"] for site in sites
                         if site.get("record_id", "").startswith("wide_array_accesses:")
                         and site.get("source_record", {}).get("register")
                         == str(memory["base"]).lower()]
        if len(array_sources) != 1:
            _decline("WIDE_MEMORY_SITE_MISSING", "array base lacks one exact access record")
        source = array_sources[0]
        source_bias = source["origin"].get("bias", 0)
        if type(source_bias) is not int or source_bias < 0:
            _decline("WIDE_ARRAY_INDEX_UNSUPPORTED", "array base has no source bias")
        if stride["role"] == "pointer_array":
            if source_bias % stride["armv7_stride"] or target_offset != 0:
                _decline("WIDE_ARRAY_INDEX_UNSUPPORTED", "pointer-array base is not an element boundary")
            count = (families[0]["armv7_size"] - source_bias) // stride["armv7_stride"]
        else:
            allocation_counts = {
                fact.get("target_size_expression", {}).get("element_count")
                for fact in families[0].get("allocation_facts", [])
            }
            if (len(allocation_counts) != 1
                    or type(next(iter(allocation_counts))) is not int
                    or source_bias >= stride["armv7_stride"]):
                _decline("WIDE_RECORD_EXTENT_UNPROVEN", "indexed record count is not unique")
            count = next(iter(allocation_counts))
        if count <= 0 or count > 0xffffffff:
            _decline("WIDE_ARRAY_BOUNDS_UNSUPPORTED", "array count is not bounded")
        if target_offset < 0 or target_offset > 4095 * (8 if role == "pointer" else 4):
            _decline("WIDE_FIELD_OFFSET_RANGE", "indexed target field offset is not encodable")
        if target_offset % (8 if role == "pointer" else 4):
            _decline("WIDE_FIELD_OFFSET_RANGE", "indexed target field offset is unaligned")
        scratch, scale = _scratch_registers(state, 2)
        count_load = _load_constant("w" + scale[1:], count)
        label = f".Lwide_index_ok_{offset:x}"
        emitted = [
            *count_load, f"cmp {_mapped_name(index, 'w')}, w{scale[1:]}",
            f"b.lo {label}", "brk #0", f"{label}:",
        ]
        if stride["role"] == "pointer_array":
            emitted.append(
                f"{mnemonic} {value}, [{base}, {_mapped_name(index, 'w')}, uxtw #3]"
            )
            return "wide.memory.pointer_array", emitted
        target_stride = stride["aarch64_stride"]
        shift = target_stride.bit_length() - 1
        address_ok = f".Lwide_address_ok_{offset:x}"
        if target_stride == 1 << shift and shift <= 4:
            emitted.append(
                f"adds {scratch}, {base}, {_mapped_name(index, 'w')}, uxtw #{shift}"
            )
            emitted.extend([f"b.cc {address_ok}", "brk #0", f"{address_ok}:"])
        else:
            emitted.append(f"uxtw {scratch}, {_mapped_name(index, 'w')}")
            emitted.extend(_load_constant(scale, target_stride))
            emitted.append(f"madd {scratch}, {scratch}, {scale}, {base}")
            emitted.extend([
                f"cmp {scratch}, {base}", f"b.hs {address_ok}",
                "brk #0", f"{address_ok}:",
            ])
        if target_offset:
            if target_offset <= 4095:
                emitted.append(f"adds {scratch}, {scratch}, #{target_offset}")
            else:
                emitted.extend(_load_constant(scale, target_offset))
                emitted.append(f"adds {scratch}, {scratch}, {scale}")
            field_ok = f".Lwide_field_ok_{offset:x}"
            emitted.extend([f"b.cc {field_ok}", "brk #0", f"{field_ok}:"])
        emitted.append(f"{mnemonic} {value}, [{scratch}, #0]")
        return "wide.memory.record_array", emitted
    if mnemonic == "mov" and len(operands) == 2:
        destination = _register(operands[0])
        source = _register(operands[1])
        if destination is None:
            _decline("WIDE_MOVE_SHAPE", "move destination changed")
        if source:
            width = "x" if state.get(source) == "pointer" else "w"
            if width == "x" and not any(
                site.get("use_kind") == "alias_transfer"
                and site.get("source_record", {}).get("destination_register") == destination
                and site.get("source_record", {}).get("operation") == "mov"
                for site in sites
            ):
                _decline("WIDE_ALIAS_SITE_MISSING", "pointer move lacks an exact alias site")
            return "wide.move", [f"mov {_mapped_name(destination, width)}, {_mapped_name(source, width)}"]
        value = operands[1].get("value")
        if type(value) is not int or not 0 <= value <= 0xffffffff:
            _decline("WIDE_MOVE_SHAPE", "scalar immediate is not ARM32")
        if destination == "r0" and value == 0 and own.get("return_role") == "pointer":
            return "wide.pointer.null", _load_constant("x0", 0)
        return "wide.scalar.constant", _load_constant(_mapped_name(destination, "w"), value)
    if mnemonic == "sub" and len(operands) == 3 and _register(operands[2]):
        destination = _register(operands[0])
        left = _register(operands[1])
        right = _register(operands[2])
        differences = [site for site in sites
                       if site.get("record_id", "").startswith("wide_comparisons:")
                       and site.get("source_record", {}).get("kind") == "pointer_difference"
                       and site.get("source_record", {}).get("register") == left]
        if (destination is None or left is None or right is None
                or state.get(left) != "pointer" or state.get(right) != "pointer"
                or len(differences) != 1):
            _decline("WIDE_POINTER_DIFFERENCE_UNPROVEN", "difference lacks one admitted source site")
        contract = differences[0].get("pointer_difference")
        if not isinstance(contract, dict):
            _decline("WIDE_POINTER_DIFFERENCE_UNPROVEN", "difference lacks a live-object contract")
        source_stride = contract.get("source_stride")
        target_stride = contract.get("target_stride")
        if (type(source_stride) is not int or type(target_stride) is not int
                or not 0 < source_stride < (1 << 63)
                or not 0 < target_stride < (1 << 63)):
            _decline("WIDE_POINTER_DIFFERENCE_UNPROVEN", "difference stride is invalid")
        difference, divisor, remainder = _scratch_registers(state, 3)
        emitted = [f"sub {difference}, {_mapped_name(left, 'x')}, {_mapped_name(right, 'x')}"]
        if target_stride != 1:
            emitted.append(f"mov {remainder}, {difference}")
            emitted.extend(_load_constant(divisor, target_stride))
            emitted.extend([
                f"sdiv {difference}, {difference}, {divisor}",
                f"msub {remainder}, {difference}, {divisor}, {remainder}",
                f"cbz {remainder}, .Lwide_ptrdiff_ok_{offset:x}",
                "brk #0", f".Lwide_ptrdiff_ok_{offset:x}:",
            ])
        if source_stride != 1:
            emitted.extend(_load_constant(divisor, source_stride))
            emitted.append(f"mul {difference}, {difference}, {divisor}")
        emitted.append(f"mov {_mapped_name(destination, 'w')}, w{difference[1:]}")
        return "wide.pointer_difference", emitted
    if mnemonic in {"add", "sub"} and len(operands) == 3:
        destination = _register(operands[0])
        left = _register(operands[1])
        value = operands[2].get("value")
        if destination is None or left is None or type(value) is not int or not 0 <= value <= 4095:
            _decline("WIDE_ARITHMETIC_SHAPE", "arithmetic operands are unsupported")
        pointer = state.get(left) == "pointer"
        if pointer:
            biases = [site for site in sites if site.get("use_kind") == "comparison_arithmetic"
                      and site.get("source_record", {}).get("kind") == "pointer_bias_arithmetic"]
            if len(biases) != 1:
                _decline("WIDE_POINTER_BIAS_UNPROVEN", "pointer bias lacks an exact admitted site")
            if len(biases[0]["object_families"]) != 1:
                _decline("WIDE_POINTER_BIAS_UNPROVEN", "pointer bias has no unique extent")
            family = layouts.get(biases[0]["object_families"][0])
            source_record = biases[0]["source_record"]
            prior_bias = source_record.get("origin", {}).get("bias", 0)
            new_bias = source_record.get("bias")
            expected_bias = prior_bias + (value if mnemonic == "add" else -value)
            if (family is None or type(prior_bias) is not int
                    or type(new_bias) is not int or new_bias != expected_bias):
                _decline("WIDE_POINTER_BIAS_UNPROVEN", "pointer bias evidence changed")
            try:
                target_prior = map_wide_source_offset(family, prior_bias)
                target_new = map_wide_source_offset(family, new_bias)
            except ProviderError as error:
                _decline("WIDE_POINTER_BIAS_RANGE", str(error))
            value = abs(target_new - target_prior)
            if value > 4095:
                _decline("WIDE_POINTER_BIAS_RANGE", "target pointer bias is not encodable")
        width = "x" if pointer else "w"
        return "wide.pointer_bias" if pointer else "wide.scalar.arithmetic", [
            f"{mnemonic} {_mapped_name(destination, width)}, {_mapped_name(left, width)}, #{value}"
        ]
    if mnemonic == "cmp" and len(operands) == 2:
        left = _register(operands[0])
        right = _register(operands[1])
        if left is None:
            _decline("WIDE_COMPARE_SHAPE", "comparison source changed")
        width = "x" if state.get(left) == "pointer" else "w"
        if width == "x" and not any(site.get("use_kind") in {
            "null_comparison", "pointer_equality"} for site in sites):
            _decline("WIDE_COMPARE_SITE_MISSING", "pointer comparison lacks a site")
        if right:
            if state.get(right) != state.get(left):
                _decline("WIDE_COMPARE_ROLE_CONFLICT", "comparison roles disagree")
            rhs = _mapped_name(right, width)
        elif operands[1].get("value") == 0:
            rhs = "xzr" if width == "x" else "wzr"
        else:
            _decline("WIDE_COMPARE_SHAPE", "comparison immediate is unsupported")
        return "wide.compare", [f"cmp {_mapped_name(left, width)}, {rhs}"]
    _decline("WIDE_INSTRUCTION_UNSUPPORTED", f"{mnemonic}: no admitted wide rule")


def _load_constant(register: str, value: int) -> list[str]:
    if type(value) is not int or value < 0 or value > (0xffffffffffffffff if register[0] == "x" else 0xffffffff):
        _decline("WIDE_SIZE_RANGE", "target constant is out of range")
    pieces = [(value >> shift) & 0xffff for shift in range(0, 64 if register[0] == "x" else 32, 16)]
    emitted = [f"movz {register}, #{pieces[0]}"]
    emitted.extend(f"movk {register}, #{part}, lsl #{index * 16}"
                   for index, part in enumerate(pieces[1:], 1) if part)
    return emitted


def _initialize_target_padding(
    family: dict[str, Any], fact: dict[str, Any], offset: int,
) -> list[str]:
    """Zero only target padding after a successful allocation or resize."""
    count = fact.get("target_size_expression", {}).get("element_count")
    stride = family.get("aarch64_size")
    ranges = family.get("target_padding")
    if (type(count) is not int or count <= 0 or type(stride) is not int
            or stride <= 0 or not isinstance(ranges, list)):
        _decline("WIDE_PADDING_CONTRACT", "allocation padding lacks exact element extent")
    done = f".Lwide_padding_done_{offset:x}"
    loop = f".Lwide_padding_element_{offset:x}"
    emitted = ["mov x16, x0", *_load_constant("x17", count),
               f"cbz x16, {done}", f"{loop}:"]
    for index, padding in enumerate(ranges):
        start, width = padding.get("offset"), padding.get("width")
        if (type(start) is not int or type(width) is not int or start < 0
                or width <= 0 or start + width > stride):
            _decline("WIDE_PADDING_CONTRACT", "padding exceeds the frozen object stride")
        byte_loop = f".Lwide_padding_bytes_{offset:x}_{index}"
        emitted.extend([
            *_load_constant("x15", start), "add x15, x16, x15",
            *_load_constant("x14", width), f"{byte_loop}:",
            "strb wzr, [x15], #1", "sub x14, x14, #1",
            f"cbnz x14, {byte_loop}",
        ])
    emitted.extend([
        "sub x17, x17, #1", f"cbz x17, {done}",
        *_load_constant("x15", stride), "add x16, x16, x15",
        f"b {loop}", f"{done}:",
    ])
    return emitted
