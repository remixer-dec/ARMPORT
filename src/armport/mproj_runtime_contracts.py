"""Hash-bound Mproj helper, resolver, return, and runtime-slot contracts."""

from __future__ import annotations

import copy
import hashlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .io import stable_digest
from .mproj_bridge import MprojCache, MprojCacheError
from .mproj_dispatcher import MprojDispatchKey, MprojIsaState
from .mproj_verification_ir import MprojCutpointKind


MPROJ_RUNTIME_CONTRACT_SCHEMA_VERSION = 1
MPROJ_RUNTIME_CONTRACT_VERSION = "typed-hash-bound-runtime-contract-v3-literals"


@dataclass(frozen=True, slots=True)
class MprojImmutableLiteralContract:
    """Hash-bound architectural value for a compiled-away source literal."""

    source_sha256: str
    source_effect_id: str
    guest_pc: int
    isa_state: str
    architectural_pc: int
    literal_address: int
    literal_bytes: bytes
    relocation_interpretation: dict[str, Any]
    destination_register: str
    materialization_kind: str
    addend: int
    resulting_guest_value: int
    contract_id: str

    @classmethod
    def create(
        cls,
        *,
        source_sha256: str,
        source_effect_id: str,
        guest_pc: int,
        isa_state: str,
        architectural_pc: int,
        literal_address: int,
        literal_bytes: bytes,
        relocation_interpretation: Mapping[str, Any],
        destination_register: str,
        materialization_kind: str,
        addend: int,
        resulting_guest_value: int,
    ) -> "MprojImmutableLiteralContract":
        if (
            len(source_sha256) != 64
            or len(source_effect_id) != 64
            or isa_state not in {"arm", "thumb"}
            or not 0 <= guest_pc < 0x1_0000_0000
            or not 0 <= architectural_pc < 0x1_0000_0000
            or not 0 <= literal_address < 0x1_0000_0000
            or len(literal_bytes) not in {1, 2, 4, 8, 16}
            or not destination_register
            or materialization_kind not in {
                "literal_value",
                "pc_relative_address",
            }
            or not 0 <= resulting_guest_value < (1 << (8 * len(literal_bytes)))
        ):
            raise MprojCacheError("MPROJ_LITERAL_CONTRACT: invalid value contract")
        relocation = copy.deepcopy(dict(relocation_interpretation))
        body = {
            "schema_version": MPROJ_RUNTIME_CONTRACT_SCHEMA_VERSION,
            "contract_version": MPROJ_RUNTIME_CONTRACT_VERSION,
            "kind": "immutable_literal_address_materialization",
            "source_sha256": source_sha256,
            "source_effect_id": source_effect_id,
            "guest_pc": f"0x{guest_pc:x}",
            "isa_state": isa_state,
            "architectural_pc": f"0x{architectural_pc:x}",
            "literal_address": f"0x{literal_address:x}",
            "literal_bytes": literal_bytes.hex(),
            "relocation_interpretation": relocation,
            "destination_register": destination_register,
            "materialization_kind": materialization_kind,
            "addend": addend,
            "resulting_guest_value": f"0x{resulting_guest_value:x}",
        }
        return cls(
            source_sha256,
            source_effect_id,
            guest_pc,
            isa_state,
            architectural_pc,
            literal_address,
            bytes(literal_bytes),
            relocation,
            destination_register,
            materialization_kind,
            addend,
            resulting_guest_value,
            stable_digest(body),
        )

    def as_record(self) -> dict[str, Any]:
        return {
            "side": "architectural_contract",
            "schema_version": MPROJ_RUNTIME_CONTRACT_SCHEMA_VERSION,
            "contract_version": MPROJ_RUNTIME_CONTRACT_VERSION,
            "kind": "immutable_literal_address_materialization",
            "source_sha256": self.source_sha256,
            "source_effect_id": self.source_effect_id,
            "guest_pc": f"0x{self.guest_pc:x}",
            "isa_state": self.isa_state,
            "architectural_pc": f"0x{self.architectural_pc:x}",
            "literal_address": f"0x{self.literal_address:x}",
            "literal_bytes": self.literal_bytes.hex(),
            "relocation_interpretation": copy.deepcopy(
                self.relocation_interpretation
            ),
            "destination_register": self.destination_register,
            "materialization_kind": self.materialization_kind,
            "addend": self.addend,
            "resulting_guest_value": f"0x{self.resulting_guest_value:x}",
            "contract_id": self.contract_id,
        }


@dataclass(frozen=True, slots=True)
class MprojRuntimeSlotContract:
    runtime_sha256: str
    base_register_role: str
    offset: int
    width: int
    access_class: str
    semantic_source: str
    use_chain_digest: str
    effects: tuple[str, ...]
    contract_id: str

    @classmethod
    def create(
        cls,
        *,
        runtime_sha256: str,
        base_register_role: str,
        offset: int,
        width: int,
        access_class: str,
        semantic_source: str,
        use_chain_digest: str,
        effects: Iterable[str],
    ) -> "MprojRuntimeSlotContract":
        effect_values = tuple(sorted(set(str(value) for value in effects)))
        body = {
            "schema_version": MPROJ_RUNTIME_CONTRACT_SCHEMA_VERSION,
            "contract_version": MPROJ_RUNTIME_CONTRACT_VERSION,
            "runtime_sha256": runtime_sha256,
            "base_register_role": base_register_role,
            "offset": offset,
            "width": width,
            "access_class": access_class,
            "semantic_source": semantic_source,
            "use_chain_digest": use_chain_digest,
            "effects": list(effect_values),
        }
        return cls(
            runtime_sha256,
            base_register_role,
            offset,
            width,
            access_class,
            semantic_source,
            use_chain_digest,
            effect_values,
            stable_digest(body),
        )


@dataclass(frozen=True, slots=True)
class MprojHelperEntryContract:
    edge_id: str
    key: MprojDispatchKey
    target_code_offset: int
    target_code_sha256: str
    side_effect_free_before_entry: bool
    stop_rule: str
    contract_id: str

    @classmethod
    def create(
        cls,
        *,
        cache_sha256: str,
        source_sha256: str,
        runtime_sha256: str,
        edge_id: str,
        key: MprojDispatchKey,
        target_code_offset: int,
        target_code_sha256: str,
    ) -> "MprojHelperEntryContract":
        body = {
            "schema_version": MPROJ_RUNTIME_CONTRACT_SCHEMA_VERSION,
            "contract_version": MPROJ_RUNTIME_CONTRACT_VERSION,
            "cache_sha256": cache_sha256,
            "source_sha256": source_sha256,
            "runtime_sha256": runtime_sha256,
            "edge_id": edge_id,
            "key": key.as_record(),
            "target_code_offset": target_code_offset,
            "target_code_sha256": target_code_sha256,
            "side_effect_free_before_entry": True,
            "stop_rule": "after_decoded_edge_before_target_instruction",
        }
        return cls(
            edge_id,
            key,
            target_code_offset,
            target_code_sha256,
            True,
            "after_decoded_edge_before_target_instruction",
            stable_digest(body),
        )


@dataclass(frozen=True, slots=True)
class MprojResolverContract:
    edge_id: str
    source_origin: int
    target_keys: tuple[MprojDispatchKey, ...]
    resolver_path: str
    contract_id: str

    @classmethod
    def create(
        cls,
        *,
        edge_id: str,
        source_origin: int,
        target_keys: Iterable[MprojDispatchKey],
        resolver_path: str,
    ) -> "MprojResolverContract":
        keys = tuple(
            sorted(
                set(target_keys),
                key=lambda item: (
                    item.guest_pc,
                    item.isa_state.value,
                    item.bindings_index,
                ),
            )
        )
        body = {
            "schema_version": MPROJ_RUNTIME_CONTRACT_SCHEMA_VERSION,
            "contract_version": MPROJ_RUNTIME_CONTRACT_VERSION,
            "edge_id": edge_id,
            "source_origin": f"0x{source_origin:x}",
            "target_keys": [item.as_record() for item in keys],
            "resolver_path": resolver_path,
        }
        return cls(
            edge_id,
            source_origin,
            keys,
            resolver_path,
            stable_digest(body),
        )


@dataclass(frozen=True, slots=True)
class MprojExitContract:
    cutpoint_kind: MprojCutpointKind
    key: MprojDispatchKey
    edge_id: str
    target_kind: str
    target_code_offset: int
    target_code_sha256: str
    stop_rule: str
    source_sha256: str
    cache_sha256: str
    runtime_sha256: str
    contract_id: str

    @classmethod
    def create(
        cls,
        *,
        cutpoint_kind: MprojCutpointKind,
        key: MprojDispatchKey,
        edge_id: str,
        target_kind: str,
        target_code_offset: int,
        target_code_sha256: str,
        stop_rule: str,
        source_sha256: str,
        cache_sha256: str,
        runtime_sha256: str,
    ) -> "MprojExitContract":
        body = {
            "schema_version": MPROJ_RUNTIME_CONTRACT_SCHEMA_VERSION,
            "contract_version": MPROJ_RUNTIME_CONTRACT_VERSION,
            "cutpoint_kind": cutpoint_kind.value,
            "key": key.as_record(),
            "edge_id": edge_id,
            "target_kind": target_kind,
            "target_code_offset": target_code_offset,
            "target_code_sha256": target_code_sha256,
            "stop_rule": stop_rule,
            "source_sha256": source_sha256,
            "cache_sha256": cache_sha256,
            "runtime_sha256": runtime_sha256,
        }
        return cls(
            cutpoint_kind,
            key,
            edge_id,
            target_kind,
            target_code_offset,
            target_code_sha256,
            stop_rule,
            source_sha256,
            cache_sha256,
            runtime_sha256,
            stable_digest(body),
        )


@dataclass(frozen=True, slots=True)
class MprojRuntimeContractRegistry:
    cache_sha256: str
    source_sha256: str
    runtime_sha256: str
    helper_entries_by_edge: dict[str, MprojHelperEntryContract]
    native_returns_by_edge: dict[str, MprojExitContract]
    resolver_contracts_by_edge: dict[str, MprojResolverContract]
    slot_contracts_by_id: dict[str, MprojRuntimeSlotContract]
    registry_id: str

    @classmethod
    def build_for_units(
        cls,
        *,
        cache: MprojCache,
        source_sha256: str,
        runtime_sha256: str,
        decisions_by_fragment: Mapping[int, Mapping[str, Any]],
        source_effects_by_fragment: Mapping[int, tuple[dict[str, Any], ...]],
    ) -> "MprojRuntimeContractRegistry":
        """Build only explicitly declared, uniquely keyed runtime contracts."""

        helpers: dict[str, MprojHelperEntryContract] = {}
        native_returns: dict[str, MprojExitContract] = {}
        resolvers: dict[str, MprojResolverContract] = {}
        slots: dict[str, MprojRuntimeSlotContract] = {}
        for fragment_index, decision in decisions_by_fragment.items():
            effects = source_effects_by_fragment.get(fragment_index, ())
            if not effects:
                continue
            control_effects = [
                item for item in effects if item.get("control_flow") is not None
            ]
            exits = tuple(
                (decision.get("dependencies") or {}).get("cfg", {}).get(
                    "required_exits", ()
                )
            )
            entry_record = decision.get("key") or {}
            for required_exit in exits:
                target_kind = str(required_exit.get("target_kind", ""))
                try:
                    edge_id = str(required_exit["edge_id"])
                    target_offset = int(required_exit["target_code_offset"])
                    target_hash = str(required_exit["target_code_sha256"])
                except (KeyError, TypeError, ValueError):
                    continue
                if len(edge_id) != 64 or len(target_hash) != 64:
                    continue
                if target_kind == "declared_cache_runtime_helper":
                    if len(exits) != 1 or len(control_effects) != 1:
                        continue
                    control = control_effects[0].get("control_flow") or {}
                    target_pc = control.get("target_guest_pc")
                    if control.get("kind") != "direct_call" or not isinstance(target_pc, int):
                        continue
                    try:
                        key = MprojDispatchKey(
                            guest_pc=target_pc,
                            isa_state=MprojIsaState(str(entry_record["isa_state"])),
                            bindings_index=int(entry_record["bindings_index"]),
                        )
                    except (KeyError, TypeError, ValueError):
                        continue
                    helpers[edge_id] = MprojHelperEntryContract.create(
                        cache_sha256=cache.sha256,
                        source_sha256=source_sha256,
                        runtime_sha256=runtime_sha256,
                        edge_id=edge_id,
                        key=key,
                        target_code_offset=target_offset,
                        target_code_sha256=target_hash,
                    )
                elif target_kind == "runtime_native_return_boundary":
                    keys = required_exit.get("architectural_return_keys") or ()
                    if len(keys) != 1:
                        continue
                    try:
                        key = _dispatch_key_from_record(keys[0])
                    except (KeyError, TypeError, ValueError):
                        continue
                    native_returns[edge_id] = MprojExitContract.create(
                        cutpoint_kind=MprojCutpointKind.NATIVE_RETURN,
                        key=key,
                        edge_id=edge_id,
                        target_kind=target_kind,
                        target_code_offset=target_offset,
                        target_code_sha256=target_hash,
                        stop_rule="at_unique_architectural_ras_return_boundary",
                        source_sha256=source_sha256,
                        cache_sha256=cache.sha256,
                        runtime_sha256=runtime_sha256,
                    )
                elif target_kind == "validated_runtime_prefix_boundary":
                    try:
                        target_keys = tuple(
                            _dispatch_key_from_record(item)
                            for item in required_exit.get("finite_target_keys", ())
                        )
                    except (KeyError, TypeError, ValueError):
                        continue
                    if not target_keys:
                        continue
                    resolvers[edge_id] = MprojResolverContract.create(
                        edge_id=edge_id,
                        source_origin=int(required_exit.get("source_origin", 0)),
                        target_keys=target_keys,
                        resolver_path=str(required_exit.get("resolver_path", "declared_finite_set")),
                    )
            for raw_slot in (
                (decision.get("dependencies") or {}).get(
                    "runtime_slot_contracts", ()
                )
            ):
                if raw_slot.get("proven") is not True:
                    continue
                try:
                    role = str(raw_slot["base_register_role"])
                    if role not in {"x20_context", "x24_context", "x25_context", "x26_context", "x27_context"}:
                        continue
                    slot = MprojRuntimeSlotContract.create(
                        runtime_sha256=runtime_sha256,
                        base_register_role=role,
                        offset=int(raw_slot["offset"]),
                        width=int(raw_slot["width"]),
                        access_class=str(raw_slot["access_class"]),
                        semantic_source=str(raw_slot["semantic_source"]),
                        use_chain_digest=str(raw_slot["use_chain_digest"]),
                        effects=raw_slot.get("effects", ()),
                    )
                except (KeyError, TypeError, ValueError):
                    continue
                slots[slot.contract_id] = slot
        body = {
            "schema_version": MPROJ_RUNTIME_CONTRACT_SCHEMA_VERSION,
            "contract_version": MPROJ_RUNTIME_CONTRACT_VERSION,
            "cache_sha256": cache.sha256,
            "source_sha256": source_sha256,
            "runtime_sha256": runtime_sha256,
            "helper_contract_ids": sorted(item.contract_id for item in helpers.values()),
            "native_return_contract_ids": sorted(item.contract_id for item in native_returns.values()),
            "resolver_contract_ids": sorted(item.contract_id for item in resolvers.values()),
            "slot_contract_ids": sorted(slots),
        }
        return cls(
            cache.sha256,
            source_sha256,
            runtime_sha256,
            helpers,
            native_returns,
            resolvers,
            slots,
            stable_digest(body),
        )


def build_mproj_exit_contract(
    *,
    required_exit: Mapping[str, Any],
    graph_record: Mapping[str, Any],
    dispatcher_index: MprojCache,
    metadata_index: Mapping[str, Any] | None,
    runtime_contract_registry: MprojRuntimeContractRegistry,
) -> MprojExitContract | None:
    """Resolve one exact endpoint; return None for any ambiguity."""

    del graph_record, metadata_index  # identity is supplied by exact indexes below
    cache = dispatcher_index
    target_kind = str(required_exit.get("target_kind", ""))
    edge_id = str(required_exit.get("edge_id", ""))
    target_offset = required_exit.get("target_code_offset")
    if len(edge_id) != 64 or not isinstance(target_offset, int):
        return None
    key: MprojDispatchKey | None = None
    kind: MprojCutpointKind | None = None
    target_hash = str(required_exit.get("target_code_sha256") or "")
    stop_rule = "before_exact_dispatch_target"
    if target_kind == "validated_fragment_entry":
        indices = required_exit.get("target_fragment_indices") or []
        bindings = required_exit.get("target_binding_indices") or []
        if len(indices) != 1 or len(bindings) != 1:
            return None
        index = int(indices[0])
        if not 0 <= index < len(cache.fragments):
            return None
        fragment = cache.fragments[index]
        if (
            int(bindings[0]) != fragment.bindings_index
            or target_offset != fragment.code_offset_instructions * 4
        ):
            return None
        key = MprojDispatchKey.from_guest_id(
            fragment.guest_id, fragment.bindings_index
        )
        kind = MprojCutpointKind.FRAGMENT_EXIT
        target_hash = hashlib.sha256(fragment.code).hexdigest()
    elif target_kind == "validated_future_entry":
        index = required_exit.get("target_future_index")
        bindings = required_exit.get("target_binding_indices") or []
        if not isinstance(index, int) or not 0 <= index < len(cache.futures):
            return None
        future = cache.futures[index]
        if (
            bindings != [future.bindings_index]
            or target_offset != future.code_offset_instructions * 4
        ):
            return None
        key = MprojDispatchKey.from_guest_id(future.guest_id, future.bindings_index)
        kind = MprojCutpointKind.FUTURE_ENTRY
        target_hash = hashlib.sha256(
            cache.code_image[target_offset:target_offset + 4]
        ).hexdigest()
    elif target_kind == "declared_cache_runtime_helper":
        helper = runtime_contract_registry.helper_entries_by_edge.get(edge_id)
        if helper is None or helper.target_code_offset != target_offset:
            return None
        key = helper.key
        kind = MprojCutpointKind.PRE_HELPER
        target_hash = helper.target_code_sha256
        stop_rule = helper.stop_rule
    elif target_kind == "runtime_native_return_boundary":
        return runtime_contract_registry.native_returns_by_edge.get(edge_id)
    elif target_kind == "validated_runtime_prefix_boundary":
        resolver = runtime_contract_registry.resolver_contracts_by_edge.get(edge_id)
        if resolver is None:
            return None
        selected_record = required_exit.get("selected_target_key")
        try:
            selected = (
                _dispatch_key_from_record(selected_record)
                if isinstance(selected_record, Mapping)
                else resolver.target_keys[0]
                if len(resolver.target_keys) == 1
                else None
            )
        except (KeyError, TypeError, ValueError):
            return None
        if selected is None or selected not in resolver.target_keys:
            return None
        key = selected
        kind = MprojCutpointKind.RUNTIME_PREFIX
        stop_rule = "after_decoded_edge_before_target_instruction"
    if key is None or kind is None or len(target_hash) != 64:
        return None
    return MprojExitContract.create(
        cutpoint_kind=kind,
        key=key,
        edge_id=edge_id,
        target_kind=target_kind,
        target_code_offset=target_offset,
        target_code_sha256=target_hash,
        stop_rule=stop_rule,
        source_sha256=runtime_contract_registry.source_sha256,
        cache_sha256=runtime_contract_registry.cache_sha256,
        runtime_sha256=runtime_contract_registry.runtime_sha256,
    )


def build_immutable_literal_contracts(
    *,
    source_path: Path,
    source_sha256: str,
    effects: Iterable[Mapping[str, Any]],
) -> tuple[MprojImmutableLiteralContract, ...]:
    """Bind every immutable PC-relative load to bytes and its address use-chain."""

    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection

    from .mproj_memory_events import source_memory_events

    values = tuple(copy.deepcopy(dict(item)) for item in effects)
    with source_path.open("rb") as stream:
        elf = ELFFile(stream)
        segments = tuple(
            (
                int(segment["p_vaddr"]),
                int(segment["p_offset"]),
                int(segment["p_filesz"]),
            )
            for segment in elf.iter_segments()
            if segment["p_type"] == "PT_LOAD"
        )
        section_images = tuple(
            (int(section["sh_addr"]), bytes(section.data()))
            for section in elf.iter_sections()
            if int(section["sh_flags"]) & 0x2 and int(section["sh_size"])
        )
        relocations: dict[int, dict[str, Any]] = {}
        for section in elf.iter_sections():
            if not isinstance(section, RelocationSection):
                continue
            symbols = elf.get_section(int(section["sh_link"]))
            target_index = int(section["sh_info"])
            target_section = (
                elf.get_section(target_index) if target_index else None
            )
            for relocation in section.iter_relocations():
                address = int(relocation["r_offset"])
                if elf.header["e_type"] == "ET_REL" and target_section is not None:
                    address += int(target_section["sh_addr"])
                symbol_index = int(relocation["r_info_sym"])
                symbol = (
                    symbols.get_symbol(symbol_index)
                    if symbol_index and hasattr(symbols, "get_symbol")
                    else None
                )
                type_number = int(relocation["r_info_type"])
                relocations[address] = {
                    "type": f"R_ARM_{type_number}",
                    "symbol": (
                        symbol.name if symbol is not None and symbol.name else None
                    ),
                    "symbol_value": (
                        f"0x{int(symbol['st_value']):x}"
                        if symbol is not None
                        else None
                    ),
                    "addend": (
                        int(relocation["r_addend"])
                        if relocation.is_RELA()
                        else None
                    ),
                    "section": section.name,
                }

        def read_virtual(address: int, size: int) -> bytes:
            for start, file_offset, file_size in segments:
                if start <= address and address + size <= start + file_size:
                    stream.seek(file_offset + address - start)
                    data = stream.read(size)
                    if len(data) == size:
                        return data
            for start, data in section_images:
                if start <= address and address + size <= start + len(data):
                    return data[address - start : address - start + size]
            raise MprojCacheError(
                "MPROJ_LITERAL_CONTRACT: literal bytes are not file-backed"
            )

        result: list[MprojImmutableLiteralContract] = []
        for effect_index, effect in enumerate(values):
            events = source_memory_events(effect)
            if len(events) != 1:
                continue
            event = events[0]
            address = event.get("source_address")
            if (
                event.get("access_class") != "read"
                or not isinstance(address, Mapping)
                or not isinstance(address.get("absolute"), int)
            ):
                continue
            literal_address = int(address["absolute"])
            width = int(event["access_size"])
            literal_bytes = read_virtual(literal_address, width)
            literal_value = int.from_bytes(literal_bytes, "little")
            operands = tuple(effect.get("operands") or ())
            destination = next(
                (
                    str(item.get("name", "")).lower()
                    for item in operands
                    if isinstance(item, Mapping)
                    and item.get("type") == "register"
                ),
                "",
            )
            if not destination:
                raise MprojCacheError(
                    "MPROJ_LITERAL_CONTRACT: destination register is missing"
                )
            guest_pc = int(str(effect["guest_pc"]), 0)
            isa_state = str(effect["isa_state"])
            architectural_pc = (
                guest_pc + 8
                if isa_state == "arm"
                else (guest_pc + 4) & ~3
            ) & 0xFFFF_FFFF
            materialization_kind = "literal_value"
            addend = 0
            resulting_value = literal_value
            final_destination = destination
            # Recognize the canonical LDR-literal -> ADD pc address sequence.
            # Stop at the first overwrite of the literal-bearing register.
            for consumer in values[effect_index + 1:]:
                consumer_operands = tuple(consumer.get("operands") or ())
                writes = {
                    str(item).lower()
                    for item in consumer.get("register_writes", ())
                }
                mnemonic = str(consumer.get("mnemonic", "")).lower()
                register_names = [
                    str(item.get("name", "")).lower()
                    for item in consumer_operands
                    if isinstance(item, Mapping)
                    and item.get("type") == "register"
                ]
                if (
                    mnemonic.startswith("add")
                    and len(register_names) >= 3
                    and destination in register_names[1:]
                    and "pc" in register_names[1:]
                ):
                    final_destination = register_names[0]
                    consumer_pc = int(str(consumer["guest_pc"]), 0)
                    consumer_state = str(consumer["isa_state"])
                    pc_value = (
                        consumer_pc + 8
                        if consumer_state == "arm"
                        else (consumer_pc + 4) & ~3
                    ) & 0xFFFF_FFFF
                    immediate = sum(
                        int(item.get("value", 0))
                        for item in consumer_operands
                        if isinstance(item, Mapping)
                        and item.get("type") == "immediate"
                    )
                    addend = pc_value + immediate
                    resulting_value = (literal_value + addend) & 0xFFFF_FFFF
                    materialization_kind = "pc_relative_address"
                    break
                if destination in writes:
                    break
            relocation = relocations.get(
                literal_address,
                {
                    "type": "none",
                    "symbol": None,
                    "symbol_value": None,
                    "addend": None,
                    "section": None,
                },
            )
            result.append(
                MprojImmutableLiteralContract.create(
                    source_sha256=source_sha256,
                    source_effect_id=str(effect["effect_id"]),
                    guest_pc=guest_pc,
                    isa_state=isa_state,
                    architectural_pc=architectural_pc,
                    literal_address=literal_address,
                    literal_bytes=literal_bytes,
                    relocation_interpretation=relocation,
                    destination_register=final_destination,
                    materialization_kind=materialization_kind,
                    addend=addend,
                    resulting_guest_value=resulting_value,
                )
            )
    return tuple(result)


def _dispatch_key_from_record(record: Mapping[str, Any]) -> MprojDispatchKey:
    guest_value = record["guest_pc"]
    return MprojDispatchKey(
        guest_pc=(int(guest_value, 0) if isinstance(guest_value, str) else int(guest_value)),
        isa_state=MprojIsaState(str(record["isa_state"])),
        bindings_index=int(record["bindings_index"]),
    )
