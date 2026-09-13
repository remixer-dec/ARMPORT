from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from armport.io import sha256_file, stable_digest
from armport.mproj_block_anchors import mproj_unit_entry_anchor_claim_matches
from armport.mproj_bridge import MprojCacheError, parse_mproj_cache
from armport.mproj_dispatcher import MprojDispatchKey, MprojIsaState
from armport.mproj_emulator import (
    _materialize_cache_paired_access_address,
    _source_predicated_effects_by_pc,
    _source_predicated_instruction_trace_record,
    _validate_native_memory_guard,
)
from armport.mproj_fault_metadata import (
    MprojDecodedMetadataEvent,
    analyze_mproj_fault_metadata,
    decode_mproj_metadata_stream,
)
from armport.mproj_memory_events import (
    _pair_or_coalesce_memory_events,
    analyze_ordered_memory_access_contracts,
    arm_condition_holds,
    cache_memory_events,
    source_memory_events,
)
from armport.mproj_runtime_contracts import (
    MprojExitContract,
    build_immutable_literal_contracts,
)
from armport.mproj_unit_prioritization import prioritize_mproj_verification_units
from armport.mproj_verification_builder import (
    _analyze_ordered_memory_access_contracts,
    _coalesce_exclusive_monitor_delimiters,
    _coalesce_native_predicate_guard_delimiters,
    _coalesce_owned_predicate_guard_regions,
    _metadata_unit_delimiters,
    _ordered_memory_access_contracts,
    _owned_metadata_predicate_guards,
    _paired_fault_metadata,
    _relevant_state_obligations,
    _source_memory_is_immutable_literal_only,
    _typed_memory_access_descriptors,
)
from armport.mproj_verification_ir import (
    MprojCutpointKind,
    MprojSourceInstruction,
)
from .helpers import write_arm_elf
from .mproj_support.artifacts import REAL_CACHES, REAL_SOURCES
from .mproj_support.units import _unit_evidence, _verification_unit


class MprojMemoryContractTests(unittest.TestCase):
    def test_ordered_memory_pair_contract_and_marginal_pc_priority(self) -> None:
        source_effect = {
            "side": "arm32_source",
            "guest_pc": "0x1000",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "ldrd",
            "register_reads": ["r2"],
            "register_writes": ["r0", "r1"],
            "operands": [
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "r1"},
                {
                    "type": "memory",
                    "base": "r2",
                    "index": None,
                    "displacement": 0,
                    "scale": 1,
                    "shift_type": 0,
                    "shift_value": 0,
                },
            ],
            "writeback": False,
        }
        source_effect["effect_id"] = stable_digest(source_effect)
        contracts = _ordered_memory_access_contracts(
            cache_code=bytes.fromhex("40044029"),  # ldp w0, w1, [x2]
            cache_start=8,
            source_effects=(source_effect,),
        )
        self.assertEqual(len(contracts), 2)
        self.assertEqual(
            [item["source_event_subordinal"] for item in contracts],
            [0, 1],
        )
        self.assertEqual(
            [item["cache_event_subordinal"] for item in contracts],
            [0, 1],
        )
        fault_event = MprojDecodedMetadataEvent(
            kind="fault_point",
            encoded_offset=0,
            cache_instruction_offset=8,
            guest_pc=0x1000,
            adjust_register=2,
            adjust_offset=-8,
            return_state=bytes(34),
        )
        fault_metadata = _paired_fault_metadata(
            contracts=contracts,
            metadata_events=(fault_event,),
            metadata_sha256="a" * 64,
        )
        self.assertEqual(len(fault_metadata), 2)
        self.assertEqual(
            {item["fault_adjust_register"] for item in fault_metadata}, {2}
        )
        self.assertEqual(
            {item["fault_adjust_offset"] for item in fault_metadata}, {-8}
        )

        accesses = _typed_memory_access_descriptors(
            contracts=contracts,
            source_effects=(source_effect,),
            metadata_events=(fault_event,),
            metadata_sha256="a" * 64,
            cache_semantics_digest="b" * 64,
        )
        self.assertIsNotNone(accesses)
        assert accesses is not None
        self.assertEqual(len(accesses), 2)
        self.assertEqual(
            [item["access_event_ordinal"] for item in accesses], [0, 1]
        )
        self.assertEqual(len({item["fault_id"] for item in accesses}), 2)
        self.assertTrue(
            all(item["fault_boundary_contract_id"] for item in accesses)
        )

        first = _verification_unit(source_pc=0x1000, cache_start=0, exit_pc=0x1004)
        second = _verification_unit(
            source_pc=0x2000,
            cache_start=4,
            exit_pc=0x2004,
            owner_fragment_index=1,
            owner_record_id="1" * 64,
        )
        plan = prioritize_mproj_verification_units(
            units=(second, first),
            covered_source_instructions=first.source_instructions,
        )
        self.assertEqual(plan["selected_units"], 1)
        self.assertEqual(plan["selections"][0]["unit_id"], second.unit_id)
        self.assertEqual(plan["cumulative_marginal_unique_pcs"], 1)
        eligible_plan = prioritize_mproj_verification_units(
            units=(second, first),
            eligible_source_instructions=first.source_instructions,
        )
        self.assertEqual(eligible_plan["selected_units"], 1)
        self.assertEqual(
            eligible_plan["selections"][0]["unit_id"], first.unit_id
        )
        self.assertEqual(
            eligible_plan["eligible_source_instructions"], 1
        )

    def test_memory_pairing_recovers_reordered_block_transfer_addresses(self) -> None:
        def source_event(displacement: int, ordinal: int) -> dict[str, object]:
            return {
                "access_class": "write",
                "access_size": 4,
                "source_address": {
                    "base": "sp",
                    "index": None,
                    "displacement": displacement,
                    "scale": 1,
                    "shift_type": 0,
                    "shift_value": 0,
                },
                "source_writeback": True,
                "source_effect_id": "push-effect",
                "source_event_subordinal": ordinal,
                "semantic_kind": "ordinary",
                "memory_ordering": "relaxed",
                "exclusive_monitor_identity": None,
                "status_result_register": None,
            }

        def cache_event(displacement: int, ordinal: int) -> dict[str, object]:
            return {
                "access_class": "write",
                "access_size": 4,
                "cache_base": "x13",
                "cache_index": None,
                "cache_displacement": displacement,
                "cache_event_subordinal": ordinal,
                "semantic_kind": "ordinary",
                "memory_ordering": "relaxed",
                "exclusive_monitor_identity": None,
                "status_result_register": None,
            }

        paired = _pair_or_coalesce_memory_events(
            [source_event(-16 + 4 * ordinal, ordinal) for ordinal in range(4)],
            [
                cache_event(-8, 0),
                cache_event(-8, 1),
                cache_event(-16, 0),
                cache_event(-16, 1),
            ],
        )
        self.assertIsNotNone(paired)
        self.assertEqual(
            [source["source_event_subordinal"] for source, _ in paired or ()],
            [2, 3, 0, 1],
        )

    def test_neon_memory_event_admission_rejects_near_misses(self) -> None:
        def effect(
            registers: tuple[str, ...],
            *,
            memories: tuple[dict[str, object], ...] | None = None,
        ) -> dict[str, object]:
            memory_operands = memories or ({
                "type": "memory",
                "base": "r2",
                "index": None,
                "displacement": 0,
                "scale": 1,
                "shift_type": 0,
                "shift_value": 0,
            },)
            body = {
                "side": "arm32_source",
                "guest_pc": "0x1000",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": "vld1.64",
                "register_reads": ["r2"],
                "register_writes": list(registers),
                "operands": [
                    *(
                        {"type": "register", "name": register}
                        for register in registers
                    ),
                    *memory_operands,
                ],
                "writeback": False,
            }
            return {**body, "effect_id": stable_digest(body)}

        indexed = {
            "type": "memory",
            "base": "r2",
            "index": "r3",
            "displacement": 0,
            "scale": 1,
            "shift_type": 0,
            "shift_value": 0,
        }
        plain = {**indexed, "index": None}
        near_misses = (
            effect(("d16", "d18")),
            effect(("d16", "d17", "d18")),
            effect(("d16", "d17"), memories=(indexed,)),
            effect(("d16", "d17"), memories=(plain, plain)),
        )
        for candidate in near_misses:
            with self.subTest(operands=candidate["operands"]):
                self.assertEqual(source_memory_events(candidate), ())

        one_d = effect(("d16",))
        for label, code in (
            ("width_mismatch", bytes.fromhex("500040bd")),
            ("event_count_mismatch", bytes.fromhex("507c404c")),
        ):
            with self.subTest(pairing=label):
                contracts, reason = _analyze_ordered_memory_access_contracts(
                    cache_code=code,
                    cache_start=0,
                    source_effects=(one_d,),
                )
                self.assertEqual(contracts, ())
                self.assertEqual(reason, "event_count_mismatch")

    def test_memory_contract_width_vector_literal_and_metadata_pairing(self) -> None:
        def effect(
            mnemonic: str,
            register: str,
            *,
            base: str = "r1",
            displacement: int = 0,
        ) -> dict[str, object]:
            body: dict[str, object] = {
                "side": "arm32_source",
                "guest_pc": "0x1000",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": mnemonic,
                "register_reads": [base],
                "register_writes": [register],
                "operands": [
                    {"type": "register", "name": register},
                    {
                        "type": "memory",
                        "base": base,
                        "index": None,
                        "displacement": displacement,
                        "scale": 1,
                        "shift_type": 0,
                        "shift_value": 0,
                    },
                ],
                "writeback": False,
            }
            return {**body, "effect_id": stable_digest(body)}

        byte_contract = _ordered_memory_access_contracts(
            cache_code=bytes.fromhex("20004039"),  # ldrb w0, [x1]
            cache_start=0,
            source_effects=(effect("ldrb", "r0"),),
        )
        self.assertEqual(byte_contract[0]["access_size"], 1)

        shifted = effect("ldrb", "r0")
        shifted["operands"][1].update(
            index="r2", shift_type=1, shift_value=3
        )
        shifted["effect_id"] = stable_digest(
            {key: value for key, value in shifted.items() if key != "effect_id"}
        )
        self.assertEqual(
            _ordered_memory_access_contracts(
                cache_code=bytes.fromhex("20004039"),
                cache_start=0,
                source_effects=(shifted,),
            ),
            (),
        )

        vector_contract = _ordered_memory_access_contracts(
            cache_code=bytes.fromhex("2078004c"),  # st1 {v0.4s}, [x1]
            cache_start=0,
            source_effects=(effect("vst1.32", "q0"),),
        )
        self.assertEqual(
            [item["access_size"] for item in vector_contract], [8, 8]
        )
        self.assertEqual(
            [item["source_event_subordinal"] for item in vector_contract],
            [0, 1],
        )
        self.assertEqual(
            [item["cache_event_subordinal"] for item in vector_contract],
            [0, 1],
        )

        literal = effect("vldr", "s0", base="pc", displacement=4)
        literal_contract = _ordered_memory_access_contracts(
            cache_code=bytes.fromhex("200040bd"),  # ldr s0, [x1]
            cache_start=0,
            source_effects=(literal,),
        )
        self.assertEqual(
            literal_contract[0]["source_address"], {"absolute": 0x100C}
        )
        self.assertTrue(_source_memory_is_immutable_literal_only((literal,)))

        fault_event = MprojDecodedMetadataEvent(
            kind="fault_point",
            encoded_offset=0,
            cache_instruction_offset=4,
            guest_pc=0x1000,
            adjust_register=1,
            adjust_offset=0,
            return_state=bytes(34),
        )
        contracts, reason = _analyze_ordered_memory_access_contracts(
            # native-stack load; then the metadata-bound guest byte load
            cache_code=bytes.fromhex("e00340b920004039"),
            cache_start=0,
            source_effects=(effect("ldrb", "r0"),),
            metadata_events=(fault_event,),
        )
        self.assertIsNone(reason)
        self.assertEqual(len(contracts), 1)
        self.assertEqual(contracts[0]["cache_instruction_offset"], 4)

        dynamic = effect("ldr", "r0", base="r2")
        dynamic["guest_pc"] = "0x1004"
        dynamic["effect_id"] = stable_digest(
            {key: value for key, value in dynamic.items() if key != "effect_id"}
        )
        dynamic_fault = MprojDecodedMetadataEvent(
            kind="fault_point",
            encoded_offset=0,
            cache_instruction_offset=0,
            guest_pc=0x1004,
            adjust_register=2,
            adjust_offset=0,
            return_state=bytes(34),
        )
        contracts, reason = _analyze_ordered_memory_access_contracts(
            cache_code=bytes.fromhex("400040b9"),  # ldr w0, [x2]
            cache_start=0,
            source_effects=(literal, dynamic),
            metadata_events=(dynamic_fault,),
        )
        self.assertIsNone(reason)
        self.assertEqual(len(contracts), 1)
        self.assertEqual(contracts[0]["source_guest_pc"], 0x1004)

        stm_body: dict[str, object] = {
            "side": "arm32_source",
            "guest_pc": "0x1010",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "stm",
            "register_reads": ["r0", "r1", "r2"],
            "register_writes": [],
            "operands": [
                {"type": "register", "name": "r2"},
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "r1"},
            ],
            "writeback": False,
        }
        stm = {**stm_body, "effect_id": stable_digest(stm_body)}
        packed_fault = MprojDecodedMetadataEvent(
            kind="fault_point",
            encoded_offset=0,
            cache_instruction_offset=0,
            guest_pc=0x1010,
            adjust_register=2,
            adjust_offset=0,
            return_state=bytes(34),
        )
        contracts, reason = _analyze_ordered_memory_access_contracts(
            cache_code=bytes.fromhex("400000f9"),  # str x0, [x2]
            cache_start=0,
            source_effects=(stm,),
            metadata_events=(packed_fault,),
        )
        self.assertIsNone(reason)
        self.assertEqual(len(contracts), 1)
        self.assertEqual(contracts[0]["access_size"], 8)
        self.assertEqual(contracts[0]["source_event_count"], 2)

    def test_immutable_literal_contract_binds_pc_bytes_and_address_result(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "literal.o"
            literal_value = 0x1020_3040
            write_arm_elf(
                source,
                text=(
                    bytes.fromhex("00009fe5")
                    + bytes.fromhex("00208fe0")
                    + literal_value.to_bytes(4, "little")
                ),
            )
            load_body = {
                "side": "arm32_source",
                "guest_pc": "0x0",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": "ldr",
                "register_reads": ["pc"],
                "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {
                        "type": "memory",
                        "base": "pc",
                        "index": None,
                        "displacement": 0,
                        "scale": 1,
                        "shift_type": 0,
                        "shift_value": 0,
                    },
                ],
                "writeback": False,
            }
            load = {**load_body, "effect_id": stable_digest(load_body)}
            add_body = {
                "side": "arm32_source",
                "guest_pc": "0x4",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": "add",
                "register_reads": ["r0", "pc"],
                "register_writes": ["r2"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "pc"},
                ],
            }
            add = {**add_body, "effect_id": stable_digest(add_body)}
            contracts = build_immutable_literal_contracts(
                source_path=source,
                source_sha256=sha256_file(source),
                effects=(load, add),
            )

        self.assertEqual(len(contracts), 1)
        contract = contracts[0]
        self.assertEqual(contract.literal_address, 8)
        self.assertEqual(contract.literal_bytes, literal_value.to_bytes(4, "little"))
        self.assertEqual(contract.destination_register, "r2")
        self.assertEqual(contract.materialization_kind, "pc_relative_address")
        self.assertEqual(contract.resulting_guest_value, literal_value + 12)
        self.assertEqual(contract.as_record()["contract_id"], contract.contract_id)

    def test_predicated_memory_names_taken_and_suppressed_outcomes(self) -> None:
        body = {
            "side": "arm32_source",
            "guest_pc": "0x1000",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "ldreq",
            "register_reads": ["r1", "cpsr"],
            "register_writes": ["r0"],
            "operands": [
                {"type": "register", "name": "r0"},
                {
                    "type": "memory",
                    "base": "r1",
                    "index": None,
                    "displacement": 0,
                    "scale": 1,
                    "shift_type": 0,
                    "shift_value": 0,
                },
            ],
            "writeback": False,
        }
        event = source_memory_events(
            {**body, "effect_id": stable_digest(body)}
        )[0]
        self.assertEqual(event["source_condition"], "eq")
        self.assertEqual(
            [item["outcome"] for item in event["predicate_outcomes"]],
            ["taken", "not_taken"],
        )
        self.assertTrue(arm_condition_holds("eq", 0b0100))
        self.assertFalse(arm_condition_holds("eq", 0))
        obligations = _relevant_state_obligations(
            ({**body, "effect_id": stable_digest(body)},),
            has_memory=True,
            memory_accesses=(event,),
        )
        self.assertTrue(
            {"nzcv:0", "nzcv:7"}
            <= {item["recipe_family"] for item in obligations}
        )

    def test_source_predicated_instruction_trace_names_exact_outcome(self) -> None:
        effect = {
            "effect_id": "a" * 64,
            "side": "arm32_source",
            "guest_pc": "0x1000",
            "mnemonic": "movgt",
        }
        executed = _source_predicated_instruction_trace_record(effect, cpsr=0)
        suppressed = _source_predicated_instruction_trace_record(
            effect, cpsr=0b0100 << 28
        )
        self.assertEqual(executed["kind"], "source_predicated_instruction")
        self.assertEqual(executed["condition"], "gt")
        self.assertEqual(executed["outcome"], "executed")
        self.assertEqual(suppressed["outcome"], "suppressed")
        self.assertNotEqual(executed["outcome_id"], suppressed["outcome_id"])

        fp_effect = {
            **effect,
            "effect_id": "b" * 64,
            "guest_pc": "0x1004",
            "mnemonic": "vmovge.f32",
        }
        self.assertEqual(
            _source_predicated_instruction_trace_record(fp_effect, cpsr=0)[
                "outcome"
            ],
            "executed",
        )
        for near_miss in ("orrs", "bgt"):
            self.assertIsNone(
                _source_predicated_instruction_trace_record(
                    {**effect, "mnemonic": near_miss}, cpsr=0
                )
            )

        aligned = SimpleNamespace(
            source_instructions=(
                MprojSourceInstruction(0x2000, MprojIsaState.ARM, 4),
                MprojSourceInstruction(0x2004, MprojIsaState.ARM, 4),
            ),
            normalized_effects=(
                {
                    "side": "arm32_source",
                    "mnemonic": "movgt",
                    "size": 4,
                    "isa_state": "arm",
                },
                {
                    "side": "arm32_source",
                    "mnemonic": "vmovle.f32",
                    "size": 4,
                    "isa_state": "arm",
                },
                {"side": "aarch64_cache", "mnemonic": "fmov"},
            ),
        )
        self.assertEqual(
            tuple(_source_predicated_effects_by_pc(aligned)),
            (0x2000, 0x2004),
        )
        for near_miss in (
            SimpleNamespace(
                source_instructions=aligned.source_instructions[:1],
                normalized_effects=aligned.normalized_effects,
            ),
            SimpleNamespace(
                source_instructions=aligned.source_instructions,
                normalized_effects=(
                    {**aligned.normalized_effects[0], "guest_pc": "0x2004"},
                    aligned.normalized_effects[1],
                ),
            ),
        ):
            with self.assertRaisesRegex(MprojCacheError, "alignment"):
                _source_predicated_effects_by_pc(near_miss)

    def test_typed_exclusive_memory_requires_atomic_activation(self) -> None:
        import capstone

        def effect(mnemonic: str, pc: int, registers: list[str]) -> dict[str, object]:
            body: dict[str, object] = {
                "side": "arm32_source",
                "guest_pc": f"0x{pc:x}",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": mnemonic,
                "register_reads": ["r1"],
                "register_writes": registers[:1],
                "operands": [
                    *({"type": "register", "name": item} for item in registers),
                    {
                        "type": "memory",
                        "base": "r1",
                        "index": None,
                        "displacement": 0,
                        "scale": 1,
                        "shift_type": 0,
                        "shift_value": 0,
                    },
                ],
                "writeback": False,
            }
            return {**body, "effect_id": stable_digest(body)}

        load = effect("ldrex", 0x1000, ["r0"])
        store = effect("strex", 0x1004, ["r2", "r0"])
        self.assertEqual(source_memory_events(load)[0]["semantic_kind"], "exclusive-read")
        self.assertEqual(
            source_memory_events(store)[0]["status_result_register"],
            "r2",
        )
        decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        decoder.detail = True
        native = tuple(
            decoder.disasm(
                bytes.fromhex("207c5f88207c0288"), 0
            )
        )
        self.assertEqual(cache_memory_events(native[0])[0]["semantic_kind"], "exclusive-read")
        self.assertEqual(cache_memory_events(native[1])[0]["status_result_register"], "w2")
        metadata = (
            MprojDecodedMetadataEvent(
                kind="fault_point",
                encoded_offset=0,
                cache_instruction_offset=0,
                guest_pc=0x1000,
                adjust_register=1,
                adjust_offset=0,
                return_state=bytes(34),
            ),
            MprojDecodedMetadataEvent(
                kind="fault_point",
                encoded_offset=0,
                cache_instruction_offset=4,
                guest_pc=0x1004,
                adjust_register=1,
                adjust_offset=0,
                return_state=bytes(34),
            ),
        )
        contracts, reason = analyze_ordered_memory_access_contracts(
            cache_code=bytes.fromhex("207c5f88207c0288"),
            cache_start=0,
            source_effects=(load, store),
            metadata_events=metadata,
        )
        self.assertEqual((contracts, reason), ((), "source_atomic_or_exclusive"))
        contracts, reason = analyze_ordered_memory_access_contracts(
            cache_code=bytes.fromhex("207c5f88207c0288"),
            cache_start=0,
            source_effects=(load, store),
            metadata_events=metadata,
            allow_atomic=True,
        )
        self.assertIsNone(reason)
        self.assertEqual(
            [item["semantic_kind"] for item in contracts],
            ["exclusive-read", "exclusive-write"],
        )
        self.assertEqual(contracts[1]["source_status_result_register"], "r2")
        self.assertEqual(contracts[1]["cache_status_result_register"], "w2")

        acquire_native = bytes.fromhex("20fc5f88207c0288")
        acquire_contracts, acquire_reason = analyze_ordered_memory_access_contracts(
            cache_code=acquire_native,
            cache_start=0,
            source_effects=(load, store),
            metadata_events=metadata,
            allow_atomic=True,
        )
        self.assertEqual(acquire_contracts, ())
        self.assertEqual(acquire_reason, "event_count_mismatch")

    def test_ordered_memory_can_exclude_typed_private_ras_base(self) -> None:
        source_effect = {
            "side": "arm32_source",
            "mnemonic": "pop",
            "guest_pc": "0x1000",
            "isa_state": "arm",
            "register_reads": ("sp",),
            "register_writes": ("r4", "r5", "fp", "pc", "sp"),
            "operands": tuple(
                {"type": "register", "name": name}
                for name in ("r4", "r5", "fp", "pc")
            ),
            "writeback": False,
        }
        source_effect = {
            **source_effect,
            "effect_id": stable_digest(source_effect),
        }
        cache_code = bytes.fromhex("ab3d4129a415c228b07bffa9")

        contracts, reason = analyze_ordered_memory_access_contracts(
            cache_code=cache_code,
            cache_start=0,
            source_effects=(source_effect,),
        )
        self.assertEqual((contracts, reason), ((), "cache_event_shape_unsupported"))

        contracts, reason = analyze_ordered_memory_access_contracts(
            cache_code=cache_code,
            cache_start=0,
            source_effects=(source_effect,),
            private_cache_bases=frozenset({"sp", "fp"}),
        )
        self.assertIsNone(reason)
        self.assertEqual(len(contracts), 4)
        self.assertEqual(
            {item["cache_instruction_offset"] for item in contracts},
            {0, 4},
        )

    def test_ordered_memory_ignores_unreachable_cache_padding(self) -> None:
        source_effect = {
            "side": "arm32_source",
            "mnemonic": "ldr",
            "guest_pc": "0x1000",
            "isa_state": "arm",
            "register_reads": ("r1",),
            "register_writes": ("r0",),
            "operands": (
                {"type": "register", "name": "r0"},
                {
                    "type": "memory",
                    "base": "r1",
                    "index": None,
                    "displacement": 0,
                },
            ),
            "writeback": False,
        }
        source_effect = {
            **source_effect,
            "effect_id": stable_digest(source_effect),
        }
        metadata = (
            MprojDecodedMetadataEvent(
                kind="fault_point",
                encoded_offset=0,
                cache_instruction_offset=0,
                guest_pc=0x1000,
                adjust_register=1,
                adjust_offset=0,
                return_state=bytes(34),
            ),
            MprojDecodedMetadataEvent(
                kind="fault_point",
                encoded_offset=0,
                cache_instruction_offset=4,
                guest_pc=0x1004,
                adjust_register=1,
                adjust_offset=0,
                return_state=bytes(34),
            ),
        )
        cache_code = bytes.fromhex("200040b8210440b9")

        contracts, reason = analyze_ordered_memory_access_contracts(
            cache_code=cache_code,
            cache_start=0,
            source_effects=(source_effect,),
            metadata_events=metadata,
            included_cache_instruction_offsets=frozenset({0}),
        )

        self.assertIsNone(reason)
        self.assertEqual(len(contracts), 1)
        self.assertEqual(contracts[0]["cache_instruction_offset"], 0)

    def test_metadata_delimiters_group_consecutive_same_guest_key(self) -> None:
        entry = MprojDispatchKey(0x1000, MprojIsaState.ARM, 7)
        next_key = MprojDispatchKey(0x1004, MprojIsaState.ARM, 7)
        exit_key = MprojDispatchKey(0x1008, MprojIsaState.ARM, 7)
        first = SimpleNamespace(key=next_key)
        repeated = SimpleNamespace(key=next_key)
        exit_anchor = SimpleNamespace(key=exit_key)

        delimiters = _metadata_unit_delimiters(
            fragment_start=0x20,
            entry_key=entry,
            exact_anchors={0x28: first, 0x2C: repeated, 0x34: exit_anchor},
        )

        self.assertEqual(
            [(offset, key) for offset, key, _ in delimiters],
            [(0x20, entry), (0x28, next_key), (0x34, exit_key)],
        )
        self.assertIs(delimiters[1][2], first)
        self.assertFalse(any(item[2] is repeated for item in delimiters))

        rebound = SimpleNamespace(
            key=MprojDispatchKey(0x1004, MprojIsaState.ARM, 8)
        )
        rebound_delimiters = _metadata_unit_delimiters(
            fragment_start=0x20,
            entry_key=entry,
            exact_anchors={0x28: first, 0x2C: rebound},
        )
        self.assertEqual(len(rebound_delimiters), 3)

    def test_metadata_delimiters_keep_complete_native_predicate_guard(self) -> None:
        entry = MprojDispatchKey(0x1000, MprojIsaState.ARM, 7)
        load_key = MprojDispatchKey(0x1004, MprojIsaState.ARM, 7)
        store_key = MprojDispatchKey(0x1008, MprojIsaState.ARM, 7)
        exit_key = MprojDispatchKey(0x100C, MprojIsaState.ARM, 7)
        load_anchor = SimpleNamespace(key=load_key)
        store_anchor = SimpleNamespace(key=store_key)
        instructions = (
            MprojSourceInstruction(0x1004, MprojIsaState.ARM, 4),
            MprojSourceInstruction(0x1008, MprojIsaState.ARM, 4),
        )

        def effect(pc: int, mnemonic: str, destination: str) -> dict[str, Any]:
            body = {
                "side": "arm32_source",
                "guest_pc": f"0x{pc:x}",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": mnemonic,
                "register_reads": ["r1", "cpsr"],
                "register_writes": [destination] if mnemonic.startswith("ldr") else [],
                "operands": [
                    {"type": "register", "name": destination},
                    {
                        "type": "memory", "base": "r1", "index": None,
                        "displacement": 0, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            }
            return {**body, "effect_id": stable_digest(body)}

        load = effect(0x1004, "ldrbne", "r3")
        store = effect(0x1008, "strne", "r3")
        effects = {
            instructions[0].identity: load,
            instructions[1].identity: store,
        }
        exit_contract = MprojExitContract.create(
            cutpoint_kind=MprojCutpointKind.FRAGMENT_EXIT,
            key=exit_key,
            edge_id="1" * 64,
            target_kind="validated_fragment_entry",
            target_code_offset=0x30,
            target_code_sha256="2" * 64,
            stop_rule="before_exact_dispatch_target",
            source_sha256="3" * 64,
            cache_sha256="4" * 64,
            runtime_sha256="5" * 64,
        )
        delimiters = (
            (0x20, entry, None),
            (0x28, load_key, load_anchor),
            (0x2C, store_key, store_anchor),
        )
        # B.EQ skips the complete LDRB/STR pair to the declared exit.
        code = bytes.fromhex("1f2003d560000054a31d4039830000b9")
        merged, proofs = _coalesce_native_predicate_guard_delimiters(
            delimiters=delimiters,
            fragment_code=code,
            fragment_start=0x20,
            source_instructions=instructions,
            instruction_effects=effects,
            exit_contracts=(exit_contract,),
        )
        self.assertEqual([item[0] for item in merged], [0x20, 0x24, 0x30])
        self.assertIs(merged[1][2], load_anchor)
        self.assertIs(merged[2][2], exit_contract)
        self.assertEqual(proofs[0x24]["source_instruction_count"], 2)

        # Production shape: the source continues with an unconditional branch,
        # while the native inverse guard joins exactly after both accesses.
        # That exact join is a legal unit end but not a reusable entry anchor.
        branch_instruction = MprojSourceInstruction(
            0x100C, MprojIsaState.ARM, 4
        )
        branch_effect = {
            "side": "arm32_source",
            "guest_pc": "0x100c",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "b",
            "register_reads": [],
            "register_writes": ["pc"],
            "operands": [{"type": "immediate", "value": 0xF00}],
            "control_flow": {
                "kind": "unconditional_direct_branch",
                "mnemonic": "b",
                "target_guest_pc": 0xF00,
            },
        }
        branch_effect = {
            **branch_effect,
            "effect_id": stable_digest(branch_effect),
        }
        internal, internal_proofs = (
            _coalesce_native_predicate_guard_delimiters(
                delimiters=delimiters,
                fragment_code=code,
                fragment_start=0x20,
                source_instructions=(*instructions, branch_instruction),
                instruction_effects={
                    **effects,
                    branch_instruction.identity: branch_effect,
                },
                exit_contracts=(),
            )
        )
        self.assertEqual([item[0] for item in internal], [0x20, 0x24, 0x30])
        self.assertEqual(internal[2][1], exit_key)
        self.assertEqual(internal[2][2].as_record()["boundary_scope"], "end_only")
        self.assertEqual(
            internal_proofs[0x24]["end_boundary_scope"], "end_only"
        )

        conditional_branch = {
            **branch_effect,
            "mnemonic": "bne",
            "control_flow": {
                **branch_effect["control_flow"],
                "kind": "conditional_direct_branch",
                "mnemonic": "bne",
            },
        }
        conditional_branch["effect_id"] = stable_digest(conditional_branch)
        conditional_join, conditional_join_proofs = (
            _coalesce_native_predicate_guard_delimiters(
                delimiters=delimiters,
                fragment_code=code,
                fragment_start=0x20,
                source_instructions=(*instructions, branch_instruction),
                instruction_effects={
                    **effects,
                    branch_instruction.identity: conditional_branch,
                },
                exit_contracts=(),
            )
        )
        self.assertEqual([item[0] for item in conditional_join], [0x20, 0x24, 0x30])
        self.assertEqual(conditional_join_proofs[0x24]["target_code_offset"], 0x30)

        # A later exact anchor must not suppress the already complete guarded
        # group merely because an ordinary control-flow suffix cannot be
        # folded into that group.  Stop before the unpredicated suffix and
        # retain the later anchor independently.
        later_key = MprojDispatchKey(0x1010, MprojIsaState.ARM, 7)
        later_anchor = SimpleNamespace(key=later_key)
        later_delimiters = (*delimiters, (0x38, later_key, later_anchor))
        later_join, later_join_proofs = (
            _coalesce_native_predicate_guard_delimiters(
                delimiters=later_delimiters,
                fragment_code=code + bytes.fromhex("020000141f2003d5"),
                fragment_start=0x20,
                source_instructions=(*instructions, branch_instruction),
                instruction_effects={
                    **effects, branch_instruction.identity: branch_effect,
                },
                exit_contracts=(),
            )
        )
        self.assertEqual(
            [item[0] for item in later_join], [0x20, 0x24, 0x30, 0x38]
        )
        self.assertEqual(later_join_proofs[0x24]["unit_exit_offset"], 0x30)
        self.assertIs(later_join[-1][2], later_anchor)

        # The next instruction's condition is irrelevant when stopping before
        # it; a native target beyond the proved source boundary is not.
        unsupported_join, unsupported_join_proofs = (
            _coalesce_native_predicate_guard_delimiters(
                delimiters=delimiters,
                fragment_code=code[:4] + bytes.fromhex("80000054") + code[8:],
                fragment_start=0x20,
                source_instructions=(*instructions, branch_instruction),
                instruction_effects={
                    **effects, branch_instruction.identity: conditional_branch,
                },
                exit_contracts=(),
            )
        )
        self.assertEqual(unsupported_join, delimiters)
        self.assertFalse(unsupported_join_proofs)

        # A real lowering can join after the final guarded access, execute an
        # unconditional flag-only suffix, and stop immediately before the
        # next inverse guard. Both guarded groups must remain independently
        # materializable from their first fault anchors.
        compare_instruction = MprojSourceInstruction(
            0x100C, MprojIsaState.ARM, 4
        )
        next_load_instruction = MprojSourceInstruction(
            0x1010, MprojIsaState.ARM, 4
        )
        next_store_instruction = MprojSourceInstruction(
            0x1014, MprojIsaState.ARM, 4
        )
        compare_effect = {
            "side": "arm32_source",
            "guest_pc": "0x100c",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "cmp",
            "register_reads": ["r4"],
            "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "r4"},
                {"type": "immediate", "value": 0},
            ],
        }
        compare_effect = {
            **compare_effect,
            "effect_id": stable_digest(compare_effect),
        }
        joined_instructions = (
            *instructions,
            compare_instruction,
            next_load_instruction,
            next_store_instruction,
        )
        next_load = effect(0x1010, "ldrbne", "r3")
        next_store = effect(0x1014, "strne", "r3")
        joined_effects = {
            **effects,
            compare_instruction.identity: compare_effect,
            next_load_instruction.identity: next_load,
            next_store_instruction.identity: next_store,
        }
        next_load_anchor = SimpleNamespace(key=MprojDispatchKey(
            0x1010, MprojIsaState.ARM, 7
        ))
        next_store_anchor = SimpleNamespace(key=MprojDispatchKey(
            0x1014, MprojIsaState.ARM, 7
        ))
        joined_exit = MprojExitContract.create(
            cutpoint_kind=MprojCutpointKind.FRAGMENT_EXIT,
            key=MprojDispatchKey(0x1018, MprojIsaState.ARM, 7),
            edge_id="6" * 64,
            target_kind="validated_fragment_entry",
            target_code_offset=0x40,
            target_code_sha256="7" * 64,
            stop_rule="before_exact_dispatch_target",
            source_sha256="3" * 64,
            cache_sha256="4" * 64,
            runtime_sha256="5" * 64,
        )
        joined_delimiters = (
            (0x20, entry, None),
            (0x28, load_key, load_anchor),
            (0x2C, store_key, store_anchor),
            (0x38, next_load_anchor.key, next_load_anchor),
            (0x3C, next_store_anchor.key, next_store_anchor),
        )
        joined_code = bytes.fromhex(
            "1f2003d560000054a31d4039830000b9"
            "9f00007160000054a31d4039830000b9"
        )
        joined, joined_proofs = _coalesce_native_predicate_guard_delimiters(
            delimiters=joined_delimiters,
            fragment_code=joined_code,
            fragment_start=0x20,
            source_instructions=joined_instructions,
            instruction_effects=joined_effects,
            exit_contracts=(joined_exit,),
        )
        self.assertEqual(
            [item[0] for item in joined], [0x20, 0x24, 0x34, 0x40]
        )
        self.assertEqual(joined_proofs[0x24]["target_code_offset"], 0x30)
        self.assertEqual(joined_proofs[0x24]["unit_exit_offset"], 0x34)
        self.assertEqual(
            joined_proofs[0x24]["guarded_source_instruction_count"], 2
        )
        self.assertEqual(joined_proofs[0x24]["source_instruction_count"], 3)

        predicated_compare = {
            **compare_effect,
            "mnemonic": "cmpne",
        }
        predicated_compare["effect_id"] = stable_digest(predicated_compare)
        unsupported_effects = {
            **joined_effects,
            compare_instruction.identity: predicated_compare,
        }
        unsupported, unsupported_proofs = (
            _coalesce_native_predicate_guard_delimiters(
                delimiters=joined_delimiters,
                fragment_code=joined_code,
                fragment_start=0x20,
                source_instructions=joined_instructions,
                instruction_effects=unsupported_effects,
                exit_contracts=(joined_exit,),
            )
        )
        self.assertNotIn(0x24, unsupported_proofs)
        self.assertIn(0x28, [item[0] for item in unsupported])

        anchor = SimpleNamespace(
            anchor_id="anchor",
            owner_record_id="owner",
            owner_fragment_index=7,
            cache_code_offset=0x28,
            binding_profile_id="binding",
            live_state=("r0-r14",),
            key=load_key,
        )
        unit = SimpleNamespace(
            entry_cutpoints=(
                SimpleNamespace(entry_anchor_id="anchor", key=load_key),
            ),
            pairing_proof={"derived_native_guard_entry": proofs[0x24]},
            owner_record_id="owner",
            owner_fragment_index=7,
            cache_start=0x24,
            cache_end=0x30,
            binding_profile_id="binding",
            live_in=("r0-r14",),
        )
        self.assertTrue(mproj_unit_entry_anchor_claim_matches(unit, anchor))
        self.assertFalse(
            mproj_unit_entry_anchor_claim_matches(
                SimpleNamespace(
                    **{
                        **unit.__dict__,
                        "pairing_proof": {
                            "derived_native_guard_entry": {
                                **proofs[0x24],
                                "target_code_offset": 0x34,
                            }
                        },
                    }
                ),
                anchor,
            )
        )

        for label, changed_code, changed_effects in (
            ("wrong_branch", bytes.fromhex("1f2003d561000054a31d4039830000b9"), effects),
            ("mixed_condition", code, {**effects, instructions[1].identity: effect(0x1008, "streq", "r3")}),
        ):
            with self.subTest(near_miss=label):
                unchanged, rejected = _coalesce_native_predicate_guard_delimiters(
                    delimiters=delimiters,
                    fragment_code=changed_code,
                    fragment_start=0x20,
                    source_instructions=instructions,
                    instruction_effects=changed_effects,
                    exit_contracts=(exit_contract,),
                )
                self.assertEqual(unchanged, delimiters)
                self.assertFalse(rejected)

    def test_metadata_predicate_region_keeps_preceding_entry_and_setup(self) -> None:
        import capstone

        # ARM: LDR; ORRNE; STRNE; LDRNE; STR.
        # A64: LDR; B.EQ join; ORR; STR; LDR; join: STR.
        code = bytes.fromhex(
            "a40040b98000005463000032230000b9220040b9a20000b9"
        )
        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True
        decoded = {item.address: item for item in decoder.disasm(code, 0x20)}
        self.assertEqual(decoded[0x24].mnemonic, "b.eq")
        self.assertEqual(decoded[0x24].operands[0].imm, 0x34)
        self.assertEqual(decoded[0x28].mnemonic, "orr")
        instructions = tuple(
            MprojSourceInstruction(0x1000 + index * 4, MprojIsaState.ARM, 4)
            for index in range(5)
        )
        effects = []
        for item, mnemonic, register, base in zip(
            instructions, ("ldr", "orrne", "strne", "ldrne", "str"),
            ("r4", "r3", "r3", "r2", "r2"),
            ("r5", "r3", "r1", "r1", "r5"), strict=True,
        ):
            operands = [
                {"type": "register", "name": register},
                {"type": "memory", "base": base, "index": None,
                 "displacement": 0, "scale": 1,
                 "shift_type": 0, "shift_value": 0},
            ]
            if mnemonic == "orrne":
                operands = [
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 1},
                ]
            body = {
                "side": "arm32_source", "guest_pc": f"0x{item.guest_pc:x}",
                "isa_state": "arm", "size": 4, "mnemonic": mnemonic,
                "register_reads": [base, "cpsr"],
                "register_writes": [register] if not mnemonic.startswith("str") else [],
                "operands": operands, "writeback": False,
            }
            effects.append({**body, "effect_id": stable_digest(body)})
        # The fragment entry is already materializable. The setup has no
        # metadata anchor of its own, so the group must retain that entry.
        delimiters = tuple(
            (offset, MprojDispatchKey(pc, MprojIsaState.ARM, 7), None)
            for offset, pc in ((0x20, 0x1000), (0x2C, 0x1008),
                               (0x30, 0x100C), (0x34, 0x1010))
        )
        arguments = dict(
            delimiters=delimiters, fragment_code=code, fragment_start=0x20,
            source_instructions=instructions,
            instruction_effects=dict(zip(
                (item.identity for item in instructions), effects, strict=True
            )),
        )
        self.assertEqual(
            _coalesce_owned_predicate_guard_regions(**arguments),
            (delimiters[0], delimiters[-1]),
        )
        final_arguments = {
            **arguments, "delimiters": delimiters[:-1],
            "source_boundaries": frozenset({(0x1010, MprojIsaState.ARM)}),
        }
        final_group = _coalesce_owned_predicate_guard_regions(**final_arguments)
        self.assertEqual([item[0] for item in final_group], [0x20, 0x34])
        self.assertEqual(final_group[-1][1].guest_pc, 0x1010)
        self.assertEqual(final_group[-1][2].as_record()["boundary_scope"], "end_only")
        self.assertEqual(_coalesce_owned_predicate_guard_regions(**{
            **final_arguments, "source_boundaries": frozenset(),
        }), delimiters[:-1])
        accesses = tuple(
            {
                **cache_memory_events(decoded[offset])[0],
                "cache_instruction_offset": offset,
                "source_condition": "ne",
                "source_effect_id": effects[index]["effect_id"],
                "source_guest_pc": effects[index]["guest_pc"],
                "cache_event_subordinal": 0, "source_event_subordinal": 0,
                "source_event_count": 1,
            }
            for index, offset in ((2, 0x2C), (3, 0x30))
        )
        self.assertEqual(_owned_metadata_predicate_guards(
            cache_code=code[:20], cache_start=0x20, cache_end=0x34,
            memory_accesses=accesses,
        ), (0x24,))
        _validate_native_memory_guard(
            decoded[0x24], accesses, decoded, cache_end=0x34,
            source_effects=tuple(effects),
        )
        wrong_branch = code[:4] + bytes.fromhex("81000054") + code[8:]
        self.assertEqual(_coalesce_owned_predicate_guard_regions(
            **{**arguments, "fragment_code": wrong_branch}
        ), delimiters)
        self.assertIsNone(_owned_metadata_predicate_guards(
            cache_code=wrong_branch[:20], cache_start=0x20, cache_end=0x34,
            memory_accesses=accesses,
        ))
        shifted = copy.deepcopy(effects)
        shifted[1]["operands"][1]["shift_type"] = 1
        shifted[1]["operands"][1]["shift_value"] = 2
        for changed_accesses, changed_effects in (
            (accesses[1:], effects),  # unaccounted native store
            (accesses, shifted),     # unsupported shifted source companion
        ):
            with self.subTest(near_miss=changed_accesses == accesses):
                with self.assertRaisesRegex(MprojCacheError, "native guard is not proved"):
                    _validate_native_memory_guard(
                        decoded[0x24], changed_accesses, decoded, cache_end=0x34,
                        source_effects=tuple(changed_effects),
                    )

    def test_native_memory_guard_validates_every_predicated_access_group(self) -> None:
        import capstone

        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True
        instructions = tuple(decoder.disasm(
            bytes.fromhex("60000054a31d4039830000b9"), 0x24
        ))
        decoded = {item.address: item for item in instructions}
        accesses = []
        for ordinal, instruction in enumerate(instructions[1:]):
            native = cache_memory_events(instruction)
            self.assertEqual(len(native), 1)
            accesses.append({
                **native[0],
                "source_effect_id": str(ordinal + 1) * 64,
                "source_guest_pc": f"0x{0x1004 + ordinal * 4:x}",
                "source_condition": "ne",
                "cache_instruction_offset": instruction.address,
                "cache_event_subordinal": 0,
                "source_event_subordinal": 0,
                "source_event_count": 1,
            })
        _validate_native_memory_guard(
            instructions[0], tuple(accesses), decoded, cache_end=0x30
        )
        with self.assertRaisesRegex(
            MprojCacheError, "guard group is ambiguous"
        ):
            _validate_native_memory_guard(
                instructions[0],
                (accesses[0], {**accesses[1], "source_condition": "eq"}),
                decoded,
                cache_end=0x30,
            )

        combined_instructions = tuple(decoder.disasm(
            bytes.fromhex("80000054a31d4039"), 0x24
        ))
        combined_decoded = {
            item.address: item for item in combined_instructions
        }
        combined_access = ({
            **accesses[0],
            "cache_instruction_offset": 0x28,
        },)
        source_effects = (
            {
                "side": "arm32_source",
                "effect_id": combined_access[0]["source_effect_id"],
                "guest_pc": "0x1004",
                "mnemonic": "ldrne",
            },
            {
                "side": "arm32_source",
                "guest_pc": "0x1008",
                "mnemonic": "beq",
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "beq",
                },
            },
        )
        _validate_native_memory_guard(
            combined_instructions[0],
            combined_access,
            combined_decoded,
            cache_end=0x2c,
            source_effects=source_effects,
            declared_target_offsets=frozenset({0x34}),
        )
        for effects, targets in (
            (source_effects, frozenset()),
            (
                (
                    source_effects[0],
                    {"side": "arm32_source", "mnemonic": "mov"},
                    source_effects[1],
                ),
                frozenset({0x34}),
            ),
        ):
            with self.subTest(combined_near_miss=(effects, targets)):
                with self.assertRaisesRegex(
                    MprojCacheError, "native guard is not proved"
                ):
                    _validate_native_memory_guard(
                        combined_instructions[0],
                        combined_access,
                        combined_decoded,
                        cache_end=0x2c,
                        source_effects=effects,
                        declared_target_offsets=targets,
                    )

    def test_metadata_delimiters_keep_exclusive_pair_atomic(self) -> None:
        entry = MprojDispatchKey(0x1000, MprojIsaState.ARM, 7)
        store_key = MprojDispatchKey(0x1004, MprojIsaState.ARM, 7)
        exit_key = MprojDispatchKey(0x1008, MprojIsaState.ARM, 7)
        store_anchor = SimpleNamespace(key=store_key)
        exit_anchor = SimpleNamespace(key=exit_key)
        instructions = (
            MprojSourceInstruction(0x1000, MprojIsaState.ARM, 4),
            MprojSourceInstruction(0x1004, MprojIsaState.ARM, 4),
        )

        def memory_effect(pc: int, mnemonic: str) -> dict[str, object]:
            body: dict[str, object] = {
                "side": "arm32_source",
                "guest_pc": f"0x{pc:x}",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": mnemonic,
                "register_reads": ["r1"],
                "register_writes": ["r0" if mnemonic == "ldrex" else "r2"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {
                        "type": "memory",
                        "base": "r1",
                        "index": None,
                        "displacement": 0,
                        "scale": 1,
                        "shift_type": 0,
                        "shift_value": 0,
                    },
                ],
                "writeback": False,
            }
            return {**body, "effect_id": stable_digest(body)}

        effects = {
            instructions[0].identity: memory_effect(0x1000, "ldrex"),
            instructions[1].identity: memory_effect(0x1004, "strex"),
        }
        delimiters = _metadata_unit_delimiters(
            fragment_start=0x20,
            entry_key=entry,
            exact_anchors={0x24: store_anchor, 0x28: exit_anchor},
        )
        coalesced = _coalesce_exclusive_monitor_delimiters(
            delimiters=delimiters,
            source_instructions=instructions,
            instruction_effects=effects,
        )
        self.assertEqual(
            [(offset, key) for offset, key, _ in coalesced],
            [(0x20, entry), (0x28, exit_key)],
        )

    def test_fault_metadata_decoder_and_real_owner_stream_accounting(self) -> None:
        events = decode_mproj_metadata_stream(
            bytes.fromhex("c58280c1878c488100"),
            initial_cache_instruction_offset=92,
            initial_guest_pc=0x11A30,
            initial_state_code=1,
            initial_state_aux=0,
            initial_return_state=bytes(34),
        )
        self.assertEqual(
            [(item.kind, item.cache_instruction_offset, item.guest_pc) for item in events],
            [
                ("fault_point", 100, 0x11A30),
                ("fault_point", 128, 0x11A3C),
                ("restart_sequence", 132, 0x11A3C),
            ],
        )
        self.assertEqual(events[-1].restart_sequence_length, 32)
        with self.assertRaisesRegex(MprojCacheError, "terminator|TRAILING"):
            decode_mproj_metadata_stream(
                b"\0\0",
                initial_cache_instruction_offset=0,
                initial_guest_pc=0,
                initial_state_code=0,
                initial_state_aux=0,
                initial_return_state=bytes(34),
            )

        if not all(path.is_file() for path in (*REAL_CACHES, *REAL_SOURCES)):
            self.skipTest("retained FMOD and MBExp Mproj corpora are unavailable")
        expected = ((16_782, 9_105, 64_960), (48_358, 18_220, 233_101))
        for source, cache_path, counts in zip(REAL_SOURCES, REAL_CACHES, expected):
            evidence = analyze_mproj_fault_metadata(
                cache=parse_mproj_cache(cache_path), source_path=source
            )
            self.assertEqual(len(evidence.records), counts[0])
            self.assertEqual(evidence.report["metadata_owner_streams"], counts[1])
            self.assertEqual(evidence.report["event_counts"]["fault_point"], counts[2])
            self.assertTrue(evidence.report["all_active_fragments_accounted"])
            self.assertTrue(
                evidence.report["policy"][
                    "guest_pcs_are_executable_source_addresses"
                ]
            )

    def test_cache_paired_access_address_materializes_base_and_index(self) -> None:
        import capstone
        import unicorn
        from unicorn import arm64_const

        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True
        instruction = next(
            decoder.disasm((0xB8657880).to_bytes(4, "little"), 0x1000)
        )
        engine = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        engine.reg_write(arm64_const.UC_ARM64_REG_X4, 0x1111)
        engine.reg_write(arm64_const.UC_ARM64_REG_X5, 3)
        materialized = _materialize_cache_paired_access_address(
            engine,
            instruction,
            semantic_address=0x3000_8020,
        )
        self.assertIsNotNone(materialized)
        self.assertEqual(
            engine.reg_read(arm64_const.UC_ARM64_REG_X4),
            0x3000_8020 - 12,
        )
