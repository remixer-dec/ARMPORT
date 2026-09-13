from __future__ import annotations

import hashlib
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from armport.extract import scan_elf
from armport.io import stable_digest
from armport.mproj_bindings import MprojBindingProfile
from armport.mproj_block_anchors import (
    MPROJ_BLOCK_ANCHOR_LIVE_STATE,
    MprojBlockAnchor,
)
from armport.mproj_bridge import MprojCacheError, MprojFragment, parse_mproj_cache
from armport.mproj_dispatcher import MprojDispatchKey, MprojIsaState
from armport.mproj_emulator import (
    MprojUnicornBoundaryRunner,
    _unpaired_trailing_gpr_definition,
)
from armport.mproj_fragment_ir import build_mproj_fragment_graph
from armport.mproj_static_closure import analyze_mproj_static_closure
from armport.mproj_unit_campaign import (
    MprojVerificationUnitMutationProof,
    MprojVerificationUnitWitness,
    aggregate_mproj_verification_unit_campaign,
    assemble_mproj_verification_unit_campaign,
    execute_mproj_verification_unit_campaign,
    run_mproj_verification_unit_case,
    validate_mproj_verification_unit_campaign,
)
from armport.mproj_verification_builder import (
    MprojVerificationUnitRejection,
    _coalesce_terminal_predicate_control_region,
    build_mproj_verification_units,
    validate_mproj_verification_unit_construction,
)
from armport.mproj_verification_ir import (
    MprojCutpoint,
    MprojCutpointKind,
    MprojCutpointSide,
    MprojPairedExit,
    MprojSourceInstruction,
    MprojVerificationUnit,
)
from .helpers import write_arm_elf
from .mproj_support.states import _concrete_state
from .mproj_support.units import _proof
from .test_milestone_k import _write_portable_cache


class MprojUnitConstructionTests(unittest.TestCase):
    def test_metadata_anchor_materializes_internal_unit_entry(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "internal.o"
            cache_path = root / "internal.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            add = bytes.fromhex("00040011")
            branch = bytes.fromhex("01000014")
            native_return = bytes.fromhex("c0035fd6")
            first = replace(
                parsed.fragments[0],
                bindings_index=0,
                code_offset_instructions=1,
                metadata_owner_index=0,
                metadata=b"\0",
                code=add + add + branch,
            )
            second = replace(
                parsed.fragments[0],
                guest_id=4,
                bindings_index=1,
                code_offset_instructions=4,
                code=native_return,
            )
            image = bytes(4) + first.code + second.code
            cache = replace(
                parsed,
                fragment_hash_slots=(0, 1),
                fragments=(first, second),
                binding_profiles=(
                    MprojBindingProfile(bytes(raw_profile)),
                    MprojBindingProfile(bytes(raw_profile)),
                ),
                code_size=len(image),
                code_image_size=len(image),
                code=image,
                code_image=image,
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            owner_record_id = "d" * 64
            anchor = MprojBlockAnchor.create(
                cache_sha256=cache.sha256,
                source_sha256=runner.source_sha256,
                runtime_sha256=runner.runtime_sha256,
                owner_record_id=owner_record_id,
                owner_fragment_index=0,
                key=MprojDispatchKey(0, MprojIsaState.ARM, 0),
                cache_code_offset=8,
                cache_instruction_sha256=hashlib.sha256(add).hexdigest(),
                metadata_owner_fragment_index=int(first.metadata_owner_index),
                metadata_sha256=hashlib.sha256(first.metadata).hexdigest(),
                metadata_event_id=stable_digest({"synthetic_metadata_event": 8}),
                metadata_event_kind="return_target",
                metadata_return_state=bytes(raw_profile[:34]),
                entry_binding_profile=bytes(raw_profile),
                guest_pc_bookkeeping=runner._entry_pc_bookkeeping(0),
            )
            entry_key = anchor.key
            entries = tuple(
                MprojCutpoint.create(
                    side=side,
                    kind=MprojCutpointKind.UNIT_ENTRY,
                    key=entry_key,
                    live_state=MPROJ_BLOCK_ANCHOR_LIVE_STATE,
                    entry_anchor_id=anchor.anchor_id,
                    cache_code_offset=8 if side is MprojCutpointSide.CACHE else None,
                )
                for side in (MprojCutpointSide.CACHE, MprojCutpointSide.SOURCE)
            )
            exit_key = MprojDispatchKey(4, MprojIsaState.ARM, 1)
            edge_id = stable_digest({"internal_exit": 16})
            cache_exit = MprojCutpoint.create(
                side=MprojCutpointSide.CACHE,
                kind=MprojCutpointKind.FRAGMENT_EXIT,
                key=exit_key,
                live_state=MPROJ_BLOCK_ANCHOR_LIVE_STATE,
                edge_id=edge_id,
                cache_code_offset=16,
            )
            source_exit = MprojCutpoint.create(
                side=MprojCutpointSide.SOURCE,
                kind=MprojCutpointKind.FRAGMENT_EXIT,
                key=exit_key,
                live_state=MPROJ_BLOCK_ANCHOR_LIVE_STATE,
                edge_id=edge_id,
            )
            unit = MprojVerificationUnit.create(
                cache_sha256=cache.sha256,
                source_sha256=runner.source_sha256,
                runtime_sha256=runner.runtime_sha256,
                binding_profile_id=anchor.binding_profile_id,
                owner_record_id=owner_record_id,
                owner_fragment_index=0,
                cache_start=8,
                cache_end=16,
                source_instructions=(
                    MprojSourceInstruction(0, MprojIsaState.ARM, 4),
                ),
                entry_cutpoints=entries,
                paired_exits=(
                    MprojPairedExit.create(
                        exit_kind=MprojCutpointKind.FRAGMENT_EXIT,
                        cache_cutpoint=cache_exit,
                        source_cutpoints=(source_exit,),
                    ),
                ),
                live_in=MPROJ_BLOCK_ANCHOR_LIVE_STATE,
                dominance_proof=_proof(
                    entry_dominates_all_source_pcs=True,
                    exits_postdominate_credited_paths=True,
                    sibling_units_disjoint_by_predicate=True,
                    method="fixture_internal_cfg",
                ),
                pairing_proof=_proof(
                    method="guest_pc_metadata_and_normalized_effects",
                    candidate_pairs=1,
                    address_proximity_only=False,
                ),
            )
            execution = run_mproj_verification_unit_case(
                runner=runner,
                unit=unit,
                entry_anchor=anchor,
                state=_concrete_state(entry_key, r0=41, guest_lr=0x2000),
                deterministic_seed=83,
            )

        self.assertTrue(execution.differential_result.passed)
        self.assertEqual(execution.cache_run.trace[0], 4)
        self.assertEqual(MprojBlockAnchor.from_record(anchor.as_record()), anchor)
        stale_anchor = anchor.as_record()
        stale_anchor["cache_code_offset"] = 12
        with self.assertRaisesRegex(MprojCacheError, "anchor record is stale"):
            MprojBlockAnchor.from_record(stale_anchor)
        with self.assertRaisesRegex(MprojCacheError, "anchor is missing"):
            run_mproj_verification_unit_case(
                runner=runner,
                unit=unit,
                state=_concrete_state(entry_key, r0=41, guest_lr=0x2000),
                deterministic_seed=83,
            )

    def test_verification_unit_builder_emits_only_exact_linear_fragment(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "cross.o"
            cache_path = root / "cross.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            profiles = (
                MprojBindingProfile(bytes(raw_profile)),
                MprojBindingProfile(bytes(raw_profile)),
            )
            add_and_branch = bytes.fromhex("0004001101000014")
            native_return = bytes.fromhex("c0035fd6")
            first = replace(
                parsed.fragments[0],
                bindings_index=0,
                code_offset_instructions=1,
                code=add_and_branch,
            )
            second = replace(
                parsed.fragments[0],
                guest_id=4,
                bindings_index=1,
                prefix_len_instructions=0,
                code_offset_instructions=3,
                code=native_return,
            )
            image = bytes(4) + add_and_branch + native_return
            cache = replace(
                parsed,
                fragment_hash_slots=(0, 1),
                fragments=(first, second),
                futures=(),
                binding_profiles=profiles,
                code_size=len(image),
                code_image_size=len(image),
                code=image,
                code_image=image,
            )
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            graph_records = tuple(item.as_record() for item in graph.records)
            closure = analyze_mproj_static_closure(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=graph_records,
            )
            closure_records = tuple(
                item.as_record() for item in closure.decisions
            )
            packets, rejected = scan_elf(source)
            construction = build_mproj_verification_units(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=graph_records,
                static_closure_report=closure.report,
                static_closure_records=closure_records,
                packets=packets,
            )
            repeated = build_mproj_verification_units(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=graph_records,
                static_closure_report=closure.report,
                static_closure_records=closure_records,
                packets=packets,
            )
            stale_report = {
                **closure.report,
                "backend_version": "capstone-cfg-dataflow-exit-identity-v1",
            }
            stale_report["closure_id"] = stable_digest(
                {
                    key: value
                    for key, value in stale_report.items()
                    if key != "closure_id"
                }
            )
            with self.assertRaisesRegex(MprojCacheError, "artifact identity"):
                build_mproj_verification_units(
                    cache=cache,
                    source_path=source,
                    runtime_sha256="c" * 64,
                    graph_report=graph.report,
                    graph_records=graph_records,
                    static_closure_report=stale_report,
                    static_closure_records=closure_records,
                    packets=packets,
                )
            unit = construction.units[0]
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            execution = run_mproj_verification_unit_case(
                runner=runner,
                unit=unit,
                state=_concrete_state(
                    MprojDispatchKey(0, MprojIsaState.ARM, 0),
                    r0=41,
                    guest_lr=0x2000,
                ),
                deterministic_seed=73,
            )
            unit_campaign = aggregate_mproj_verification_unit_campaign(
                runner=runner,
                units=(unit,),
                executions=(execution,),
            )
            unvisited_path_id = stable_digest(
                {"unit": unit.unit_id, "outcome": "unvisited_sibling"}
            )
            path_incomplete_unit = MprojVerificationUnit.create(
                cache_sha256=unit.cache_sha256,
                source_sha256=unit.source_sha256,
                runtime_sha256=unit.runtime_sha256,
                binding_profile_id=unit.binding_profile_id,
                owner_record_id=unit.owner_record_id,
                owner_fragment_index=unit.owner_fragment_index,
                cache_start=unit.cache_start,
                cache_end=unit.cache_end,
                source_instructions=unit.source_instructions,
                entry_cutpoints=unit.entry_cutpoints,
                paired_exits=unit.paired_exits,
                live_in=unit.live_in,
                normalized_effects=unit.normalized_effects,
                memory_accesses=unit.memory_accesses,
                required_path_outcome_ids=(unvisited_path_id,),
                required_fault_ids=unit.required_fault_ids,
                entry_dependency_unit_ids=unit.entry_dependency_unit_ids,
                dominance_proof=unit.dominance_proof,
                pairing_proof=unit.pairing_proof,
                opaque_dependencies=unit.opaque_dependencies,
            )
            path_incomplete_execution = run_mproj_verification_unit_case(
                runner=runner,
                unit=path_incomplete_unit,
                state=_concrete_state(
                    MprojDispatchKey(0, MprojIsaState.ARM, 0),
                    r0=41,
                    guest_lr=0x2000,
                ),
                deterministic_seed=79,
            )
            path_incomplete_campaign = (
                aggregate_mproj_verification_unit_campaign(
                    runner=runner,
                    units=(path_incomplete_unit,),
                    executions=(path_incomplete_execution,),
                )
            )
            anchored_first = replace(
                first,
                metadata_owner_index=0,
                metadata=bytes((1, 0x81, 0x84, 0)),
            )
            anchored_cache = replace(
                cache,
                fragments=(anchored_first, second),
            )
            anchored_graph = build_mproj_fragment_graph(
                cache=anchored_cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            anchored_graph_records = tuple(
                item.as_record() for item in anchored_graph.records
            )
            anchored_closure = analyze_mproj_static_closure(
                cache=anchored_cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=anchored_graph.report,
                graph_records=anchored_graph_records,
            )
            anchored_construction = build_mproj_verification_units(
                cache=anchored_cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=anchored_graph.report,
                graph_records=anchored_graph_records,
                static_closure_report=anchored_closure.report,
                static_closure_records=tuple(
                    item.as_record() for item in anchored_closure.decisions
                ),
                packets=packets,
            )
            metadata_unit = next(
                item
                for item in anchored_construction.units
                if item.owner_fragment_index == 0
            )
            anchored_runner = MprojUnicornBoundaryRunner(
                cache=anchored_cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            metadata_execution = run_mproj_verification_unit_case(
                runner=anchored_runner,
                unit=metadata_unit,
                state=_concrete_state(
                    MprojDispatchKey(0, MprojIsaState.ARM, 0),
                    r0=41,
                    guest_lr=0x2000,
                ),
                deterministic_seed=89,
            )
            complete_metadata_campaign = execute_mproj_verification_unit_campaign(
                runner=MprojUnicornBoundaryRunner(
                    cache=anchored_cache,
                    source_path=source,
                    runtime_sha256="c" * 64,
                ),
                units=(metadata_unit,),
                anchors=anchored_construction.anchors,
                master_seed=89,
            )

        self.assertEqual(rejected, [])
        self.assertEqual(construction.report, repeated.report)
        self.assertTrue(construction.report["all_active_fragments_accounted"])
        self.assertFalse(construction.report["policy"]["dynamic_evidence_claimed"])
        self.assertEqual(len(construction.units), 1)
        self.assertEqual(len(construction.rejections), 1)
        self.assertEqual(
            construction.rejections[0].reason_code,
            "MPROJ_UNIT_BUILD_SOURCE_OWNERSHIP_AMBIGUOUS",
        )
        self.assertEqual(unit.owner_fragment_index, 0)
        self.assertEqual(
            [item.identity for item in unit.source_instructions],
            [(0, "arm", 4)],
        )
        self.assertEqual(unit.cache_start, 4)
        self.assertEqual(unit.cache_end, 12)
        self.assertEqual(
            unit.paired_exits[0].cache_cutpoint.cache_code_offset, 12
        )
        self.assertEqual(
            unit.paired_exits[0].source_cutpoints[0].key,
            MprojDispatchKey(4, MprojIsaState.ARM, 1),
        )
        self.assertEqual(MprojVerificationUnit.from_record(unit.as_record()), unit)
        self.assertEqual(
            MprojVerificationUnitRejection.from_record(
                construction.rejections[0].as_record()
            ),
            construction.rejections[0],
        )
        validate_mproj_verification_unit_construction(
            report=construction.report,
            units=(item.as_record() for item in construction.units),
            rejections=(
                item.as_record() for item in construction.rejections
            ),
        )
        stale_construction_report = {
            **construction.report,
            "constructed_units": 2,
        }
        stale_construction_report["construction_id"] = stable_digest(
            {
                key: value
                for key, value in stale_construction_report.items()
                if key != "construction_id"
            }
        )
        with self.assertRaisesRegex(MprojCacheError, "accounting differs"):
            validate_mproj_verification_unit_construction(
                report=stale_construction_report,
                units=construction.units,
                rejections=construction.rejections,
            )
        self.assertTrue(execution.differential_result.passed)
        self.assertEqual(unit_campaign.report["status"], "partial")
        self.assertEqual(
            unit_campaign.report["promotion_reason_counts"],
            {"MPROJ_UNIT_OBLIGATION_INCOMPLETE": 1},
        )
        self.assertEqual(
            anchored_construction.report["constructed_metadata_units"], 1
        )
        self.assertEqual(len(anchored_construction.anchors), 1)
        self.assertEqual(metadata_unit.cache_start, 4)
        self.assertEqual(metadata_unit.cache_end, 8)
        self.assertEqual(
            [item.identity for item in metadata_unit.source_instructions],
            [(0, "arm", 4)],
        )
        self.assertTrue(metadata_execution.differential_result.passed)
        self.assertEqual(complete_metadata_campaign.report["status"], "complete")
        self.assertEqual(complete_metadata_campaign.report["promoted_units"], 1)
        validate_mproj_verification_unit_construction(
            report=anchored_construction.report,
            units=(item.as_record() for item in anchored_construction.units),
            rejections=(
                item.as_record() for item in anchored_construction.rejections
            ),
            anchors=(item.as_record() for item in anchored_construction.anchors),
        )
        self.assertEqual(complete_metadata_campaign.report["promoted_units"], 1)
        self.assertTrue(complete_metadata_campaign.evidence[0].claimed_promoted)
        self.assertEqual(
            set(unit_campaign.mutation_proofs[0].mutation_ids),
            {
                "cutpoint",
                "source_pc_set",
                "live_in",
                "dominance",
                "comparator",
            },
        )
        self.assertEqual(
            MprojVerificationUnitWitness.from_record(
                unit_campaign.witnesses[0].as_record()
            ),
            unit_campaign.witnesses[0],
        )
        self.assertEqual(
            MprojVerificationUnitMutationProof.from_record(
                unit_campaign.mutation_proofs[0].as_record()
            ),
            unit_campaign.mutation_proofs[0],
        )
        validate_mproj_verification_unit_campaign(
            report=unit_campaign.report,
            units=(unit.as_record(),),
            witnesses=(item.as_record() for item in unit_campaign.witnesses),
            mutation_proofs=(
                item.as_record() for item in unit_campaign.mutation_proofs
            ),
            evidence=(item.as_record() for item in unit_campaign.evidence),
        )
        empty_campaign = assemble_mproj_verification_unit_campaign(
            units=(unit,),
            witnesses=(),
            mutation_proofs=(),
            cache_sha256=unit.cache_sha256,
            source_sha256=unit.source_sha256,
            runtime_sha256=unit.runtime_sha256,
            backend_id=unit_campaign.report["backend_id"],
            differential_contract_id=unit_campaign.report[
                "differential_contract_id"
            ],
        )
        self.assertEqual(empty_campaign.report["status"], "partial")
        self.assertFalse(empty_campaign.evidence[0].claimed_promoted)
        self.assertEqual(
            empty_campaign.report["promotion_records"][0]["reason_code"],
            "MPROJ_UNIT_NO_PASSING_WITNESS",
        )
        self.assertTrue(
            path_incomplete_campaign.witnesses[0].passed
        )
        self.assertTrue(
            path_incomplete_campaign.mutation_proofs[0].all_mutations_detected
        )
        self.assertFalse(
            path_incomplete_campaign.evidence[0].claimed_promoted
        )
        self.assertEqual(
            path_incomplete_campaign.report["promotion_records"][0][
                "reason_code"
            ],
            "MPROJ_UNIT_OBLIGATION_INCOMPLETE",
        )

    def test_verification_unit_pc_equation_and_completion_suffix_fail_closed(self) -> None:
        import capstone

        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True

        pc_code = bytes.fromhex("8fc31f51ef714551e201040b")
        pc_decoded = {
            instruction.address: instruction
            for instruction in decoder.disasm(pc_code, 0)
        }
        pc_effect = {
            "side": "arm32_source",
            "guest_pc": "0x88808",
            "isa_state": "arm",
            "mnemonic": "add",
            "operands": [
                {"type": "register", "name": "r2"},
                {"type": "register", "name": "pc"},
                {"type": "register", "name": "r4"},
            ],
        }
        unit = SimpleNamespace(
            cache_start=0,
            cache_end=len(pc_code),
            normalized_effects=(pc_effect,),
        )
        runner = object.__new__(MprojUnicornBoundaryRunner)
        runner.elf_regions = ()
        expected = (0x88810 + 0x7F0 + (0x15C << 12)) & 0xFFFF_FFFF
        self.assertEqual(
            runner._recover_unit_pc_bookkeeping_from_literals(
                unit=unit, decoded=pc_decoded
            ),
            expected,
        )

        wrong_addend = bytes.fromhex("8fc31f51ef714551e201030b")
        self.assertIsNone(
            runner._recover_unit_pc_bookkeeping_from_literals(
                unit=unit,
                decoded={
                    instruction.address: instruction
                    for instruction in decoder.disasm(wrong_addend, 0)
                },
            )
        )

        completion_code = bytes.fromhex("c000000b21a01411")
        completion_decoded = {
            instruction.address: instruction
            for instruction in decoder.disasm(completion_code, 0)
        }
        completion_effect = {
            "side": "arm32_source",
            "mnemonic": "add",
            "register_writes": ["r0"],
            "operands": [
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "r6"},
                {"type": "register", "name": "r0"},
            ],
        }
        completion_unit = SimpleNamespace(
            cache_start=0,
            cache_end=len(completion_code),
            normalized_effects=(completion_effect,),
        )
        self.assertEqual(
            _unpaired_trailing_gpr_definition(
                unit=completion_unit, decoded=completion_decoded
            ),
            (4, 1),
        )
        flag_writing_suffix = bytes.fromhex("c000000b21a01431")
        self.assertIsNone(
            _unpaired_trailing_gpr_definition(
                unit=completion_unit,
                decoded={
                    instruction.address: instruction
                    for instruction in decoder.disasm(flag_writing_suffix, 0)
                },
            )
        )

    def test_metadata_terminal_predicate_control_group_gets_end_only_join(
        self,
    ) -> None:
        instructions = tuple(
            MprojSourceInstruction(
                0x1000 + index * 4, MprojIsaState.ARM, 4
            )
            for index in range(5)
        )

        def effect(
            instruction: MprojSourceInstruction,
            mnemonic: str,
            *,
            memory: bool = False,
            target: int | None = None,
        ) -> dict[str, Any]:
            body: dict[str, Any] = {
                "side": "arm32_source",
                "guest_pc": f"0x{instruction.guest_pc:x}",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": mnemonic,
                "register_reads": ["r1", "cpsr"],
                "register_writes": (
                    ["pc"] if target is not None
                    else [] if mnemonic.startswith("str")
                    else ["r3"]
                ),
                "operands": (
                    [
                        {"type": "register", "name": "r3"},
                        {
                            "type": "memory", "base": "r1", "index": None,
                            "displacement": 0, "scale": 1,
                            "shift_type": 0, "shift_value": 0,
                        },
                    ]
                    if memory else []
                ),
                "writeback": False,
            }
            if target is not None:
                body["control_flow"] = {
                    "kind": "conditional_direct_branch",
                    "mnemonic": mnemonic,
                    "target_guest_pc": target,
                }
            return {**body, "effect_id": stable_digest(body)}

        effects = (
            effect(instructions[0], "ldr", memory=True),
            effect(instructions[1], "cmp"),
            effect(instructions[2], "ldreq", memory=True),
            effect(instructions[3], "streq", memory=True),
            effect(instructions[4], "beq", target=0x2000),
        )
        by_identity = dict(zip(
            (item.identity for item in instructions), effects, strict=True
        ))
        delimiters = (
            (0, MprojDispatchKey(0x1000, MprojIsaState.ARM, 7), None),
            (12, MprojDispatchKey(0x1008, MprojIsaState.ARM, 7), None),
            (16, MprojDispatchKey(0x100C, MprojIsaState.ARM, 7), None),
        )
        code = bytes.fromhex(
            "a31d40391f00007181000054a31d4039830000b90b000014"
        )
        arguments = {
            "delimiters": delimiters,
            "fragment_code": code,
            "fragment_start": 0,
            "source_instructions": instructions,
            "instruction_effects": by_identity,
            "source_boundaries": frozenset({
                (0x1014, MprojIsaState.ARM),
                (0x2000, MprojIsaState.ARM),
            }),
        }
        coalesced = _coalesce_terminal_predicate_control_region(**arguments)
        self.assertEqual([item[0] for item in coalesced], [0, 24])
        self.assertEqual(coalesced[-1][1].guest_pc, 0x1014)
        self.assertEqual(
            coalesced[-1][2].as_record()["boundary_scope"], "end_only"
        )

        wrong_effects = list(effects)
        wrong_effects[-1] = effect(
            instructions[-1], "bne", target=0x2000
        )
        for changed_code, changed_effects in (
            (code, tuple(wrong_effects)),
            (code[:-4] + bytes.fromhex("00010054"), effects),
        ):
            with self.subTest(near_miss=changed_code == code):
                unchanged = _coalesce_terminal_predicate_control_region(**{
                    **arguments,
                    "fragment_code": changed_code,
                    "instruction_effects": dict(zip(
                        (item.identity for item in instructions),
                        changed_effects,
                        strict=True,
                    )),
                })
                self.assertEqual(unchanged, delimiters)
