from __future__ import annotations

import unittest
from types import SimpleNamespace

from armport.io import stable_digest
from armport.mproj_bridge import MprojCacheError
from armport.mproj_cfg import (
    build_cache_cfg_region,
    build_source_cfg_region,
    pair_state_bound_return_cfg_regions,
)
from armport.mproj_dispatcher import MprojDispatchKey, MprojIsaState
from armport.mproj_exit_automaton import MprojPairedExitAutomaton
from armport.mproj_runtime_state import MprojExitReason
from armport.mproj_verification_builder import (
    _pair_metadata_cfg_exit_boundaries,
    _unit_anchor_ids,
)
from armport.mproj_verification_ir import (
    MprojCutpoint,
    MprojCutpointKind,
    MprojCutpointSide,
    MprojPairedExit,
    MprojSourceInstruction,
    MprojVerificationUnit,
)
from .mproj_support.units import _UNIT_LIVE_STATE, _verification_unit


class MprojExitContractTests(unittest.TestCase):
    def test_paired_exit_automaton_preserves_independent_exit_disagreement(self) -> None:
        unit = _verification_unit(
            source_pc=0x1000,
            cache_start=0,
            exit_pc=0x1004,
            paired_exit_count=2,
        )
        automaton = MprojPairedExitAutomaton(unit)
        first, second = unit.paired_exits
        cache_token = automaton.capture_cache(
            next_key=first.cache_cutpoint.key,
            exit_reason=MprojExitReason.FRAGMENT_EXIT,
            typed_exit={"edge_id": first.cache_cutpoint.edge_id},
        )
        source_token = automaton.capture_source(
            next_key=second.source_cutpoints[0].key,
            exit_reason=MprojExitReason.FRAGMENT_EXIT,
            typed_exit={"edge_id": second.source_cutpoints[0].edge_id},
        )
        disagreement = automaton.compare(
            cache_token=cache_token, source_token=source_token
        )
        matched = automaton.compare(
            cache_token=cache_token,
            source_token=automaton.capture_source(
                next_key=first.source_cutpoints[0].key,
                exit_reason=MprojExitReason.FRAGMENT_EXIT,
                typed_exit={"edge_id": first.source_cutpoints[0].edge_id},
            ),
        )

        self.assertFalse(disagreement.matched)
        self.assertEqual(
            [item["code"] for item in disagreement.mismatches],
            ["MPROJ_DIFF_EXIT", "MPROJ_DIFF_NEXT_KEY"],
        )
        self.assertTrue(matched.matched)

    def test_edge_aware_same_key_exit_selection(self) -> None:
        base = _verification_unit(
            source_pc=0x1000, cache_start=0, exit_pc=0x1004
        )
        key = base.paired_exits[0].cache_cutpoint.key
        pairs = []
        for ordinal in range(2):
            edge_id = stable_digest({"same_key_edge": ordinal})
            pairs.append(
                MprojPairedExit.create(
                    exit_kind=MprojCutpointKind.FRAGMENT_EXIT,
                    cache_cutpoint=MprojCutpoint.create(
                        side=MprojCutpointSide.CACHE,
                        kind=MprojCutpointKind.FRAGMENT_EXIT,
                        key=key,
                        live_state=_UNIT_LIVE_STATE,
                        edge_id=edge_id,
                        cache_code_offset=4,
                    ),
                    source_cutpoints=(
                        MprojCutpoint.create(
                            side=MprojCutpointSide.SOURCE,
                            kind=MprojCutpointKind.FRAGMENT_EXIT,
                            key=key,
                            live_state=_UNIT_LIVE_STATE,
                            edge_id=edge_id,
                        ),
                    ),
                )
            )
        unit = MprojVerificationUnit.create(
            cache_sha256=base.cache_sha256,
            source_sha256=base.source_sha256,
            runtime_sha256=base.runtime_sha256,
            binding_profile_id=base.binding_profile_id,
            owner_record_id=base.owner_record_id,
            owner_fragment_index=base.owner_fragment_index,
            cache_start=base.cache_start,
            cache_end=base.cache_end,
            source_instructions=base.source_instructions,
            entry_cutpoints=base.entry_cutpoints,
            paired_exits=pairs,
            live_in=base.live_in,
            normalized_effects=base.normalized_effects,
            dominance_proof=base.dominance_proof,
            pairing_proof=base.pairing_proof,
        )
        automaton = MprojPairedExitAutomaton(unit)
        with self.assertRaisesRegex(MprojCacheError, "ambiguous"):
            automaton.cache_token_at_code_offset(4)
        selected = automaton.cache_token_at_code_offset(
            4, observed_edge_id=pairs[1].cache_cutpoint.edge_id
        )
        source = automaton.source_token_at(
            guest_pc=key.guest_pc,
            isa_state=key.isa_state,
            observed_edge_id=pairs[1].source_cutpoints[0].edge_id,
        )
        self.assertEqual(selected.edge_id, pairs[1].cache_cutpoint.edge_id)
        self.assertTrue(
            automaton.compare(cache_token=selected, source_token=source).matched
        )

    def test_local_fallthrough_selects_unique_non_path_endpoint_exit(self) -> None:
        base = _verification_unit(
            source_pc=0x1000, cache_start=0, exit_pc=0x1004
        )
        key = base.paired_exits[0].cache_cutpoint.key
        endpoint_id = stable_digest({"endpoint_contract": 0})
        direct_exit_id = stable_digest({"direct_path": 0})
        observed_fallthrough_id = stable_digest({"local_fallthrough": 0})

        def paired(edge_id: str) -> MprojPairedExit:
            return MprojPairedExit.create(
                exit_kind=MprojCutpointKind.FRAGMENT_EXIT,
                cache_cutpoint=MprojCutpoint.create(
                    side=MprojCutpointSide.CACHE,
                    kind=MprojCutpointKind.FRAGMENT_EXIT,
                    key=key,
                    live_state=_UNIT_LIVE_STATE,
                    edge_id=edge_id,
                    cache_code_offset=4,
                ),
                source_cutpoints=(
                    MprojCutpoint.create(
                        side=MprojCutpointSide.SOURCE,
                        kind=MprojCutpointKind.FRAGMENT_EXIT,
                        key=key,
                        live_state=_UNIT_LIVE_STATE,
                        edge_id=edge_id,
                    ),
                ),
            )

        unit = MprojVerificationUnit.create(
            cache_sha256=base.cache_sha256,
            source_sha256=base.source_sha256,
            runtime_sha256=base.runtime_sha256,
            binding_profile_id=base.binding_profile_id,
            owner_record_id=base.owner_record_id,
            owner_fragment_index=base.owner_fragment_index,
            cache_start=base.cache_start,
            cache_end=base.cache_end,
            source_instructions=base.source_instructions,
            entry_cutpoints=base.entry_cutpoints,
            paired_exits=(paired(endpoint_id), paired(direct_exit_id)),
            live_in=base.live_in,
            normalized_effects=base.normalized_effects,
            required_path_outcome_ids=(
                observed_fallthrough_id,
                direct_exit_id,
            ),
            dominance_proof=base.dominance_proof,
            pairing_proof=base.pairing_proof,
        )
        automaton = MprojPairedExitAutomaton(unit)
        cache = automaton.cache_token_at_code_offset(
            4, observed_edge_id=observed_fallthrough_id
        )
        source = automaton.source_token_at(
            guest_pc=key.guest_pc,
            isa_state=key.isa_state,
            observed_edge_id=observed_fallthrough_id,
        )
        self.assertEqual(cache.edge_id, endpoint_id)
        self.assertEqual(source.edge_id, endpoint_id)
        self.assertTrue(
            automaton.compare(cache_token=cache, source_token=source).matched
        )

        traced_predicate_id = stable_digest({"traced_predicate": 0})
        with self.assertRaisesRegex(MprojCacheError, "ambiguous"):
            automaton.source_token_at(
                guest_pc=key.guest_pc,
                isa_state=key.isa_state,
                observed_edge_id=traced_predicate_id,
            )
        traced_source = automaton.source_token_at(
            guest_pc=key.guest_pc,
            isa_state=key.isa_state,
            observed_edge_id=traced_predicate_id,
            observed_edge_is_local_trace=True,
        )
        self.assertEqual(traced_source.edge_id, endpoint_id)

    def test_metadata_cfg_pairing_collapses_only_identical_exit_boundaries(
        self,
    ) -> None:
        source, source_rejection = build_source_cfg_region(
            instructions=(
                MprojSourceInstruction(0x1000, MprojIsaState.ARM, 4),
                MprojSourceInstruction(0x1004, MprojIsaState.ARM, 4),
            ),
            effects=(
                {
                    "mnemonic": "beq",
                    "register_writes": ["pc"],
                    "control_flow": {
                        "kind": "conditional_direct_branch",
                        "target_guest_pc": 0x2000,
                    },
                },
                {"mnemonic": "ldrne", "register_writes": ["r0"]},
            ),
            entry_guest_pc=0x1000,
            materialized_boundaries=(0x1008, 0x2000),
            declared_exit_guest_pcs=(0x1008, 0x2000),
        )
        cache, cache_rejection = build_cache_cfg_region(
            # Outer source branch, then an inverse guard whose taken and
            # fallthrough paths both reach the same exact normal endpoint.
            cache_code=bytes.fromhex("0001005440000054a31d4039"),
            cache_start=0,
            entry_code_offset=0,
            materialized_boundaries=(12, 32),
            declared_exit_code_offsets=(12, 32),
        )
        self.assertIsNone(source_rejection)
        self.assertIsNone(cache_rejection)
        self.assertEqual((len(source.exits), len(cache.exits)), (2, 3))
        pairs = _pair_metadata_cfg_exit_boundaries(
            source_region=source,
            cache_region=cache,
            source_normal_exit=0x1008,
            cache_normal_exit=12,
        )
        self.assertIsNotNone(pairs)
        self.assertEqual(len(pairs), 2)
        projection_contract_id = "6" * 64
        projected_unit = SimpleNamespace(
            entry_cutpoints=(),
            paired_exits=(SimpleNamespace(
                exit_kind=MprojCutpointKind.UNIT_SUCCESSOR,
                cache_cutpoint=SimpleNamespace(
                    boundary_contract_id=projection_contract_id,
                ),
            ),),
            pairing_proof={
                "metadata_cfg_exit_projection": {
                    "boundary_contract_ids": [projection_contract_id],
                },
            },
        )
        self.assertEqual(_unit_anchor_ids((projected_unit,)), frozenset())

        unpaired_cache, unpaired_rejection = build_cache_cfg_region(
            # The extra conditional escape creates a third unique boundary;
            # it must not be hidden by destination collapsing.
            cache_code=bytes.fromhex(
                "000100546000005401010054a31d4039"
            ),
            cache_start=0,
            entry_code_offset=0,
            materialized_boundaries=(16, 32, 40),
            declared_exit_code_offsets=(16, 32, 40),
        )
        self.assertIsNone(unpaired_rejection)
        self.assertIsNone(_pair_metadata_cfg_exit_boundaries(
            source_region=source,
            cache_region=unpaired_cache,
            source_normal_exit=0x1008,
            cache_normal_exit=16,
        ))

    def test_metadata_cfg_pairing_orders_lowered_terminal_exits(self) -> None:
        source, source_rejection = build_source_cfg_region(
            instructions=tuple(
                MprojSourceInstruction(
                    0x1000 + index * 4, MprojIsaState.ARM, 4
                )
                for index in range(3)
            ),
            effects=(
                {
                    "mnemonic": "beq", "register_writes": ["pc"],
                    "control_flow": {
                        "kind": "conditional_direct_branch",
                        "target_guest_pc": 0x2000,
                    },
                },
                {
                    "mnemonic": "bne", "register_writes": ["pc"],
                    "control_flow": {
                        "kind": "conditional_direct_branch",
                        "target_guest_pc": 0x3000,
                    },
                },
                {
                    "mnemonic": "bl", "register_writes": ["pc"],
                    "control_flow": {
                        "kind": "direct_call",
                        "target_guest_pc": 0x4000,
                    },
                },
            ),
            entry_guest_pc=0x1000,
            materialized_boundaries=(0x2000, 0x3000, 0x4000),
            declared_exit_guest_pcs=(0x2000, 0x3000, 0x4000),
        )
        self.assertIsNone(source_rejection)
        cache_arguments = {
            "cache_start": 0,
            "entry_code_offset": 0,
            "materialized_boundaries": (0x40, 0x44, 0x48),
            "declared_exit_code_offsets": (0x40, 0x44, 0x48),
        }
        cache, cache_rejection = build_cache_cfg_region(
            # Two inverse guards each lead through one terminal direct branch;
            # the final path is a uniquely typed call.
            cache_code=bytes.fromhex(
                "410000540f000014400000540e0000140e000094"
            ),
            **cache_arguments,
        )
        self.assertIsNone(cache_rejection)
        pairs = _pair_metadata_cfg_exit_boundaries(
            source_region=source,
            cache_region=cache,
            source_normal_exit=0x100C,
            cache_normal_exit=20,
        )
        self.assertIsNotNone(pairs)
        self.assertEqual(len(pairs), 3)

        wrong_cache, wrong_rejection = build_cache_cfg_region(
            # Replacing a terminal direct exit with another conditional edge
            # makes the ordered lowering ambiguous and must fail closed.
            cache_code=bytes.fromhex(
                "41000054e0010054400000540e0000140e000094"
            ),
            **cache_arguments,
        )
        self.assertIsNone(wrong_rejection)
        self.assertIsNone(_pair_metadata_cfg_exit_boundaries(
            source_region=source,
            cache_region=wrong_cache,
            source_normal_exit=0x100C,
            cache_normal_exit=20,
        ))

    def test_cfg_state_bound_return_pairs_only_exact_ras_hit_miss(self) -> None:
        source, source_rejection = build_source_cfg_region(
            instructions=(
                MprojSourceInstruction(0x1000, MprojIsaState.ARM, 4),
            ),
            effects=(
                {
                    "mnemonic": "bx",
                    "control_flow": {
                        "kind": "indirect_return",
                        "mnemonic": "bx",
                        "target_guest_pc": None,
                    },
                },
            ),
            entry_guest_pc=0x1000,
            materialized_boundaries=(0x2000,),
            declared_exit_guest_pcs=(0x2000,),
            return_targets={0x1000: (0x2000,)},
        )
        cache, cache_rejection = build_cache_cfg_region(
            # cbz x29, +0x20; ret; unreachable nop
            cache_code=bytes.fromhex("1d0100b4c0035fd61f2003d5"),
            cache_start=0,
            entry_code_offset=0,
            materialized_boundaries=(0x20, 0x100),
            declared_exit_code_offsets=(0x20, 0x100),
            return_targets={4: (0x100,)},
            allow_unreachable_padding=True,
        )
        self.assertIsNone(source_rejection)
        self.assertIsNone(cache_rejection)
        assert source is not None and cache is not None
        self.assertEqual({item.origin for item in cache.nodes}, {0, 4})
        proof = pair_state_bound_return_cfg_regions(
            source_region=source,
            cache_region=cache,
            entry_key=MprojDispatchKey(
                0x1000, MprojIsaState.ARM, 0
            ).as_record(),
            binding_identity=0,
            architectural_guest_pc=0x2000,
            native_target_code_offset=0x100,
            resolver_target_code_offset=0x20,
            endpoint_identity_pairs=(("a" * 64, "a" * 64), ("b" * 64, "b" * 64)),
        )
        self.assertIsNotNone(proof)
        assert proof is not None
        self.assertEqual(len(proof.edge_pairs), 2)
        self.assertEqual(len({left for left, _ in proof.edge_pairs}), 1)
        self.assertIsNone(
            pair_state_bound_return_cfg_regions(
                source_region=source,
                cache_region=cache,
                entry_key=MprojDispatchKey(
                    0x1000, MprojIsaState.ARM, 0
                ).as_record(),
                binding_identity=0,
                architectural_guest_pc=0x2004,
                native_target_code_offset=0x100,
                resolver_target_code_offset=0x20,
                endpoint_identity_pairs=(
                    ("a" * 64, "a" * 64),
                    ("b" * 64, "b" * 64),
                ),
            )
        )

        indirect, indirect_rejection = build_source_cfg_region(
            instructions=(
                MprojSourceInstruction(0x1000, MprojIsaState.ARM, 4),
            ),
            effects=(
                {
                    "mnemonic": "bx",
                    "control_flow": {
                        "kind": "indirect_branch",
                        "mnemonic": "bx",
                        "target_guest_pc": None,
                    },
                },
            ),
            entry_guest_pc=0x1000,
            materialized_boundaries=(0x2000,),
            declared_exit_guest_pcs=(0x2000,),
            finite_indirect_targets={0x1000: (0x2000,)},
        )
        self.assertIsNone(indirect_rejection)
        assert indirect is not None
        self.assertIsNone(
            pair_state_bound_return_cfg_regions(
                source_region=indirect,
                cache_region=cache,
                entry_key=MprojDispatchKey(
                    0x1000, MprojIsaState.ARM, 0
                ).as_record(),
                binding_identity=0,
                architectural_guest_pc=0x2000,
                native_target_code_offset=0x100,
                resolver_target_code_offset=0x20,
                endpoint_identity_pairs=(
                    ("a" * 64, "a" * 64),
                    ("b" * 64, "b" * 64),
                ),
            )
        )

        extra, extra_rejection = build_cache_cfg_region(
            # Two independent resolver misses plus the native hit.
            cache_code=bytes.fromhex("7d0000b47d0000b4c0035fd6"),
            cache_start=0,
            entry_code_offset=0,
            materialized_boundaries=(12, 16, 0x100),
            declared_exit_code_offsets=(12, 16, 0x100),
            return_targets={8: (0x100,)},
        )
        self.assertIsNone(extra_rejection)
        assert extra is not None
        self.assertIsNone(
            pair_state_bound_return_cfg_regions(
                source_region=source,
                cache_region=extra,
                entry_key=MprojDispatchKey(
                    0x1000, MprojIsaState.ARM, 0
                ).as_record(),
                binding_identity=0,
                architectural_guest_pc=0x2000,
                native_target_code_offset=0x100,
                resolver_target_code_offset=12,
                endpoint_identity_pairs=(
                    ("a" * 64, "a" * 64),
                    ("b" * 64, "b" * 64),
                ),
            )
        )

    def test_cfg_predicated_return_pairs_guard_fallthrough_and_ras_split(
        self,
    ) -> None:
        source, source_rejection = build_source_cfg_region(
            instructions=(
                MprojSourceInstruction(0x1000, MprojIsaState.ARM, 4),
            ),
            effects=(
                {
                    "mnemonic": "popne",
                    "control_flow": {
                        "kind": "indirect_return",
                        "mnemonic": "popne",
                        "target_guest_pc": None,
                    },
                },
            ),
            entry_guest_pc=0x1000,
            materialized_boundaries=(0x1004, 0x2000),
            declared_exit_guest_pcs=(0x1004, 0x2000),
            return_targets={0x1000: (0x2000,)},
        )
        cache, cache_rejection = build_cache_cfg_region(
            # b.eq normal; cbnz x29, resolver; ret
            cache_code=bytes.fromhex("600000547d0000b5c0035fd6"),
            cache_start=0,
            entry_code_offset=0,
            materialized_boundaries=(12, 16, 0x100),
            declared_exit_code_offsets=(12, 16, 0x100),
            return_targets={8: (0x100,)},
        )
        self.assertIsNone(source_rejection)
        self.assertIsNone(cache_rejection)
        assert source is not None and cache is not None
        proof = pair_state_bound_return_cfg_regions(
            source_region=source,
            cache_region=cache,
            entry_key=MprojDispatchKey(
                0x1000, MprojIsaState.ARM, 0
            ).as_record(),
            binding_identity=0,
            architectural_guest_pc=0x2000,
            native_target_code_offset=0x100,
            resolver_target_code_offset=16,
            endpoint_identity_pairs=(
                ("a" * 64, "a" * 64),
                ("b" * 64, "b" * 64),
                ("c" * 64, "c" * 64),
            ),
            architectural_fallthrough_guest_pc=0x1004,
            normal_target_code_offset=12,
        )
        self.assertIsNotNone(proof)
        assert proof is not None
        self.assertEqual(len(proof.edge_pairs), 3)
        self.assertEqual(len({left for left, _ in proof.edge_pairs}), 2)

        self.assertIsNone(
            pair_state_bound_return_cfg_regions(
                source_region=source,
                cache_region=cache,
                entry_key=MprojDispatchKey(
                    0x1000, MprojIsaState.ARM, 0
                ).as_record(),
                binding_identity=0,
                architectural_guest_pc=0x2000,
                native_target_code_offset=0x100,
                resolver_target_code_offset=16,
                endpoint_identity_pairs=(
                    ("a" * 64, "a" * 64),
                    ("b" * 64, "b" * 64),
                    ("c" * 64, "c" * 64),
                ),
                architectural_fallthrough_guest_pc=0x1008,
                normal_target_code_offset=12,
            )
        )

    def test_cfg_state_bound_resolver_prunes_collision_backedge(self) -> None:
        cache_code = bytes.fromhex(
            "7807010a5803188b1047c128500300341002014bb0ffff35"
            "9102118b20023fd6"
        )
        common = {
            "cache_code": cache_code,
            "cache_start": 0,
            "entry_code_offset": 0,
            "materialized_boundaries": (0x74, 0x100),
            "declared_exit_code_offsets": (0x74, 0x100),
            "finite_indirect_targets": {28: (0x100,)},
            "allow_unreachable_padding": True,
        }

        cache, rejection = build_cache_cfg_region(**common)
        self.assertIsNone(cache)
        self.assertEqual(rejection, "LOOP_ENTRY_UNMATERIALIZED")

        cache, rejection = build_cache_cfg_region(
            **common,
            state_bound_outcomes={20: "fallthrough"},
        )
        self.assertIsNone(rejection)
        assert cache is not None
        self.assertEqual(len(cache.exits), 2)
        self.assertEqual(
            {(item.origin, item.destination) for item in cache.exits},
            {(12, 0x74), (28, 0x100)},
        )

    def test_native_return_compares_pc_lr_sp_and_binding(self) -> None:
        live = ("pc", "lr", "sp", "isa_state", "binding_identity")
        key = MprojDispatchKey(0x3000, MprojIsaState.ARM, 4)
        cache_cutpoint = MprojCutpoint.create(
            side=MprojCutpointSide.CACHE,
            kind=MprojCutpointKind.NATIVE_RETURN,
            key=key,
            live_state=live,
            cache_code_offset=4,
        )
        source_cutpoint = MprojCutpoint.create(
            side=MprojCutpointSide.SOURCE,
            kind=MprojCutpointKind.NATIVE_RETURN,
            key=key,
            live_state=live,
        )
        paired = MprojPairedExit.create(
            exit_kind=MprojCutpointKind.NATIVE_RETURN,
            cache_cutpoint=cache_cutpoint,
            source_cutpoints=(source_cutpoint,),
        )
        self.assertEqual(paired.cache_cutpoint.live_state, tuple(sorted(live)))
        with self.assertRaises(MprojCacheError):
            MprojPairedExit.create(
                exit_kind=MprojCutpointKind.NATIVE_RETURN,
                cache_cutpoint=cache_cutpoint,
                source_cutpoints=(
                    MprojCutpoint.create(
                        side=MprojCutpointSide.SOURCE,
                        kind=MprojCutpointKind.NATIVE_RETURN,
                        key=MprojDispatchKey(0x3000, MprojIsaState.ARM, 5),
                        live_state=live,
                    ),
                ),
            )
