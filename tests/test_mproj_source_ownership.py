from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from armport.mproj_dispatcher import MprojDispatchKey, MprojIsaState
from armport.mproj_emulator import _load_elf_regions
from armport.mproj_bridge import parse_mproj_cache
from armport.mproj_source_ownership import (
    MprojOwnershipRejection,
    MprojSourceOwnershipIndex,
    MprojSourceOwnershipProof,
)
from .helpers import write_arm_elf
from .mproj_support.ownership import _ownership_index_for_test
from .test_milestone_k import _write_portable_cache


class MprojSourceOwnershipTests(unittest.TestCase):
    def test_contextual_owner_requires_one_surviving_candidate(self) -> None:
        index = _ownership_index_for_test()
        key = MprojDispatchKey(0x1000, MprojIsaState.ARM, 0)
        end = MprojDispatchKey(0x1004, MprojIsaState.ARM, 0)
        proof = index.resolve_interval(
            start_key=key,
            end_key=end,
            effects=(
                {
                    "cache_candidate_fragment_indices": [1, 2],
                    "source_effect_conflict": False,
                },
                {
                    "cache_candidate_fragment_indices": [1],
                    "source_effect_conflict": False,
                },
            ),
            expected_fragment_index=1,
        )
        self.assertIsInstance(proof, MprojSourceOwnershipProof)
        self.assertEqual(proof.selected_fragment, 1)

    def test_contextual_owner_does_not_score_or_choose_between_ties(self) -> None:
        index = _ownership_index_for_test()
        result = index.resolve_interval(
            start_key=MprojDispatchKey(0x1000, MprojIsaState.ARM, 0),
            end_key=MprojDispatchKey(0x1004, MprojIsaState.ARM, 0),
            effects=(
                {
                    "cache_candidate_fragment_indices": [1, 2],
                    "source_effect_conflict": False,
                },
            ),
        )
        self.assertIsInstance(result, MprojOwnershipRejection)
        self.assertEqual(result.reason, "ambiguous")
        self.assertEqual(result.remaining_candidates, (1, 2))

    def test_source_owner_graph_span_fallback_is_cached_exactly(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.o"
            cache_path = root / "source.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            cache = parse_mproj_cache(cache_path)
            graph_record = {
                "record_id": "a" * 64,
                "record_index": 0,
                "record_kind": "fragment",
                "key": {
                    "guest_pc": "0x1000",
                    "isa_state": "arm",
                    "bindings_index": 0,
                },
                "source_span": {
                    "start_guest_pc": "0x1000",
                    "end_guest_pc_exclusive": "0x1004",
                },
                "future_edges": [],
            }
            packet = {
                "function_id": "function",
                "source_isa": "arm",
                "instructions": [
                    {
                        "offset": 0,
                        "size": 4,
                        "mnemonic": "mov",
                        "registers_read": [],
                        "registers_written": ["r0"],
                        "operands": [],
                    }
                ],
            }
            mapping = {
                "source_offset": 0,
                "source_size": 4,
                "cache_candidates": [],
            }
            identity = {"cache_sha256": cache.sha256, "fixture": "span"}
            with patch(
                "armport.mproj_source_ownership._packet_ranges",
                return_value={"function": (0x1000, 0x1004, 0x1000)},
            ), patch(
                "armport.mproj_source_ownership._source_instruction_mappings",
                return_value=[mapping],
            ):
                index = MprojSourceOwnershipIndex.build(
                    cache=cache,
                    source_path=source,
                    source_regions=(),
                    packets=(packet,),
                    graph_records=(graph_record,),
                    identity=identity,
                )
            self.assertEqual(
                index.candidates_for_pc(0x1000, MprojIsaState.ARM), (0,)
            )
            self.assertEqual(index.instructions_by_owner[0][0].guest_pc, 0x1000)
            ownership_cache = root / "ownership.jsonl.gz"
            index.write_cache(ownership_cache, input_identity=identity)
            loaded = MprojSourceOwnershipIndex.load_cache(
                ownership_cache,
                cache=cache,
                graph_records=(graph_record,),
                input_identity=identity,
            )
            self.assertEqual(loaded.index_id, index.index_id)

    def test_packet_subfragment_fallback_retains_direct_owner_candidate(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.o"
            cache_path = root / "source.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            cache = parse_mproj_cache(cache_path)
            graph_records = (
                {
                    "record_id": "a" * 64,
                    "record_index": 0,
                    "record_kind": "fragment",
                    "key": {
                        "guest_pc": "0x1000",
                        "isa_state": "arm",
                        "bindings_index": 0,
                    },
                    "source_span": {
                        "start_guest_pc": "0x1000",
                        "end_guest_pc_exclusive": "0x1004",
                    },
                    "future_edges": [],
                },
                {
                    "record_id": "b" * 64,
                    "record_index": 1,
                    "record_kind": "fragment",
                    "key": {
                        "guest_pc": "0x0",
                        "isa_state": "arm",
                        "bindings_index": 0,
                    },
                    "source_span": {
                        "start_guest_pc": "0x0",
                        "end_guest_pc_exclusive": "0x1004",
                    },
                    "future_edges": [],
                },
            )
            packet = {
                "function_id": "function",
                "source_isa": "arm",
                "instructions": [
                    {
                        "offset": 0,
                        "size": 4,
                        "mnemonic": "mov",
                        "registers_read": [],
                        "registers_written": ["r0"],
                        "operands": [],
                    }
                ],
            }
            mapping = {
                "source_offset": 0,
                "source_size": 4,
                "cache_candidates": [{"fragment_index": 0}],
            }
            with patch(
                "armport.mproj_source_ownership._packet_ranges",
                return_value={"function": (0x1000, 0x1004, 0x1000)},
            ), patch(
                "armport.mproj_source_ownership._source_instruction_mappings",
                return_value=[mapping],
            ):
                index = MprojSourceOwnershipIndex.build(
                    cache=cache,
                    source_path=source,
                    source_regions=(),
                    packets=(packet,),
                    graph_records=graph_records,
                    identity={"cache_sha256": cache.sha256, "fixture": "union"},
                )
            self.assertEqual(
                index.effects_by_owner[1][0][
                    "cache_candidate_fragment_indices"
                ],
                [0, 1],
            )
            self.assertEqual(
                index.candidates_for_pc(0x1000, MprojIsaState.ARM), (0, 1)
            )

    def test_source_owner_decodes_graph_span_when_function_mapping_is_absent(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.o"
            cache_path = root / "source.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            cache = parse_mproj_cache(cache_path)
            graph_record = {
                "record_id": "b" * 64,
                "record_index": 0,
                "record_kind": "fragment",
                "key": {
                    "guest_pc": "0x0",
                    "isa_state": "arm",
                    "bindings_index": 0,
                },
                "source_span": {
                    "start_guest_pc": "0x0",
                    "end_guest_pc_exclusive": "0x4",
                },
                "future_edges": [],
            }
            packet = {
                "function_id": "function",
                "source_isa": "arm",
                "instructions": [],
            }
            source_regions = _load_elf_regions(
                source, cache.source_mapping_base
            )
            with patch(
                "armport.mproj_source_ownership._packet_ranges",
                return_value={"function": (0, 4, 0)},
            ), patch(
                "armport.mproj_source_ownership._source_instruction_mappings",
                return_value=[],
            ):
                index = MprojSourceOwnershipIndex.build(
                    cache=cache,
                    source_path=source,
                    source_regions=source_regions,
                    packets=(packet,),
                    graph_records=(graph_record,),
                    identity={"cache_sha256": cache.sha256, "fixture": "elf"},
                )
            self.assertEqual(
                index.candidates_for_pc(0, MprojIsaState.ARM), (0,)
            )
            self.assertEqual(
                [item.guest_pc for item in index.instructions_by_owner[0]],
                [0],
            )
            self.assertEqual(
                index.effects_by_owner[0][0]["guest_pc"], "0x0"
            )
