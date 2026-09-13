from __future__ import annotations

from armport.mproj_source_ownership import MprojSourceOwnershipIndex


def _ownership_index_for_test() -> MprojSourceOwnershipIndex:
    records = {
        index: {
            "record_id": f"{index + 1:064x}",
            "record_index": index,
            "record_kind": "fragment",
            "key": {
                "guest_pc": "0x0",
                "isa_state": "arm",
                "bindings_index": 0,
            },
            "source_span": {
                "start_guest_pc": "0x1000",
                "end_guest_pc_exclusive": "0x1010",
            },
            "future_edges": [],
        }
        for index in (1, 2)
    }
    return MprojSourceOwnershipIndex(
        instructions_by_owner={},
        effects_by_owner={},
        all_boundaries=frozenset(),
        candidates_by_guest_key={},
        fragment_spans={1: (0x1000, 0x1010), 2: (0x1000, 0x1010)},
        graph_by_fragment=records,
        graph_by_dispatch_key={},
        predecessor_fragments={1: (), 2: ()},
        successor_fragments={1: (), 2: ()},
        metadata_endpoint_candidates={},
        index_id="f" * 64,
    )

