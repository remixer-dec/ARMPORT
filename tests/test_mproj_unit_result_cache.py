from __future__ import annotations

import gzip
import json
import tempfile
import unittest
from pathlib import Path

from armport.io import stable_digest
from armport.mproj_unit_result_cache import (
    MprojUnitResultCache,
    MprojUnitResultCacheKey,
    compare_mproj_unit_result_plans,
)


class MprojUnitResultCacheTests(unittest.TestCase):
    def test_compact_result_round_trip_and_corruption_rejection(self) -> None:
        plan_body = {
            "schema_version": 1,
            "unit_id": "a" * 64,
            "backend_identity": "b" * 64,
            "recipes": ["c" * 64],
        }
        plan = {**plan_body, "plan_id": stable_digest(plan_body)}
        key = MprojUnitResultCacheKey.create(plan)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            writer = MprojUnitResultCache(root)
            stored = writer.store(
                key,
                execution_ids=("d" * 64,),
                witnesses=({"witness_id": "e" * 64},),
                mutation_proof={"witness_id": "e" * 64},
                mutation_basis=(),
                comparator_mutations=(),
                errors=(),
            )
            self.assertEqual(writer.summary()["writes"], 1)
            reader = MprojUnitResultCache(root)
            self.assertEqual(reader.load(key), stored)
            self.assertEqual(reader.summary()["hits"], 1)

            path = next(root.rglob("*.json.gz"))
            record = json.loads(gzip.decompress(path.read_bytes()))
            record["execution_ids"] = []
            path.write_bytes(gzip.compress(json.dumps(record).encode()))
            rejected = MprojUnitResultCache(root)
            self.assertIsNone(rejected.load(key))
            self.assertEqual(rejected.summary()["rejected_entries"], 1)

    def test_mixed_hits_and_plan_difference_are_exact(self) -> None:
        first = {
            "unit_id": "1" * 64,
            "plan_id": "a" * 64,
            "source_guest_pcs": ["0x1000", "0x1004"],
        }
        changed = {
            "unit_id": "2" * 64,
            "plan_id": "b" * 64,
            "source_guest_pcs": ["0x1004", "0x1008"],
        }
        prior_changed = {**changed, "plan_id": "c" * 64}
        added = {
            "unit_id": "3" * 64,
            "plan_id": "d" * 64,
            "source_guest_pcs": ["0x100c"],
        }
        removed = {
            "unit_id": "4" * 64,
            "plan_id": "e" * 64,
            "source_guest_pcs": ["0x1010"],
        }
        result = compare_mproj_unit_result_plans(
            current=(first, changed, added),
            baseline=(first, prior_changed, removed),
        )
        self.assertEqual(result["unchanged_units"], 1)
        self.assertEqual(result["changed_units"], 1)
        self.assertEqual(result["added_units"], 1)
        self.assertEqual(result["removed_units"], 1)
        self.assertEqual(result["prospective_hit_exact_pcs"], 2)
        self.assertEqual(result["prospective_miss_exact_pcs"], 3)
        self.assertEqual(result["removed_exact_pcs"], 1)

    def test_backend_change_is_a_cache_miss(self) -> None:
        first_body = {
            "schema_version": 1,
            "unit_id": "a" * 64,
            "backend_identity": "b" * 64,
        }
        second_body = {**first_body, "backend_identity": "c" * 64}
        first = MprojUnitResultCacheKey.create(
            {**first_body, "plan_id": stable_digest(first_body)}
        )
        second = MprojUnitResultCacheKey.create(
            {**second_body, "plan_id": stable_digest(second_body)}
        )
        with tempfile.TemporaryDirectory() as temporary:
            cache = MprojUnitResultCache(Path(temporary))
            cache.store(
                first,
                execution_ids=(),
                witnesses=(),
                mutation_proof=None,
                mutation_basis=(),
                comparator_mutations=(),
                errors=(),
            )
            self.assertIsNotNone(cache.load(first))
            self.assertIsNone(cache.load(second))

    def test_frozen_plan_compatibility_reads_legacy_entry_in_place(self) -> None:
        first_body = {
            "schema_version": 1,
            "unit_id": "a" * 64,
            "backend_identity": "b" * 64,
        }
        second_body = {**first_body, "backend_identity": "c" * 64}
        first = MprojUnitResultCacheKey.create(
            {**first_body, "plan_id": stable_digest(first_body)}
        )
        second = MprojUnitResultCacheKey.create(
            {**second_body, "plan_id": stable_digest(second_body)}
        )
        frozen = {
            "unit_id": first.unit_id,
            "plan_id": first.plan_id,
            "source_guest_pcs": ["0x1000", "0x1004"],
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            writer = MprojUnitResultCache(root)
            stored = writer.store(
                first,
                execution_ids=(),
                witnesses=(),
                mutation_proof=None,
                mutation_basis=(),
                comparator_mutations=(),
                errors=(),
            )
            reader = MprojUnitResultCache(root, compatible_plans=(frozen,))
            self.assertIsNone(reader.load(second))
            self.assertEqual(
                reader.load_compatible(
                    second,
                    source_guest_pcs=(0x1004, 0x1000),
                ),
                stored,
            )
            self.assertEqual(reader.summary()["hits"], 1)
            self.assertEqual(reader.summary()["compatibility_hits"], 1)
            self.assertEqual(reader.summary()["misses"], 0)
            self.assertEqual(len(tuple(root.rglob("*.json.gz"))), 1)

            mismatch = MprojUnitResultCache(root, compatible_plans=(frozen,))
            self.assertIsNone(mismatch.load(second))
            self.assertIsNone(
                mismatch.load_compatible(second, source_guest_pcs=(0x1000,))
            )
            self.assertEqual(mismatch.summary()["rejected_entries"], 1)


if __name__ == "__main__":
    unittest.main()
