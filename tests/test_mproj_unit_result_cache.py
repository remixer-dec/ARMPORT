from __future__ import annotations

import gzip
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from armport.io import stable_digest
from armport.mproj_unit_result_cache import (
    MprojUnitResultCache,
    MprojUnitResultCacheKey,
    compare_mproj_unit_result_plans,
)


class MprojUnitResultCacheTests(unittest.TestCase):
    @staticmethod
    def _key() -> MprojUnitResultCacheKey:
        body = {"unit_id": "a" * 64, "backend_identity": "b" * 64}
        return MprojUnitResultCacheKey.create({**body, "plan_id": stable_digest(body)})

    @staticmethod
    def _store(cache, key, *, complete=False):
        return cache.store(
            key, execution_ids=(), witnesses=(),
            mutation_proof={"fixture": "fresh"} if complete else None,
            mutation_basis=(), comparator_mutations=(), errors=(),
        )

    def test_malformed_payloads_are_rejected_without_escaping(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            key = self._key()
            cache = MprojUnitResultCache(Path(temporary))
            original = self._store(cache, key)
            malformed = {name: value for name, value in original.items() if name != "entry_id"}
            malformed["execution_ids"] = [17, "d" * 64]
            malformed["entry_id"] = stable_digest(malformed)
            for payload in (
                b"", gzip.compress(b"{}")[:-3], gzip.compress(b"[]"),
                gzip.compress(b"null"), gzip.compress(b"\xff"),
                gzip.compress(json.dumps(malformed).encode()),
            ):
                cache._path(key).write_bytes(payload)
                reader = MprojUnitResultCache(Path(temporary))
                self.assertIsNone(reader.load(key))
                self.assertEqual(reader.rejected, 1)
                self.assertEqual(cache._path(key).read_bytes(), payload)

    def test_same_plan_miss_does_not_repeat_disk_lookup(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            key = self._key()
            cache = MprojUnitResultCache(Path(temporary), compatible_plans=({
                **key.as_record(), "source_guest_pcs": ["0x1000"],
            },))
            with patch.object(Path, "read_bytes", side_effect=FileNotFoundError) as read:
                self.assertIsNone(cache.load(key))
                self.assertIsNone(cache.load_compatible(key, source_guest_pcs=(0x1000,)))
            self.assertEqual(read.call_count, 1)

    def test_recovery_preserves_original_and_damaged_recovery_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            key = self._key()
            writer = MprojUnitResultCache(root)
            self._store(writer, key)
            original = writer._path(key).read_bytes()

            def load_complete(reader):
                for record, kind in reader.candidates(key, source_guest_pcs=(0x1000,)):
                    if record["mutation_proof"] is not None:
                        return record
                    reader.reject_loaded(key=key, recovered=kind == "recovered")
                return None

            self.assertIsNone(load_complete(writer))
            fresh = self._store(writer, key, complete=True)
            reader = MprojUnitResultCache(root)
            self.assertTrue(load_complete(reader) == fresh, "recovered result differs")
            self.assertEqual(reader.summary()["recovery_hits"], 1)
            repaired_path = next(writer._recovery_directory(key).glob("*.json.gz"))
            damaged = gzip.compress(b"{}")[:-3]
            repaired_path.write_bytes(damaged)
            reader = MprojUnitResultCache(root)
            self.assertIsNone(load_complete(reader))
            self._store(reader, key, complete=True)
            self.assertTrue(load_complete(MprojUnitResultCache(root)) == fresh,
                            "repeat recovery failed")
            self.assertEqual(writer._path(key).read_bytes(), original)
            self.assertEqual(repaired_path.read_bytes(), damaged)

    def test_failed_cache_write_retains_computed_record(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache = MprojUnitResultCache(root)
            with patch("armport.mproj_unit_result_cache.os.link", side_effect=OSError("disk full")):
                record = self._store(cache, self._key(), complete=True)
            self.assertIsNotNone(record["mutation_proof"])
            self.assertEqual(cache.summary()["write_failures"], 1)
            self.assertEqual(cache.summary()["writes"], 0)
            self.assertFalse(tuple(root.rglob("*.tmp")))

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
            owned = reader.load(key)
            owned["witnesses"][0]["changed"] = True
            self.assertEqual(reader.load(key), stored)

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
            reader.reject_loaded(compatible=True)
            self.assertEqual(reader.summary()["hits"], 0)
            self.assertEqual(reader.summary()["compatibility_hits"], 0)
            self.assertEqual(reader.summary()["rejected_entries"], 1)
            self.assertEqual(writer.load(first), stored)

            mismatch = MprojUnitResultCache(root, compatible_plans=(frozen,))
            self.assertIsNone(mismatch.load(second))
            self.assertIsNone(
                mismatch.load_compatible(second, source_guest_pcs=(0x1000,))
            )
            self.assertEqual(mismatch.summary()["rejected_entries"], 1)


if __name__ == "__main__":
    unittest.main()
