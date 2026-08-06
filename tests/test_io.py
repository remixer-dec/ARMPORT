from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from armport.io import IndexedJsonl, read_json, write_indexed_jsonl, write_json


class IndexedJsonlTests(unittest.TestCase):
    def test_index_supports_repeatable_lazy_and_canonical_reads(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            packets = root / "functions.jsonl"
            index_path = root / "functions.index.json"
            consumed: list[str] = []

            def values():
                for function_id in ("module:z", "module:a"):
                    consumed.append(function_id)
                    yield {
                        "function_id": function_id,
                        "instructions": [{"offset": len(consumed)}],
                    }

            index = write_indexed_jsonl(
                packets, values(), index_path=index_path
            )
            store = IndexedJsonl.open(
                packets, index_path=index_path, verify_content=True
            )

            self.assertEqual(consumed, ["module:z", "module:a"])
            self.assertEqual(len(store), 2)
            self.assertEqual(store.index_id, index["index_id"])
            self.assertEqual(
                store.get_by_id("module:a")["instructions"][0]["offset"], 2
            )
            self.assertEqual(
                [item["function_id"] for item in store],
                ["module:z", "module:a"],
            )
            self.assertEqual(
                [item["function_id"] for item in store.iter_canonical()],
                ["module:a", "module:z"],
            )
            self.assertEqual(
                index["source"]["bytes"], packets.stat().st_size
            )

    def test_corrupt_packet_fails_its_record_digest(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            packets = root / "functions.jsonl"
            index_path = root / "functions.index.json"
            write_indexed_jsonl(
                packets,
                [{"function_id": "module:a", "value": 1}],
                index_path=index_path,
            )
            encoded = packets.read_bytes().replace(b'"value":1', b'"value":2')
            packets.write_bytes(encoded)
            store = IndexedJsonl.open(packets, index_path=index_path)

            with self.assertRaisesRegex(ValueError, "failed its digest"):
                store.get_by_id("module:a")

    def test_tampered_index_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            packets = root / "functions.jsonl"
            index_path = root / "functions.index.json"
            write_indexed_jsonl(
                packets,
                [{"function_id": "module:a"}],
                index_path=index_path,
            )
            index = read_json(index_path)
            index["records"][0]["offset"] = 1
            write_json(index_path, index)

            with self.assertRaisesRegex(ValueError, "index digest"):
                IndexedJsonl.open(packets, index_path=index_path)

    def test_duplicate_keys_do_not_publish_a_partial_source(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            packets = root / "functions.jsonl"
            index_path = root / "functions.index.json"
            packets.write_text(
                json.dumps({"function_id": "previous"}) + "\n",
                encoding="utf-8",
            )

            with self.assertRaisesRegex(ValueError, "duplicate function_id"):
                write_indexed_jsonl(
                    packets,
                    [
                        {"function_id": "module:a"},
                        {"function_id": "module:a"},
                    ],
                    index_path=index_path,
                )

            self.assertIn("previous", packets.read_text(encoding="utf-8"))
            self.assertFalse(index_path.exists())


if __name__ == "__main__":
    unittest.main()
