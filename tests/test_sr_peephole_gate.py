from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from armport.sr_peephole_gate import _compare_trees, _progress


class PeepholeEmissionGateTests(unittest.TestCase):
    def test_progress_reports_b4_gate_phase(self) -> None:
        events: list[dict[str, object]] = []
        _progress(
            events.append,
            started=0.0,
            phase="compare",
            progress=10.0,
            completed=0,
            total=2,
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["stage"], "sr-b4-emission-gate")
        self.assertEqual(events[0]["phase"], "compare")
        self.assertEqual(events[0]["items_total"], 2)

    def test_tree_comparison_is_byte_exact_and_compact(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first, second = root / "first", root / "second"
            first.mkdir()
            second.mkdir()
            (first / "value").write_bytes(b"same")
            (second / "value").write_bytes(b"same")
            self.assertEqual(_compare_trees(first, second)["decision"], "PASS")
            (second / "value").write_bytes(b"different")
            report = _compare_trees(first, second)
            self.assertEqual(report["decision"], "FAIL")
            self.assertEqual(report["different_files"], 1)
            self.assertEqual(report["first_difference"], "value")


if __name__ == "__main__":
    unittest.main()
