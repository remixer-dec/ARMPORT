from __future__ import annotations

import tempfile
import unittest
import json
from pathlib import Path
from unittest.mock import patch

from armport.errors import InputError
from armport.sr_function import validate_range_optimizer_size_scope
from armport.sr_range_optimizer_gate import _compare_trees, _progress, run_range_optimizer_emission_gate


class RangeOptimizerEmissionGateTests(unittest.TestCase):
    GAMES = ("libMBExpMobile.so", "libfmodex.so")
    LIBRARIES = (*GAMES, "libsr_guest_support.so")

    def _emissions(self, root, *, failed_game=False, bypass_game=False):
        first, second = root / "first", root / "second"
        for tree in (first, second):
            for name in self.LIBRARIES:
                directory = tree / name
                directory.mkdir(parents=True)
                game = name in self.GAMES
                summary = {"decision": "PASS", "functions": 1,
                           "peephole": {"size_gate_required": game,
                                        "top_five_gate": {"decision": "PASS" if game else "FAIL"}}}
                if name == self.GAMES[0] and failed_game:
                    summary["peephole"]["top_five_gate"]["decision"] = "FAIL"
                if name == self.GAMES[0] and bypass_game:
                    summary["peephole"]["size_gate_required"] = False
                (directory / "emit-summary.json").write_text(json.dumps(summary))
        return first, second

    def test_explicit_support_cohort_keeps_game_size_gates_and_all_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first, second = self._emissions(root)
            with patch("armport.sr_range_optimizer_gate._object_text_size", return_value={"objects": 1, "text_bytes": 4}):
                report = run_range_optimizer_emission_gate(first, second, root / "pass", expected_libraries=self.LIBRARIES)
                self.assertEqual(report["decision"], "PASS")
                self.assertEqual(run_range_optimizer_emission_gate(first, second, root / "undeclared")["decision"], "FAIL")
                (second / self.LIBRARIES[-1] / "extra").write_bytes(b"changed support")
                self.assertEqual(run_range_optimizer_emission_gate(first, second, root / "different", expected_libraries=self.LIBRARIES)["decision"], "FAIL")

    def test_game_size_failure_or_bypass_still_fails(self):
        for option in ("failed_game", "bypass_game"):
            with self.subTest(option=option), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                first, second = self._emissions(root, **{option: True})
                with patch("armport.sr_range_optimizer_gate._object_text_size", return_value={"objects": 1, "text_bytes": 4}):
                    self.assertEqual(run_range_optimizer_emission_gate(first, second, root / "gate", expected_libraries=self.LIBRARIES)["decision"], "FAIL")

    def test_predeclared_size_scope_rejects_missing_game_unknown_and_duplicates(self):
        self.assertEqual(validate_range_optimizer_size_scope(self.LIBRARIES, self.GAMES), frozenset(self.GAMES))
        self.assertEqual(validate_range_optimizer_size_scope(self.LIBRARIES, None), frozenset(self.LIBRARIES))
        for scope in ((), (self.GAMES[0],), (*self.GAMES, "unknown"), (*self.GAMES, self.GAMES[0])):
            with self.subTest(scope=scope), self.assertRaises(InputError):
                validate_range_optimizer_size_scope(self.LIBRARIES, scope)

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
