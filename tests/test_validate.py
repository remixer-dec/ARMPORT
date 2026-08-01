from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.validate import run_validation_suite


class ValidationTests(unittest.TestCase):
    def test_runs_both_architectures_and_compares_observations(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = root / "source.so"
            translated = root / "target.so"
            original.write_bytes(b"source")
            translated.write_bytes(b"target")
            suite = root / "suite.json"
            suite.write_text(
                json.dumps(
                    {
                        "cases": [
                            {
                                "case_id": "one",
                                "entry_symbol": "add_one",
                                "arguments": [41],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            runner = root / "runner.py"
            runner.write_text(
                (
                    "import json, sys\n"
                    "request = json.load(sys.stdin)\n"
                    "print(json.dumps({'status': 'ok', 'observations': {"
                    "'return_value': 42, 'buffers': {}, 'global_writes': {}, "
                    "'external_calls': []}, 'evidence': {"
                    "'executed': True, 'architecture': request['architecture'], "
                    "'library_sha256': request['library_sha256'], "
                    "'runtime': 'fixture'}}))\n"
                ),
                encoding="utf-8",
            )

            result = run_validation_suite(
                original_library=original,
                translated_library=translated,
                suite_path=suite,
                runner_command=f"python3 {runner}",
            )

        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["passed"], 1)
        self.assertEqual(result["failed"], 0)
        self.assertTrue(result["execution_evidence_complete"])

    def test_repeats_exported_path_and_rejects_private_symbol(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = root / "source.so"
            translated = root / "target.so"
            original.write_bytes(b"source")
            translated.write_bytes(b"target")
            suite = root / "suite.json"
            suite.write_text(
                json.dumps(
                    {
                        "cases": [
                            {
                                "case_id": "sequence",
                                "repeat": 2,
                                "steps": [
                                    {"entry_symbol": "setup"},
                                    {"entry_symbol": "get"},
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            runner = root / "runner.py"
            runner.write_text(
                (
                    "import json, sys\n"
                    "r=json.load(sys.stdin)\n"
                    "print(json.dumps({'status':'ok','observations':"
                    "{'steps':[1,2]},'evidence':{'executed':True,"
                    "'architecture':r['architecture'],"
                    "'library_sha256':r['library_sha256'],"
                    "'runtime':'fixture'}}))\n"
                ),
                encoding="utf-8",
            )
            result = run_validation_suite(
                original_library=original,
                translated_library=translated,
                suite_path=suite,
                runner_command=f"python3 {runner}",
                expected_exports=["setup", "get"],
            )

            self.assertEqual(result["status"], "passed")
            self.assertEqual(result["results"][0]["repeat"], 2)
            self.assertTrue(result["results"][0]["repeatable"])

            with self.assertRaisesRegex(InputError, "non-exported symbols: get"):
                run_validation_suite(
                    original_library=original,
                    translated_library=translated,
                    suite_path=suite,
                    runner_command=f"python3 {runner}",
                    expected_exports=["setup"],
                )


if __name__ == "__main__":
    unittest.main()
