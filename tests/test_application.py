from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from armport.application import run_application_integration
from armport.errors import InputError


class ApplicationIntegrationTests(unittest.TestCase):
    def test_validates_complete_controlled_application_path(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            library = root / "target.so"
            library.write_bytes(b"target")
            suite = root / "application.json"
            suite.write_text(
                json.dumps(
                    {
                        "application_id": "fixture",
                        "paths": [
                            {
                                "path_id": "lifecycle",
                                "steps": [
                                    {"entry_symbol": "setup"},
                                    {"entry_symbol": "teardown"},
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            runner = root / "runner.py"
            runner.write_text(
                (
                    "import json, sys\n"
                    "r=json.load(sys.stdin)\n"
                    "print(json.dumps({'status':'ok','loaded':True,"
                    "'constructors':'completed','resolved_dependencies':"
                    "['libc.so'],'executed_paths':[{'path_id':'lifecycle',"
                    "'status':'passed'}],'first_failing_export':None,"
                    "'logs':['lifecycle passed'],'evidence':{'executed':True,"
                    "'architecture':'aarch64',"
                    "'library_sha256':r['library_sha256'],"
                    "'runtime':'fixture app'}}))\n"
                ),
                encoding="utf-8",
            )

            result = run_application_integration(
                library=library,
                suite_path=suite,
                runner_command=f"python3 {runner}",
                expected_exports=["setup", "teardown"],
            )

        self.assertEqual(result["status"], "passed")
        self.assertTrue(result["execution_evidence_complete"])
        self.assertEqual(result["resolved_dependencies"], ["libc.so"])

    def test_rejects_non_exported_application_step(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            library = root / "target.so"
            library.write_bytes(b"target")
            suite = root / "application.json"
            suite.write_text(
                json.dumps(
                    {
                        "paths": [
                            {
                                "path_id": "private",
                                "steps": [{"entry_symbol": "hidden"}],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )

            with self.assertRaisesRegex(InputError, "non-exported symbol"):
                run_application_integration(
                    library=library,
                    suite_path=suite,
                    runner_command="true",
                    expected_exports=["public"],
                )


if __name__ == "__main__":
    unittest.main()
