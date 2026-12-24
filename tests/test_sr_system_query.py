"""Interface lists, capabilities and the domain name for ARM32 callers."""

from __future__ import annotations

import platform
import tempfile
import unittest
from pathlib import Path

from armport.sr_marshal import run_sr_marshal_linux_gate
from tests.sr_boundary_fixtures import import_ledger

SYMBOLS = ("getifaddrs", "freeifaddrs", "getdomainname", "capget")


class SystemQueryTests(unittest.TestCase):
    @unittest.skipUnless(platform.machine() == "aarch64", "native AArch64 guest PCS")
    def test_results_match_the_native_calls(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-system-query-") as temporary:
            root = Path(temporary)
            entries = [e for e in import_ledger(root, SYMBOLS)["entries"] if e["kind"] == "import"]
            self.assertEqual({e["boundary_class"] for e in entries}, {"HLE_MARSHAL"})
            result = run_sr_marshal_linux_gate(root, contract_entries=entries,
                                               contract_fixture=Path("native/sr_marshal/tests/system_query_tests.c"))
            self.assertEqual(result["decision"], "PASS")
            self.assertIn("SYSTEM_QUERY decision=PASS", (root / "contract-native.log").read_text())


if __name__ == "__main__":
    unittest.main()
