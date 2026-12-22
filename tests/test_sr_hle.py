from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from armport.sr_hle import run_sr_hle_linux_gate, run_sr_hle_linux_link_gate


KIT = Path("armport-workspace/runs/sr-d3-hle-20261001-v1/full-v3")


class SrHleTests(unittest.TestCase):
    def test_linux_hle_families_and_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-d3-hle-") as temporary:
            report = run_sr_hle_linux_gate(Path(temporary))
        self.assertEqual(report["decision"], "PASS")
        self.assertEqual(report["cases"], 21)
        self.assertIn("guest_va_list", report["families"])
        self.assertIn("mutex_side_table", report["families"])

    def test_single_hle_owner_and_no_original_native_plt(self) -> None:
        if not KIT.is_dir():
            self.skipTest("accepted SR-D3 generated kit is unavailable")
        with tempfile.TemporaryDirectory(prefix="sr-d3-link-") as temporary:
            report = run_sr_hle_linux_link_gate(KIT, Path(temporary) / "libraries")
        self.assertEqual(report["native_slots"], 36)
        self.assertEqual(report["dispatch_providers"], 1)
        self.assertEqual(report["importer_native_plt"], 0)


if __name__ == "__main__":
    unittest.main()
