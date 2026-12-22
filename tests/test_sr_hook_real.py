from __future__ import annotations

import platform
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from armport.sr_hook import build_sr_m1_real_gate, run_sr_m1_real_gate
from armport.sr_module import ModuleImage


EMIT = Path("armport-workspace/runs/sr-c4-eh-20261001-v1/b1-emit-v1/libMBExpMobile.so")
SOURCE = Path("armport-workspace/runs/sr-c4-eh-20261001-v1/inputs/libMBExpMobile.so")
SRIMG = Path("armport-workspace/runs/sr-c2-real-prelink-v4-20261001/prelinked/"
             "libMBExpMobile.so.srimg")
TRAMPOLINE = Path("native/sr_hook/sr_hook_trampoline.S")


@unittest.skipUnless(platform.machine() == "aarch64" and shutil.which("gcc")
                     and (EMIT / "entries.jsonl").is_file() and SRIMG.is_file(),
                     "real MBExp objects and the prelinked image are unavailable")
class SrHookRealFunctionTests(unittest.TestCase):
    image = ModuleImage("libMBExpMobile.so", SRIMG, SOURCE, 0x1000_0000)

    def setUp(self) -> None:
        # This emission predates the completeness check and lacks two functions.
        patcher = mock.patch("armport.sr_module.require_complete")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_hooks_on_real_mbexp_functions_preserve_the_caller(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-m1-real-") as temporary:
            gate = Path(temporary) / "gate"
            build_sr_m1_real_gate(EMIT, self.image, gate)
            report = run_sr_m1_real_gate(gate)
        self.assertEqual(report["decision"], "PASS", report["failures"])
        self.assertEqual(report["hook_map"], {"rows": "5759", "mismatches": "0"})

    def test_trampoline_that_drops_v4_v5_fails_the_probe(self) -> None:
        text = TRAMPOLINE.read_text()
        # Mutate the restored register, independently of whether the backend
        # pairs the reload with q5. Keep the mutation inside ordinary entry.
        start = text.index('sr_hook_entry_common:')
        end = text.index('    .size sr_hook_entry_common', start)
        body = text[start:end]
        broken, removed = re.subn(r'^    ld(?:r q4|p q4, q5), \[sp, #48\]\n', '',
                                  body, flags=re.MULTILINE)
        self.assertEqual(removed, 1, 'ordinary hook must restore q4 exactly once')
        with tempfile.TemporaryDirectory(prefix="sr-m1-mutant-") as temporary:
            mutant = Path(temporary) / "mutant.S"
            mutant.write_text(text[:start]+broken+text[end:])
            gate = Path(temporary) / "gate"
            build_sr_m1_real_gate(EMIT, self.image, gate, trampoline=mutant)
            report = run_sr_m1_real_gate(gate)
        self.assertEqual(report["decision"], "FAIL")
        self.assertIn("probe chain_vec3 checksum differs", report["failures"])


if __name__ == "__main__":
    unittest.main()
