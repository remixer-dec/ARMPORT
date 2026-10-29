"""Runtime guest/host layouts must equal Bionic's own ARM32 and AArch64 ABI."""
import os
import shutil
import tempfile
import unittest
from pathlib import Path

import sr_bionic_abi_check as abi

ROOT = Path(__file__).resolve().parents[1]


class SrBionicAbiTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("ARMPORT_WORKER_HOST"), "remote NDK builder")
    def test_runtime_layouts_match_bionic(self):
        result = abi.run(os.environ["ARMPORT_WORKER_HOST"])
        self.assertEqual(result["problems"], [])
        self.assertEqual(result["decision"], "PASS")
        # The two ABIs really differ where the runtime converts.
        arm32, arm64 = result["arm32"], result["arm64"]
        self.assertEqual((arm32["addrinfo32.5.off"], arm32["addrinfo32.6.off"]), (20, 24))
        self.assertEqual((arm32["passwd32.size"], arm64["passwd.gecos"]), (24, 24))
        self.assertEqual((arm32["sigaction.size"], arm32["sigaction.flags"]), (16, 8))
        self.assertEqual((arm32["ifreq.size"], arm64["ifreq.size"]), (32, 40))
        self.assertEqual((arm32["cmsghdr.size"], arm64["cmsghdr.size"]), (12, 16))

    def test_checker_rejects_glibc_addrinfo_order(self):
        """The check compares fields, so a swapped declaration cannot pass."""
        names = abi.row_names()
        with tempfile.TemporaryDirectory(prefix="sr-bionic-abi-") as temporary:
            root = Path(temporary)
            for relative in ("native/sr_hle/tests/bionic_abi_rows.inc",
                             "native/sr_marshal/sr_marshal_wide.c"):
                (root / relative).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(ROOT / relative, root / relative)
            arm32 = {name: 0 for name in names}
            arm64 = {name: 0 for name in names}
            families = abi.wide_families(root)
            for name, family in families.items():
                arm32[f"{name}.size"] = family["source_size"]
                arm64[f"{name}.size"] = family["target_size"]
                for index, (so, to, sw, tw, _kind) in enumerate(family["fields"]):
                    for values, offset, width in ((arm32, so, sw), (arm64, to, tw)):
                        values[f"{name}.{index}.off"] = offset
                        values[f"{name}.{index}.width"] = width
            for member in abi.KEY_FAMILIES["pthread32"]:
                arm32[f"pthread32.{member}.size"] = 4
            self.assertEqual(abi.check(arm32, arm64, root), [])
            # Bionic puts ai_canonname at 20 and ai_addr at 24; swap the truth.
            arm32["addrinfo32.5.off"], arm32["addrinfo32.6.off"] = 24, 20
            problems = abi.check(arm32, arm64, root)
            self.assertTrue(any(p.startswith("addrinfo32 field 5") for p in problems), problems)
            arm32["addrinfo32.5.off"], arm32["addrinfo32.6.off"] = 20, 24
            arm64["const.O_DIRECTORY"] = arm32["const.O_DIRECTORY"] + 1
            self.assertTrue(any(p.startswith("const.O_DIRECTORY") for p in abi.check(arm32, arm64, root)))


if __name__ == "__main__":
    unittest.main()
