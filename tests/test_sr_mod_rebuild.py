"""C2/C5 mod orchestration checks with construction/link boundaries mocked."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from armport.errors import InputError
from armport.io import read_json, sha256_file, stable_digest, write_gzip_jsonl, write_json, write_jsonl
from armport.sr_contract import SR_CONTRACT_ID
from armport.sr_ledger import emitted_bundle_identity
from armport.sr_module import ProductModuleInputs
from armport.sr_patch_build import build_rebuilt_mod
from tests.fixtures.sr_patch_elf import elf_bytes


class SrModRebuildTests(unittest.TestCase):
    def fixture(self, root):
        name = "libfixture.so"
        source = root / "mod-source.so"
        source.write_bytes(elf_bytes(32, writes=[(0x100, bytes.fromhex("00f020e300f020e3"))]))
        emitted = root / "emitted"
        (emitted / "functions").mkdir(parents=True)
        (emitted / "functions/sr_f_fixture.s").write_text(".text\nnop\n")
        (emitted / "functions/sr_f_fixture.o").write_bytes(b"assembler boundary fixture")
        write_json(emitted / "emit-summary.json", {"decision": "PASS"})
        write_jsonl(emitted / "entries.jsonl", [])
        write_gzip_jsonl(emitted / "sr-map.jsonl.gz", [])
        boundary, thunks = root / "boundary.json", root / "thunks"
        write_json(boundary, {"fixture": "boundary parser is mocked"})
        thunks.mkdir()
        (thunks / "thunk.c").write_text("/* construction boundary */\n")
        inputs = ProductModuleInputs({"images": [{"name": name, "owner": name, "guest_base": 0x10000000}]},
                  {name: {"source": source, "emit_dir": emitted, "srimg": root / "unused-old.srimg"}},
                  root / "unused-prelink", boundary, thunks, "baseline-build")
        body = {"schema": "armport_sr_patch_reemission_v1", "decision": "REEMITTED", "sr_contract_id": SR_CONTRACT_ID,
                "library": name, "base_build_id": "baseline-build", "inputs": {"source": sha256_file(source)},
                "emitted_bundle": emitted_bundle_identity(emitted), "functions": 1, "accepted_exact_pcs": 0}
        receipt = root / "re-emission.json"
        write_json(receipt, {**body, "artifact_identity": stable_digest(body)})
        return inputs, {name: receipt}

    def test_rebuild_uses_fresh_images_new_product_id_and_zero_promotion(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs, receipts = self.fixture(root)
            with patch("armport.sr_patch_build.load_boundary_ledger", return_value={}), \
                    patch("armport.sr_patch_build.build_guest_images", return_value={"decision": "PASS", "artifact_identity": "c2-fixture"}) as c2, \
                    patch("armport.sr_patch_build.build_product_link_kit", return_value={"linux": {"decision": "PASS"}, "artifact_identity": "c5-fixture"}) as c5:
                first = build_rebuilt_mod(inputs=inputs, reemissions=receipts, output=root / "first")
                second = build_rebuilt_mod(inputs=inputs, reemissions=receipts, output=root / "second")
            self.assertEqual(first, second)
            self.assertNotEqual(first["build_id"], inputs.build_id)
            self.assertEqual(first["decision"], "CONSTRUCTED_AWAITING_LINK")
            self.assertEqual(first["accepted_exact_pcs"], 0)
            constructed = c5.call_args_list[0].args[0]
            self.assertEqual(constructed.prelink_dir, root / "first/prelinked")
            self.assertEqual(constructed.images["libfixture.so"]["srimg"], root / "first/prelinked/libfixture.so.srimg")
            self.assertEqual(constructed.build_id, first["build_id"])
            self.assertEqual(inputs.prelink_dir, root / "unused-prelink")
            self.assertEqual(c2.call_count, 2)

    def test_stale_source_or_emission_rejects_before_c2_or_c5(self):
        for mutation in ("source", "object", "contract"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                inputs, receipts = self.fixture(root)
                if mutation == "source":
                    inputs.images["libfixture.so"]["source"].write_bytes(b"stale source")
                elif mutation == "object":
                    (inputs.images["libfixture.so"]["emit_dir"] / "functions/sr_f_fixture.o").write_bytes(b"changed object")
                else:
                    path = receipts["libfixture.so"]
                    body = read_json(path)
                    body.pop("artifact_identity")
                    body["sr_contract_id"] = "different-contract"
                    write_json(path, {**body, "artifact_identity": stable_digest(body)})
                with patch("armport.sr_patch_build.build_guest_images") as c2, patch("armport.sr_patch_build.build_product_link_kit") as c5:
                    with self.assertRaises(InputError):
                        build_rebuilt_mod(inputs=inputs, reemissions=receipts, output=root / "rejected")
                    c2.assert_not_called()
                    c5.assert_not_called()
                self.assertFalse((root / "rejected").exists())

    def test_first_c2_or_c5_failure_stops_without_mod_manifest(self):
        for gate in ("C2", "C5"):
            with self.subTest(gate=gate), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                inputs, receipts = self.fixture(root)
                with patch("armport.sr_patch_build.load_boundary_ledger", return_value={}), \
                        patch("armport.sr_patch_build.build_guest_images", return_value={"decision": "FAIL" if gate == "C2" else "PASS", "artifact_identity": "fixture"}), \
                        patch("armport.sr_patch_build.build_product_link_kit", return_value={"linux": {"decision": "FAIL"}}) as c5:
                    with self.assertRaisesRegex(InputError, f"SR_MOD_{gate}"):
                        build_rebuilt_mod(inputs=inputs, reemissions=receipts, output=root / "rejected")
                    if gate == "C2":
                        c5.assert_not_called()
                self.assertFalse((root / "rejected/mod-build.json").exists())


if __name__ == "__main__":
    unittest.main()
