"""C7 uses actual post-link placement; mock only the full Android ELF audit."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from armport.errors import InputError
from armport.sr_contract import SR_CONTRACT_ID
from armport.io import read_json, stable_digest, write_gzip_jsonl, write_json, write_jsonl
from armport.sr_ledger import emitted_bundle_identity
from armport.sr_module import _tree_identity
from armport.sr_patch_build import publish_rebuilt_maps
from armport.sr_symbolizer import load_symbolizer_artifact, symbolize_pc
from tests.test_sr_patch_build import BASE, NAME, OLD_ID, SrPatchBuildTests


class SrModMapsTests(unittest.TestCase):
    def fixture(self, root):
        args, artifact = SrPatchBuildTests().fixture(root)
        native = root / "linked" / NAME
        native.parent.mkdir()
        native.write_bytes(args["linked"][NAME].read_bytes())
        mod = root / "mod"
        kit = mod / "module/link-kit"
        kit.mkdir(parents=True)
        (kit / "boundary.txt").write_text("fixture C5 objects; Android audit boundary mocked\n")
        manifest = read_json(args["link_kit"] / "manifest.json")
        manifest["product"] = {"images": [{"name": NAME, "owner": NAME}]}
        manifest["artifact_identity"] = _tree_identity(kit)
        write_json(kit / "manifest.json", manifest)
        emit = root / "emitted"
        (emit / "functions").mkdir(parents=True)
        (emit / "functions/sr_f_first.s").write_text(".text\nnop\n")
        (emit / "functions/sr_f_first.o").write_bytes(b"assembler boundary fixture")
        write_json(emit / "emit-summary.json", {"decision": "PASS"})
        write_jsonl(emit / "entries.jsonl", [{"kind": "primary_function_entry", "function": "first", "guest": BASE + 0x100}])
        write_gzip_jsonl(emit / "sr-map.jsonl.gz", [{**row, "host_start": row["host_start"] - 0x200,
                         "host_end": row["host_end"] - 0x200} for row in artifact["libraries"][0]["instructions"]])
        body = {"schema": "armport_sr_rebuilt_mod_v1", "decision": "CONSTRUCTED_AWAITING_LINK", "build_id": OLD_ID,
                "sr_contract_id": SR_CONTRACT_ID,
                "emissions": {NAME: emitted_bundle_identity(emit)}, "c5_identity": manifest["artifact_identity"],
                "accepted_exact_pcs": 0}
        write_json(mod / "mod-build.json", {**body, "artifact_identity": stable_digest(body)})
        return mod, {NAME: emit}, {NAME: native}

    def test_fresh_linked_map_rebases_actual_symbols_and_remains_unpromoted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mod, emitted, linked = self.fixture(root)
            with patch("armport.sr_module.audit_product_link", return_value={"decision": "PASS"}) as audit:
                report = publish_rebuilt_maps(mod=mod, emitted=emitted, linked=linked, output=root / "maps")
            self.assertEqual(audit.call_count, 1)
            self.assertEqual(report["decision"], "MAPPED_AWAITING_REPLAY")
            self.assertEqual(report["accepted_exact_pcs"], 0)
            artifact = load_symbolizer_artifact(root / "maps" / report["symbolizer"]["path"])
            self.assertEqual(symbolize_pc(artifact, library=NAME, pc=0x200)["guest_pc"], BASE + 0x100)
            self.assertEqual(report["instructions"], 2)

    def test_first_link_audit_failure_stops_before_c7_and_final_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mod, emitted, linked = self.fixture(root)
            with patch("armport.sr_module.audit_product_link", return_value={"decision": "FAIL"}), \
                    patch("armport.sr_patch_build.write_symbolizer_artifact") as writer:
                with self.assertRaisesRegex(InputError, "SR_MOD_LINK"):
                    publish_rebuilt_maps(mod=mod, emitted=emitted, linked=linked, output=root / "rejected")
                writer.assert_not_called()
            self.assertFalse((root / "rejected/mod-maps.json").exists())


if __name__ == "__main__":
    unittest.main()
