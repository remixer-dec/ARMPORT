"""F1/P1 publication integration fixtures; no device or native oracle evidence."""

import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from armport.errors import InputError
from armport.io import read_json, sha256_file, stable_digest, write_gzip_jsonl, write_json, write_jsonl
from armport.sr_contract import SR_CONTRACT_ID
from armport.sr_function import EmitLibrary
from armport.sr_ledger import LedgerLibrary, compare_sr_publications, exact_key, load_sr_ledger, publish_sr_ledger
from armport.sr_ledger_d import DCampaign
from armport.sr_verify_fn import SrFunctionCandidate, function_evidence_record, pilot_promotion_report
from tools.coverage_union_report import main as coverage_main


NAME = "libfixture.so"
BASE = 0x10000000
TEMPLATE = "1" * 64


class SrLedgerPublicationTests(unittest.TestCase):
    def fixture(self, root):
        source = root / "source.so"
        source.write_bytes(b"source; ELF verification belongs to the B2 boundary")
        packets, ownership, census, scope = (root / name for name in
                                            ("packets.jsonl", "ownership.json", "instances.jsonl.gz", "scope.jsonl.gz"))
        write_jsonl(packets, [])
        write_json(ownership, {"fixture": "ownership verifier boundary"})
        key = {"isa": "A32", "encoding": "00f020e3", "it_cond": None}
        write_gzip_jsonl(census, [{"library": NAME, "instance_key": key, "form_key": {"mnemonic": "nop"}}])
        structural = [{"library": NAME, "rva": rva, "isa": "A32", "size": 4} for rva in (0x100, 0x104)]
        write_gzip_jsonl(scope, structural[::-1])
        census_body = {"library": NAME, "sr_contract_id": SR_CONTRACT_ID, "gate": {"decision": "PASS"},
                       "inputs": {name: {"sha256": sha256_file(path)} for name, path in
                                  (("source", source), ("packets", packets), ("executable_ownership", ownership), ("structural_scope", scope))},
                       "artifacts": {"instances": {"sha256": sha256_file(census)}}}
        write_json(root / "census-summary.json", {**census_body, "census_id": stable_digest(census_body)})
        emit = root / "emitted"
        (emit / "functions").mkdir(parents=True)
        assembly = emit / "functions/sr_f_fixture.s"
        assembly.write_text(".text\nnop\n")
        assembly.with_suffix(".o").write_bytes(b"object parser is the B2 boundary")
        write_json(emit / "emit-summary.json", {"library": NAME, "decision": "PASS", "image_base": BASE,
                   "source_digest": stable_digest({assembly.name: sha256_file(assembly)})})
        write_jsonl(emit / "entries.jsonl", [])
        write_gzip_jsonl(emit / "sr-map.jsonl.gz", [{**row, "function": owner, "guest_pc": BASE + row["rva"],
                        "template_hash": TEMPLATE, "peephole": {"version": None}}
                       for row in structural for owner in ("first", "shared")])
        a9 = root / "a9"
        f_rows = [{**row, "instance": key, "tier": "F", "status": "qualified", "template_hash": TEMPLATE}
                  for row in structural]
        write_gzip_jsonl(a9 / "sr-f-tier-exact-pcs.jsonl.gz", f_rows[::-1])
        form_body = {"sr_contract_id": SR_CONTRACT_ID, "forms": []}
        form = {**form_body, "form_ledger_id": stable_digest(form_body)}
        write_json(a9 / "form-ledger.json", form)
        a9_body = {"gate": "sr-a9-f-tier-publication", "decision": "PASS",
                   "artifacts": {"form_ledger_id": form["form_ledger_id"],
                                 "exact_pc_sha256": sha256_file(a9 / "sr-f-tier-exact-pcs.jsonl.gz")}}
        write_json(a9 / "sr-a9-summary.json", {**a9_body, "report_id": stable_digest(a9_body)})
        item = LedgerLibrary(EmitLibrary(NAME, source, packets, census, BASE, ownership), scope, emit)

        def b2(library, emitted, output, **kwargs):
            ss = [{**row, "tier": "S", "structural_status": "PASS", "owners": ["first", "shared"]} for row in structural]
            write_gzip_jsonl(output / "sr-s-tier-exact-pcs.jsonl.gz", ss[::-1])
            write_jsonl(output / "sr-s-tier-functions.jsonl", [{"function_id": name} for name in ("shared", "first")])
            return {"decision": "PASS", "s_tier_published": True, "promotion": {"exact_pcs": {"numerator": 2}}}

        return item, a9, structural, b2

    def publish(self, item, a9, b2, output, **kwargs):
        # The publisher's real joins, hashes, snapshots and stream writers run.
        # Mock only B2 object verification and the template renderer boundaries.
        with patch("armport.sr_ledger.verify_structural_library", side_effect=b2), \
                patch("armport.sr_ledger._product_identity", return_value=TEMPLATE):
            return publish_sr_ledger(a9=a9, libraries=[item], output=output, **kwargs)

    def test_two_fresh_publications_are_byte_identical_and_same_namespace_rejects(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            item, a9, scope, b2 = self.fixture(root)
            self.publish(item, a9, b2, root / "first")
            self.publish(item, a9, b2, root / "second")
            first, second = root / "first/sr-ledger.json", root / "second/sr-ledger.json"
            self.assertEqual(compare_sr_publications(first, second)["accepted_exact_pcs"], 2)
            self.assertEqual((root / "first" / NAME / "exact-pcs.jsonl.gz").read_bytes(),
                             (root / "second" / NAME / "exact-pcs.jsonl.gz").read_bytes())
            with self.assertRaisesRegex(InputError, "independent"):
                compare_sr_publications(first, first)
            with self.assertRaisesRegex(InputError, "OUTPUT"):
                self.publish(item, a9, b2, root / "first")

    def test_equal_counts_do_not_hide_a_different_build_or_stream(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            item, a9, _, b2 = self.fixture(root)
            self.publish(item, a9, b2, root / "first")
            self.publish(item, a9, b2, root / "second")
            second = root / "second/sr-ledger.json"
            body = read_json(second)
            body.pop("artifact_identity")
            body["inputs"]["libraries"][NAME]["source"] = "changed-source"
            write_json(second, {**body, "artifact_identity": stable_digest(body)})
            with self.assertRaisesRegex(InputError, "DETERMINISM"):
                compare_sr_publications(root / "first/sr-ledger.json", second)

    def test_p1_entrypoint_reproduces_union_without_rewriting_baseline_sets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            item, a9, rows, b2 = self.fixture(root)
            self.publish(item, a9, b2, root / "publication")
            inputs = {}
            for name in ("mproj", "dynarmic", "rules", "fmod-mproj"):
                inputs[name] = root / name
                inputs[name].write_text("producer adapter fixture\n")
            fmod_scope = root / "fmod-scope.json"
            write_json(fmod_scope, {"eligible_source_instructions": [1, 2]})
            arguments = ["--mbexp-source", str(item.library.source), "--mbexp-packets", str(item.library.packets),
                         "--mbexp-structural", str(item.structural), "--mproj-units", str(inputs["mproj"]),
                         "--dynarmic", str(inputs["dynarmic"]), "--verified-rules", str(inputs["rules"]),
                         "--fmod-scope", str(fmod_scope), "--fmod-mproj-units", str(inputs["fmod-mproj"]),
                         "--sr-ledger", str(root / "publication/sr-ledger.json"), "--sr-mbexp-library", NAME]
            baseline = {(0x100, "arm", 4)}
            with ExitStack() as stack:
                stack.enter_context(patch("tools.coverage_union_report.load_packets", return_value=[]))
                stack.enter_context(patch("tools.coverage_union_report.executable_sections", return_value={}))
                stack.enter_context(patch("tools.coverage_union_report.packet_index", return_value=({}, {})))
                stack.enter_context(patch("tools.coverage_union_report.load_mproj_accepted_units", return_value=baseline))
                stack.enter_context(patch("tools.coverage_union_report.load_dynarmic_accepted", return_value=baseline))
                stack.enter_context(patch("tools.coverage_union_report.load_verified_rules", return_value=set()))
                stack.enter_context(redirect_stdout(StringIO()))
                for name in ("first", "second"):
                    self.assertEqual(coverage_main([*arguments, "--output", str(root / f"p1-{name}.json")]), 0)
            self.assertEqual(baseline, {(0x100, "arm", 4)})
            self.assertEqual((root / "p1-first.json").read_bytes(), (root / "p1-second.json").read_bytes())
            p1 = read_json(root / "p1-first.json")["libraries"]["mbexp"]
            self.assertEqual(p1["union_exact_pcs"], 2)
            self.assertEqual(p1["backends"]["mproj"]["exact_pcs"], 1)
            self.assertEqual(p1["sr_a32_tiers"], {"F": 2, "S": 2, "D": 0, "A": 0})

    def test_d_binding_flows_through_complete_b3_replay_and_published_p1_adapter(self):
        from armport.sr_ledger import capture_function_build_binding

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            item, a9, scope, b2 = self.fixture(root)
            candidates = [SrFunctionCandidate(NAME, owner, BASE + 0x100, 2, 8, 1,
                                              exact_pc_values=(BASE + 0x100, BASE + 0x104)) for owner in ("first", "shared")]
            plan = [{"library": NAME, "function_id": item.function_id, "entry": item.entry,
                     "exact_pcs": 2, "mapped_pc_copies": 2} for item in candidates]
            promotion = pilot_promotion_report(candidates, candidates)
            plan_summary = {"decision": "READY", "scope": "all_s_tier", "cohort": {"functions": 2}, "pilot": promotion,
                            "artifact_identity": stable_digest({"pilot": plan, "cohort": promotion})}
            campaign = DCampaign(root / "plan", root / "forward", root / "reverse")
            write_jsonl(campaign.plan / "pilot-functions.jsonl", plan)
            write_json(campaign.plan / "pilot-summary.json", plan_summary)
            receipt = capture_function_build_binding([item], "2" * 64)
            evidence = [function_evidence_record(value, vectors=1, compared_vectors=1, covered_blocks=1,
                                                 total_blocks=1, differences=()) for value in candidates]
            for directory, records in ((campaign.run, evidence), (campaign.replay, evidence[::-1])):
                write_jsonl(directory / "pilot-evidence.jsonl", records)
                write_json(directory / "pilot-summary.json", {"decision": "PASS", "scope": "all_s_tier",
                           "predeclared_cohort_completed": True, "stop_reason": "completed", "functions_planned": 2,
                           "functions_completed": 2, "differential_differences": 0, "cache_hits": 0,
                           "cache_read_policy": "fresh", "vectors": 2, "ledger_build_binding": receipt,
                           "artifact_identity": stable_digest({"evidence": records})})
            with patch("armport.sr_ledger_d.load_function_candidates", return_value=candidates):
                report = self.publish(item, a9, b2, root / "with-d", d_campaign=campaign)
            self.assertEqual(report["tier_availability"]["D"], "REVALIDATED_B3")
            tiers = load_sr_ledger(root / "with-d/sr-ledger.json", library=NAME, structural={exact_key(row) for row in scope},
                                   source_sha256=sha256_file(item.library.source))
            self.assertEqual(tiers["D"], tiers["accepted"])
            self.assertEqual(len(tiers["D"]), 2)  # Four owner copies, two exact PCs.
            self.assertEqual(tiers["A"], set())


if __name__ == "__main__":
    unittest.main()
