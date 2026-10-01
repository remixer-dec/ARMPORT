from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from armport.errors import InputError
from armport.io import stable_digest, write_json, write_jsonl
from armport.sr_contract import SR_CONTRACT_ID
from armport.sr_function import EmitLibrary
from armport.sr_ledger import LedgerLibrary, join_tiers
from armport.sr_ledger_d import DCampaign, load_d_campaign, validate_run_build_binding
from armport.sr_verify_fn import SrFunctionCandidate, function_evidence_record, pilot_promotion_report


class SrLedgerDTests(unittest.TestCase):
    def receipt(self, bindings):
        body = {"schema": "armport_sr_function_build_binding_v1", "sr_contract_id": SR_CONTRACT_ID,
                "environment_identity": "1" * 64, "libraries": bindings}
        return {**body, "artifact_identity": stable_digest(body)}

    def fixture(self, root):
        name = "libfixture.so"
        candidates = [SrFunctionCandidate(name, "a", 0x1000, 2, 8, 1, exact_pc_values=(0x1000, 0x1004)),
                      SrFunctionCandidate(name, "b", 0x1004, 2, 8, 1, exact_pc_values=(0x1004, 0x1008))]
        plan = [{"library": name, "function_id": item.function_id, "entry": item.entry,
                 "exact_pcs": len(item.exact_pc_values), "mapped_pc_copies": item.exact_pcs}
                for item in candidates]
        promotion = pilot_promotion_report(candidates, candidates)
        summary = {"decision": "READY", "scope": "all_s_tier", "cohort": {"functions": 2},
                   "pilot": promotion, "artifact_identity": stable_digest({"pilot": plan, "cohort": promotion})}
        evidence = [function_evidence_record(item, vectors=1, compared_vectors=1, covered_blocks=1,
                                             total_blocks=1, differences=()) for item in candidates]
        bindings = {name: {"source": "fixture-source", "emitted_bundle": "fixture-emission"}}
        run_summary = {"decision": "PASS", "scope": "all_s_tier", "predeclared_cohort_completed": True,
                       "stop_reason": "completed", "functions_planned": 2, "functions_completed": 2,
                       "differential_differences": 0, "cache_hits": 0, "cache_read_policy": "fresh", "vectors": 2,
                       "ledger_build_binding": self.receipt(bindings),
                       "artifact_identity": stable_digest({"evidence": evidence})}
        campaign = DCampaign(root / "plan", root / "forward", root / "replay")
        write_jsonl(campaign.plan / "pilot-functions.jsonl", plan)
        write_json(campaign.plan / "pilot-summary.json", summary)
        for directory in (campaign.run, campaign.replay):
            write_jsonl(directory / "pilot-evidence.jsonl", evidence)
            write_json(directory / "pilot-summary.json", run_summary)
        item = LedgerLibrary(EmitLibrary(name, root / "source", root / "packets", root / "census", 0x10000000),
                             root / "scope", root / "emit")
        return campaign, item, candidates, bindings, evidence, run_summary

    def load(self, campaign, item, candidates, bindings, *, owners=None):
        with patch("armport.sr_ledger_d.load_function_candidates", return_value=candidates):
            return load_d_campaign(campaign, libraries=[item], build_bindings=bindings,
                                   s_owners=owners if owners is not None else {(item.library.name, "a"), (item.library.name, "b")})

    def test_complete_fresh_replay_counts_shared_pcs_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            campaign, item, candidates, bindings, _, _ = self.fixture(Path(tmp))
            owners, result = self.load(campaign, item, candidates, bindings)
            self.assertEqual(owners, {(item.library.name, "a"), (item.library.name, "b")})
            self.assertEqual(result["exact_pcs"], {"numerator": 3, "denominator": 3, "ratio": 1.0})

    def test_canonical_replay_merge_is_independent_of_evidence_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            campaign, item, candidates, bindings, evidence, summary = self.fixture(Path(tmp))
            write_jsonl(campaign.replay / "pilot-evidence.jsonl", evidence[::-1])
            summary["artifact_identity"] = stable_digest({"evidence": evidence[::-1]})
            write_json(campaign.replay / "pilot-summary.json", summary)
            self.assertEqual(self.load(campaign, item, candidates, bindings)[1]["exact_pcs"]["numerator"], 3)

    def test_missing_preexecution_binding_and_changed_build_reject(self):
        bindings = {"libfixture.so": {"source": "original"}}
        with self.assertRaisesRegex(InputError, "BUILD_REQUIRED"):
            validate_run_build_binding({"decision": "PASS", "functions_completed": 2}, bindings)
        with self.assertRaisesRegex(InputError, "D_BUILD"):
            validate_run_build_binding({"ledger_build_binding": self.receipt(bindings)},
                                       {"libfixture.so": {"source": "changed"}})

    def test_prefix_cached_failure_and_reused_replay_namespace_reject(self):
        for mutation in ("prefix", "cached", "failure", "same_namespace", "owner_subset"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                campaign, item, candidates, bindings, evidence, summary = self.fixture(Path(tmp))
                owners = None
                if mutation == "prefix":
                    evidence = evidence[:1]
                    summary.update(functions_completed=1, predeclared_cohort_completed=False,
                                   artifact_identity=stable_digest({"evidence": evidence}))
                elif mutation == "cached":
                    summary["cache_hits"] = 1
                elif mutation == "failure":
                    summary["decision"] = "FAIL"
                elif mutation == "same_namespace":
                    campaign = DCampaign(campaign.plan, campaign.run, campaign.run)
                else:
                    owners = {(item.library.name, "a")}
                write_jsonl(campaign.run / "pilot-evidence.jsonl", evidence)
                write_json(campaign.run / "pilot-summary.json", summary)
                with self.assertRaises(InputError):
                    self.load(campaign, item, candidates, bindings, owners=owners)

    def test_changed_replay_comparison_rejects_before_d_accounting(self):
        with tempfile.TemporaryDirectory() as tmp:
            campaign, item, candidates, bindings, evidence, summary = self.fixture(Path(tmp))
            evidence = copy.deepcopy(evidence)
            evidence[1]["event_differences"] = 1
            summary["artifact_identity"] = stable_digest({"evidence": evidence})
            write_jsonl(campaign.replay / "pilot-evidence.jsonl", evidence)
            write_json(campaign.replay / "pilot-summary.json", summary)
            with self.assertRaisesRegex(InputError, "comparison/coverage"):
                self.load(campaign, item, candidates, bindings)

    def test_d_never_substitutes_for_f_in_acceptance(self):
        scope = [{"rva": 0x100, "isa": "A32", "size": 4}]
        ss = [{**scope[0], "tier": "S", "structural_status": "PASS", "owners": ["owner"]}]
        rows, counts = join_tiers(library="libfixture.so", structural=scope, f_rows=[], s_rows=ss,
                                 current_templates={}, d_keys=frozenset({(0x100, "arm", 4)}))
        self.assertTrue(rows[0]["tiers"]["D"])
        self.assertEqual(counts["accepted_exact_pcs"], 0)


if __name__ == "__main__":
    unittest.main()
