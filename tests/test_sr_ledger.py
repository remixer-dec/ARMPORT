from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from armport.coverage_union import CoverageUnionError, union_of
from armport.errors import InputError
from armport.io import read_json, sha256_file, stable_digest, write_gzip_jsonl, write_json
from armport.sr_contract import SR_CONTRACT_ID
from armport.sr_function import EmitLibrary
from armport.sr_ledger import (
    SCHEMA, LedgerLibrary, exact_key, join_tiers, load_a9_publication,
    load_sr_ledger, publish_sr_ledger, validate_emission_summary,
)


LIBRARY = "libfixture.so"
TEMPLATE = "1" * 64


def pc(rva=0x100, **fields):
    return {"library": LIBRARY, "rva": rva, "isa": "A32", "size": 4, **fields}


def f(rva=0x100, **fields):
    return pc(rva, **{"tier": "F", "status": "qualified", "template_hash": TEMPLATE, **fields})


def s(rva=0x100, **fields):
    return pc(rva, **{"tier": "S", "structural_status": "PASS", "owners": ["first", "shared"], **fields})


class SrLedgerTests(unittest.TestCase):
    def join(self, scope, fs, ss, templates=None):
        return join_tiers(library=LIBRARY, structural=scope, f_rows=fs, s_rows=ss,
                          current_templates=templates if templates is not None else {
                              exact_key(row): TEMPLATE for row in scope})

    def test_acceptance_is_intersection_with_independent_tier_columns(self):
        rows, summary = self.join([pc(), pc(0x104), pc(0x108)],
                                  [f(), f(0x104)], [s(), s(0x108)])
        self.assertEqual([row["accepted"] for row in rows], [True, False, False])
        self.assertEqual(summary["accepted_exact_pcs"], 1)
        self.assertEqual(summary["tiers"], {"F": 2, "S": 2, "D": 0, "A": 0})
        self.assertEqual(summary["denominator_exact_pcs"], 3)

    def test_changed_template_invalidates_only_affected_exact_pcs(self):
        rows, summary = self.join([pc(), pc(0x104)], [f(), f(0x104)], [s(), s(0x104)],
                                  {(0x100, "arm", 4): TEMPLATE, (0x104, "arm", 4): "2" * 64})
        self.assertEqual(summary["accepted_exact_pcs"], 1)
        self.assertEqual(rows[1]["f_disposition"], "TEMPLATE_CHANGED")
        self.assertTrue(rows[1]["tiers"]["S"])

    def test_traps_and_missing_current_templates_never_promote(self):
        rows, summary = self.join([pc(), pc(0x104)],
                                  [f(status="trap", tier=None), f(0x104)], [s(), s(0x104)], {})
        self.assertEqual(summary["accepted_exact_pcs"], 0)
        self.assertEqual([row["f_disposition"] for row in rows], ["DECLARED_TRAP", "NO_CURRENT_TEMPLATE"])

    def test_waived_evidence_is_counted_only_under_its_current_template(self):
        rows, _ = self.join([pc()], [f(status="waived")], [s()])
        self.assertTrue(rows[0]["accepted"])

    def test_order_independence_and_shared_owners_count_once(self):
        scope, fs, ss = [pc(), pc(0x104)], [f(), f(0x104)], [s(), s(0x104)]
        self.assertEqual(self.join(scope, fs, ss), self.join(scope[::-1], fs[::-1], ss[::-1]))
        self.assertEqual(self.join(scope, fs, ss)[1]["accepted_exact_pcs"], 2)

    def test_duplicate_and_conflicting_keys_reject(self):
        for duplicate in (pc(), pc(isa="T16", size=2)):
            with self.subTest(isa=duplicate["isa"]), self.assertRaisesRegex(InputError, "DUPLICATE"):
                self.join([pc(), duplicate], [f()], [s()])
        with self.assertRaisesRegex(InputError, "DUPLICATE"):
            self.join([pc()], [f(), f()], [s()])

    def test_malformed_or_wrong_library_and_outside_evidence_reject(self):
        for bad in (pc(rva=True), pc(size=True), pc(isa=[]), pc(isa="A32", size=2), pc(rva=0x102)):
            with self.subTest(bad=bad), self.assertRaises(InputError):
                exact_key(bad)
        with self.assertRaisesRegex(InputError, "LIBRARY"):
            self.join([pc()], [f(library="other.so")], [s()])
        with self.assertRaises(CoverageUnionError):
            self.join([pc()], [f(0x104)], [])

    def test_s_evidence_requires_complete_owner_disposition(self):
        for fields in ({"owners": []}, {"owners": ["one", "one"]}, {"structural_status": "FAIL"}):
            with self.subTest(fields=fields), self.assertRaisesRegex(InputError, "SR_LEDGER_S"):
                self.join([pc()], [f()], [s(**fields)])

    def fixture(self, root):
        rows, summary = self.join([pc(), pc(0x104)], [f(), f(0x104)], [s()])
        stream = root / LIBRARY / "exact-pcs.jsonl.gz"
        write_gzip_jsonl(stream, rows)
        body = {"schema": SCHEMA, "backend": "sr_a32", "decision": "PASS", "acceptance_rule": "F_AND_S",
                "sr_contract_id": SR_CONTRACT_ID, "inputs": {"libraries": {LIBRARY: {"source": "fixture-source"}}},
                "tier_availability": {"F": "PROVIDED", "S": "REVALIDATED", "D": "NOT_PROVIDED", "A": "NOT_PROVIDED"},
                "libraries": {LIBRARY: summary},
                "artifacts": {LIBRARY: {"path": stream.relative_to(root).as_posix(), "sha256": sha256_file(stream)}}}
        path = root / "sr-ledger.json"
        write_json(path, {**body, "artifact_identity": stable_digest(body)})
        return path, stream, rows

    def test_scoreboard_union_preserves_other_backend_sets(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, _, _ = self.fixture(Path(tmp))
            tiers = load_sr_ledger(path, library=LIBRARY, structural={(0x100, "arm", 4), (0x104, "arm", 4)},
                                   source_sha256="fixture-source")
            mproj = {(0x104, "arm", 4)}
            previous = mproj.copy()
            result = union_of({"mproj": mproj, "sr_a32": tiers["accepted"]})
            self.assertEqual(len(result), 2)
            self.assertEqual(mproj, previous)
            self.assertEqual(len(tiers["F"]), 2)
            self.assertEqual(len(tiers["accepted"]), 1)

    def test_scoreboard_rejects_changed_stream_scope_source_and_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, stream, _ = self.fixture(Path(tmp))
            scope = {(0x100, "arm", 4), (0x104, "arm", 4)}
            with self.assertRaisesRegex(InputError, "SCOPE"):
                load_sr_ledger(path, library=LIBRARY, structural=set())
            with self.assertRaisesRegex(InputError, "SOURCE"):
                load_sr_ledger(path, library=LIBRARY, structural=scope, source_sha256="different")
            original = path.read_bytes()
            report = read_json(path)
            report["decision"] = "FAIL"
            write_json(path, report)
            with self.assertRaisesRegex(InputError, "IDENTITY"):
                load_sr_ledger(path, library=LIBRARY, structural=scope)
            path.write_bytes(original)
            stream.write_bytes(b"changed")
            with self.assertRaisesRegex(InputError, "STREAM"):
                load_sr_ledger(path, library=LIBRARY, structural=scope)

    def test_no_unavailable_d_or_a_and_no_f_or_s_shortcut(self):
        for field in ("accepted", "D", "A"):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                path, stream, rows = self.fixture(root)
                changed = copy.deepcopy(rows)
                if field == "accepted":
                    changed[1][field] = True  # F alone is insufficient.
                else:
                    changed[0]["tiers"][field] = True
                write_gzip_jsonl(stream, changed)
                body = read_json(path)
                body.pop("artifact_identity")
                body["artifacts"][LIBRARY]["sha256"] = sha256_file(stream)
                write_json(path, {**body, "artifact_identity": stable_digest(body)})
                with self.assertRaises(InputError):
                    load_sr_ledger(path, library=LIBRARY, structural={exact_key(row) for row in rows})

    def test_a9_exact_stream_is_bound_to_its_existing_publication(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_gzip_jsonl(root / "sr-f-tier-exact-pcs.jsonl.gz", [f()])
            body = {"sr_contract_id": SR_CONTRACT_ID, "forms": []}
            ledger = {**body, "form_ledger_id": stable_digest(body)}
            write_json(root / "form-ledger.json", ledger)
            body = {"gate": "sr-a9-f-tier-publication", "decision": "PASS",
                    "artifacts": {"form_ledger_id": ledger["form_ledger_id"],
                                  "exact_pc_sha256": sha256_file(root / "sr-f-tier-exact-pcs.jsonl.gz")}}
            write_json(root / "sr-a9-summary.json", {**body, "report_id": stable_digest(body)})
            self.assertEqual(load_a9_publication(root)[0]["decision"], "PASS")
            write_gzip_jsonl(root / "sr-f-tier-exact-pcs.jsonl.gz", [f(0x104)])
            with self.assertRaisesRegex(InputError, "SR_LEDGER_A9"):
                load_a9_publication(root)

    def test_failed_revalidation_preserves_diagnostics_without_publication(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            source.write_bytes(b"source")
            body = {"library": LIBRARY, "sr_contract_id": SR_CONTRACT_ID, "gate": {"decision": "PASS"},
                    "inputs": {key: {"sha256": sha256_file(source)} for key in
                               ("source", "packets", "structural_scope", "executable_ownership")},
                    "artifacts": {"instances": {"sha256": sha256_file(source)}}}
            write_json(root / "census-summary.json", {**body, "census_id": stable_digest(body)})
            emitted = root / "emitted"
            (emitted / "functions").mkdir(parents=True)
            assembly = emitted / "functions/sr_f_fixture.s"
            assembly.write_text(".text\nnop\n")
            write_json(emitted / "emit-summary.json", {"library": LIBRARY, "decision": "PASS",
                       "source_digest": stable_digest({assembly.name: sha256_file(assembly)}), "image_base": 0x10000000})
            item = LedgerLibrary(EmitLibrary(LIBRARY, source, source, source, 0x10000000, source), source, emitted)

            def fail_gate(library, emitted, output, **kwargs):
                write_json(output / "sr-b2-summary.json", {"decision": "FAIL"})
                return {"decision": "FAIL", "s_tier_published": False}

            with patch("armport.sr_ledger.load_a9_publication", return_value=({"report_id": "fixture"}, {"form_ledger_id": "fixture"})), \
                    patch("armport.sr_ledger.emitted_bundle_identity", return_value="fixture"), \
                    patch("armport.sr_ledger.verify_structural_library", side_effect=fail_gate) as verifier:
                with self.assertRaisesRegex(InputError, "S_GATE"):
                    publish_sr_ledger(a9=root, libraries=[item], output=root / "new")
                self.assertEqual(verifier.call_count, 1)
            self.assertFalse((root / "new/sr-ledger.json").exists())
            self.assertTrue((root / "new/structural-revalidation" / LIBRARY / "sr-b2-summary.json").exists())

    def test_emission_digest_keeps_the_existing_assembly_source_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "functions").mkdir()
            source = root / "functions/sr_f_fixture.s"
            source.write_text(".text\nnop\n")
            write_json(root / "emit-summary.json", {"library": LIBRARY, "decision": "PASS",
                       "source_digest": stable_digest({source.name: sha256_file(source)}), "image_base": 0x10000000})
            self.assertEqual(validate_emission_summary(root, library=LIBRARY, image_base=0x10000000)["decision"], "PASS")
            source.write_text(".text\nbrk #1\n")
            with self.assertRaisesRegex(InputError, "EMISSION"):
                validate_emission_summary(root, library=LIBRARY, image_base=0x10000000)


if __name__ == "__main__":
    unittest.main()
