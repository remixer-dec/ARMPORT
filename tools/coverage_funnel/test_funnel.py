"""Focused regression suite, entirely within the independent tool directory."""

from contextlib import redirect_stdout, redirect_stderr
from dataclasses import replace
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from armport.io import (
    read_json, read_jsonl, write_json, write_jsonl, sha256_file, stable_digest,
)
from armport.mproj_bridge import MprojCacheError
from tools.coverage_funnel.accounting import (
    Candidate, Survey, analyze, combine, report_records, closed_candidates,
)
from tools.coverage_funnel.artifacts import (
    freeze_config, validate_manifest, require_unchanged, ledger, packet_corpus, _plans,
    _plain_status, _progress_iter, _ValidationProgress, _source_span_bounds,
    _validated_rejection_record, _classification_coverage,
)
from tools.coverage_funnel.planning import (
    build_proposal, COST_STAGES, cost_model, dependency_records,
)
from tools.coverage_funnel.__main__ import _FunnelRemoteProgress, main, render
from tests.mproj_support.units import _verification_unit, _unit_evidence


def pc(address, source="b" * 64, isa="arm", size=4):
    return source, address, isa, size


def candidate(label, addresses, **kwargs):
    return Candidate(label, 0, frozenset(pc(address) for address in addresses), **kwargs)


def survey(candidates=(), **kwargs):
    defaults = dict(library="fixture", source_identity="b" * 64,
                    corpus={pc(i) for i in (0, 4, 8, 12)}, baseline={pc(0)},
                    owners={0: {pc(i) for i in (0, 4, 8, 12)}},
                    candidates=tuple(candidates))
    defaults.update(kwargs)
    return Survey(**defaults)


class AccountingTests(unittest.TestCase):
    def test_classification_coverage_partitions_full_uncovered_scope(self):
        from armport.mproj_dispatcher import MprojIsaState

        class Ownership:
            seen = set()

            def candidates_for_pc(self, guest_pc, isa_state):
                self.seen.add((guest_pc, isa_state))
                return {4: (1,), 8: (2, 3)}.get(guest_pc, ())

        inputs = survey()
        ownership = Ownership()
        decisions = {
            ("fragment", 1): {"promoted": True, "dependencies": {}},
            ("fragment", 2): {"promoted": True, "dependencies": {}},
            ("fragment", 3): {
                "promoted": True,
                "dependencies": {"cfg": {"required_exits": [
                    {"target_kind": "declared_cache_runtime_helper"}
                ]}},
            },
        }
        result = _classification_coverage(
            source=inputs.source_identity,
            corpus=inputs.corpus,
            baseline=inputs.baseline,
            helper_owners={0: {pc(12)}},
            ownership=ownership,
            decisions=decisions,
        )
        self.assertEqual(result["uncovered_exact_pcs"], 3)
        self.assertEqual(result["classified_exact_pcs"], 2)
        self.assertEqual(result["residual_exact_pcs"], 1)
        self.assertEqual(result["status"], "BELOW_TARGET")
        self.assertEqual(
            ownership.seen,
            {(4, MprojIsaState.ARM), (8, MprojIsaState.ARM)},
        )

    def test_exact_funnel_alternatives_and_conservation(self):
        inputs = survey((
            candidate("a", (0, 4), executable=True),
            candidate("alternative", (4, 8), executable=False, blockers=("MEMORY", "FAULT")),
            candidate("b", (8,), executable=True),
        ), selected={"a"}, accepted_after={pc(0), pc(4)})
        report, marginal = analyze(inputs)
        self.assertEqual([s["eligible_marginal_exact_pcs"] for s in report["stages"].values()], [3, 2, 2, 1, 1])
        self.assertEqual(report["stages"]["constructed"]["raw_exact_pcs"], 3)
        for row in report["transitions"]:
            self.assertEqual(row["previous_exact_pcs"], row["retained_exact_pcs"] + row["lost_exact_pcs"])
            self.assertEqual(row["lost_exact_pcs"], sum(row["primary_reasons"].values()))
        losses = list(report_records(inputs, marginal))
        self.assertEqual(len(losses), 2)
        self.assertNotIn("MEMORY", str(report["transitions"][1]))

    def test_overlapping_blockers_are_not_an_unlock_estimate(self):
        inputs = survey((candidate("a", (4,), executable=False, blockers=("MEMORY", "FAULT")),
                         candidate("b", (4,), executable=False, blockers=("CONTROL",))))
        report, _ = analyze(inputs)
        row = report["transitions"][1]
        self.assertEqual(row["lost_exact_pcs"], 1)
        self.assertEqual(row["primary_reasons"], {"CONTROL": 1})
        self.assertEqual(row["overlapping_blocker_unions"], {"CONTROL": 1, "FAULT": 1, "MEMORY": 1})
        self.assertEqual(row["incomplete_diagnosis_exact_pcs"], 1)

        classes = {item["reason"]: item for item in dependency_records(inputs)}
        self.assertEqual(classes["MEMORY"]["candidate_units"], 1)
        self.assertEqual(classes["MEMORY"]["owner_fragments"], 1)
        self.assertEqual(classes["MEMORY"]["execution_shapes"], ["unknown"])
        self.assertEqual(
            classes["MEMORY"]["overlapping_affected_marginal_exact_pcs"], 1
        )

    def test_missing_and_partial_plans_are_unmeasured(self):
        inputs = survey((candidate("a", (4,), executable=True), candidate("b", (8,))))
        report, _ = analyze(inputs)
        stage = report["stages"]["static_executable"]
        self.assertEqual(stage["status"], "unmeasured")
        self.assertIsNone(stage["eligible_marginal_exact_pcs"])
        self.assertEqual(stage["known_executable_marginal_exact_pcs"], 1)
        self.assertEqual(stage["possible_marginal_exact_pcs"], 2)
        self.assertEqual(report["transitions"][1]["status"], "unmeasured")

    def test_missing_dependency_and_unknown_dependency_propagate(self):
        inputs = (candidate("a", (4,), executable=True, dependencies=("b",)), candidate("b", (8,)))
        self.assertEqual(closed_candidates(inputs), (set(), {"a", "b"}))
        missing = (candidate("a", (4,), executable=True, dependencies=("missing",)),)
        self.assertEqual(closed_candidates(missing), (set(), set()))
        report, _ = analyze(survey(missing))
        self.assertEqual(report["transitions"][1]["primary_reasons"], {"DEPENDENCY_NOT_EXECUTABLE": 1})

    def test_selection_must_keep_zero_marginal_companion(self):
        inputs = survey((candidate("a", (4,), executable=True, dependencies=("control",)),
                         candidate("control", (0,), executable=True)), selected={"a"})
        with self.assertRaisesRegex(ValueError, "DEPENDENCY_NOT_CLOSED"):
            analyze(inputs)

    def test_equal_addresses_in_distinct_libraries_do_not_cancel(self):
        first = survey((candidate("a", (0,), executable=True),), accepted_after={pc(0)})
        second = Survey("second", "c" * 64, {pc(0, "c" * 64)}, set(),
                        {0: {pc(0, "c" * 64)}},
                        (Candidate("a", 0, frozenset({pc(0, "c" * 64)}), executable=True),))
        reports = [analyze(first)[0], analyze(second)[0]]
        total = combine(reports)
        self.assertEqual(total["stages"]["constructed"]["raw_exact_pcs"], 2)
        self.assertEqual(total["stages"]["constructed"]["eligible_marginal_exact_pcs"], 1)
        with self.assertRaisesRegex(ValueError, "SOURCE_BOUNDARY"):
            analyze(replace(second, baseline={pc(0)}))

    def test_isa_and_width_are_part_of_instruction_identity(self):
        keys = {pc(0), pc(0, isa="thumb", size=2), pc(0, isa="thumb", size=4)}
        report, _ = analyze(survey(corpus=keys, baseline=set(), owners={0: keys}))
        self.assertEqual(report["stages"]["owner"]["raw_exact_pcs"], 3)

    def test_ambiguous_ownership_and_graph_spans_do_not_construct(self):
        inputs = survey((candidate("ambiguous", (4,), constructed=False, executable=False),),
                        owner_reasons={0: ("OWNERSHIP_AMBIGUOUS",)},
                        owner_upper_bound={pc(0), pc(4), pc(8)})
        report, _ = analyze(inputs)
        self.assertEqual(report["stages"]["constructed"]["raw_exact_pcs"], 0)
        self.assertEqual(report["transitions"][0]["primary_reasons"], {"OWNERSHIP_AMBIGUOUS": 3})
        self.assertEqual(report["owner_graph_span_upper_bound_exact_pcs"], 3)

    def test_out_of_corpus_unit_is_kept_whole_and_blocks_readiness(self):
        inputs = survey((candidate("a", (4, 16), executable=True),),
                        owners={0: {pc(4), pc(16)}})
        report, _ = analyze(inputs)
        self.assertEqual(report["stages"]["constructed"]["raw_exact_pcs"], 2)
        self.assertEqual(report["stages"]["constructed"]["eligible_marginal_exact_pcs"], 1)
        self.assertIn("OUT_OF_CORPUS_UNIT_PCS", report["blockers"])

    def test_order_independent_unions_and_loss_records(self):
        inputs = survey((candidate("z", (4, 8), executable=False, blockers=("B", "A")),
                         candidate("a", (8, 12), executable=False, blockers=("C",))))
        first, sets = analyze(inputs)
        reversed_input = replace(inputs, candidates=tuple(reversed(inputs.candidates)))
        second, other_sets = analyze(reversed_input)
        self.assertEqual(first, second)
        self.assertEqual(list(report_records(inputs, sets)), list(report_records(reversed_input, other_sets)))

    def test_acceptance_gain_is_ledger_difference_not_evidence_count(self):
        inputs = survey((candidate("a", (4,), executable=True),), selected={"a"},
                        accepted_after={pc(0)})
        report, _ = analyze(inputs)
        self.assertEqual(report["stages"]["accepted"]["eligible_marginal_exact_pcs"], 0)
        self.assertEqual(report["transitions"][-1]["primary_reasons"], {"NOT_ACCEPTED_IN_LEDGER": 1})
        with self.assertRaisesRegex(ValueError, "LEDGER_REGRESSION"):
            analyze(replace(inputs, accepted_after=set()))


class EvidenceAndPlanningTests(unittest.TestCase):
    def test_historical_rejection_identity_is_preserved(self):
        body = {
            "schema_version": 6,
            "builder_version": "historical-builder",
            "owner_record_id": "a" * 64,
            "owner_fragment_index": 7,
            "decision_id": "b" * 64,
            "reason_code": "MPROJ_UNIT_BUILD_SOURCE_CFG_NOT_LINEAR",
            "details": {"category": "control"},
        }
        row = {**body, "rejection_id": stable_digest(body)}
        self.assertEqual(
            _validated_rejection_record(row),
            (7, "a" * 64, "b" * 64,
             "MPROJ_UNIT_BUILD_SOURCE_CFG_NOT_LINEAR"),
        )
        stale = {**row, "details": {"category": "changed"}}
        with self.assertRaisesRegex(ValueError, "IDENTITY_STALE"):
            _validated_rejection_record(stale)
        unsupported = {**row, "schema_version": 5}
        with self.assertRaisesRegex(ValueError, "SCHEMA_UNSUPPORTED"):
            _validated_rejection_record(unsupported)

    def test_source_span_null_falls_back_but_malformed_span_fails(self):
        self.assertEqual(
            _source_span_bounds({"start_guest_pc": "0x10",
                                 "end_guest_pc_exclusive": "0x20"}),
            (0x10, 0x20),
        )
        self.assertIsNone(
            _source_span_bounds({"start_guest_pc": None,
                                 "end_guest_pc_exclusive": None})
        )
        with self.assertRaisesRegex(ValueError, "SOURCE_SPAN_INVALID"):
            _source_span_bounds({"start_guest_pc": "unknown",
                                 "end_guest_pc_exclusive": "0x20"})

    def test_plain_progress_is_default_renderer_for_enabled_progress(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            _plain_status("near-complete", 2028, 2029, started=0, records=2028)
            self.assertEqual(
                list(_progress_iter(range(2), label="decode", progress=True,
                                    human=False)),
                [0, 1],
            )
            callback = _ValidationProgress(
                "accepted", enabled=True, human=False)
            callback("validate-units", 1, 2)
            callback("validate-units", 2, 2)
        output = stderr.getvalue()
        self.assertIn(
            "near-complete: records=2028 work=2028/2029 remaining=1 "
            "state=WORKING progress=99.950714%",
            output,
        )
        self.assertNotIn("work=2028/2029 remaining=1 state=WORKING progress=100", output)
        self.assertIn("decode: records=2 progress=100.0%", output)
        self.assertIn(
            "accepted validate-units: records=2 work=2/2 remaining=0 "
            "state=COMPLETE progress=100.0%",
            output,
        )
        self.assertIn(" uptime=", output)
        self.assertIn(" eta=0s decision=COMPLETE", output)

    def test_plan_index_requires_current_complete_plan(self):
        from types import SimpleNamespace
        unit = _verification_unit(source_pc=4, cache_start=0, exit_pc=8)
        row = {"unit_id": unit.unit_id, "plan_id": "a" * 64}
        full = {"plan_id": row["plan_id"], "source_identity": unit.source_sha256,
                "required_obligation_ids": list(unit.required_obligation_ids),
                "directed_rejections": [], "directed_recipes": [], "fault_recipes": []}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            write_jsonl(root / "plans.jsonl", (row,))
            paths = {"source": root / "source", "plan_index": root / "plans.jsonl"}
            item = {"master_seed": 0, "instruction_limit": 100}
            arguments = (item, paths, (unit,), {}, None, unit.source_sha256, unit.runtime_sha256)
            with (patch("armport.mproj_emulator.MprojUnicornBoundaryRunner", return_value=SimpleNamespace(dispatcher=None)),
                  patch("armport.mproj_differential.MprojDifferentialHarness", return_value=SimpleNamespace(contract_id="fixture")),
                  patch("armport.mproj_runtime_state.MprojRuntimeStateContract"),
                  patch("armport.mproj_unit_campaign.build_mproj_verification_unit_execution_plan", return_value=full)):
                self.assertEqual(_plans(*arguments), {unit.unit_id})
                write_jsonl(root / "plans.jsonl", ({**row, "plan_id": "b" * 64},))
                with self.assertRaisesRegex(ValueError, "STALE_EXECUTION_PLAN"):
                    _plans(*arguments)
                write_jsonl(root / "plans.jsonl", (row,))
                full["directed_rejections"] = [{"reason_code": "UNSUPPORTED"}]
                with self.assertRaisesRegex(ValueError, "INCOMPLETE_EXECUTION_PLAN"):
                    _plans(*arguments)
                full["directed_rejections"] = []
                write_jsonl(root / "plans.jsonl", (row, row))
                with self.assertRaisesRegex(ValueError, "DUPLICATE"):
                    _plans(*arguments)

    def test_admission_runs_once_and_keeps_reason_counts_secondary(self):
        from tools.coverage_funnel.artifacts import _admission
        units = (_verification_unit(source_pc=0, cache_start=0, exit_pc=4),
                 _verification_unit(source_pc=4, cache_start=4, exit_pc=8))
        serial = _admission(units, level1=False)
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            reasons, counts = _admission(
                units,
                level1=False,
                workers=2,
                progress=True,
                label="fixture: stage=8/8 prioritize and admit",
            )
        self.assertEqual((reasons, counts), serial)
        self.assertEqual(counts, {"pairing_method": 2})
        self.assertEqual(set(reasons), {u.unit_id for u in units})
        self.assertTrue(
            all(
                value == ("MPROJ_PRE_HELPER_ADMISSION_PAIRING_METHOD",)
                for value in reasons.values()
            )
        )
        self.assertIn("stage=8/8", stderr.getvalue())
        self.assertIn("priority-unit-identities", stderr.getvalue())
        self.assertIn("admission-candidates", stderr.getvalue())

    def test_proposal_stops_for_unknown_plans_and_denominator(self):
        for inputs, gate in ((survey((candidate("a", (4,)),)), "static_plans_unmeasured"),
                             (survey((candidate("a", (4, 16), executable=True),),
                                     owners={0: {pc(4), pc(16)}}), "coverage_denominator")):
            with patch("tools.coverage_funnel.planning.prioritize_mproj_verification_units") as prioritize:
                proposal, plan = build_proposal(inputs, units=(), labels={}, options={"minimum_marginal_exact_pcs": 1})
                self.assertEqual(proposal["gate"], gate)
                self.assertIsNone(plan)
                prioritize.assert_not_called()

    def test_real_validator_ignores_unpromoted_and_rejects_foreign_and_stale(self):
        unit = _verification_unit(source_pc=0, cache_start=0, exit_pc=4)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            units, evidence = root / "units.jsonl", root / "evidence.jsonl"
            write_jsonl(units, (unit.as_record(),))
            write_jsonl(evidence, (_unit_evidence(unit, promoted=False).as_record(),))
            self.assertEqual(ledger(units, evidence, "b" * 64), set())
            write_jsonl(evidence, (_unit_evidence(unit).as_record(),))
            self.assertEqual(ledger(units, evidence, "b" * 64), {pc(0)})
            self.assertEqual(ledger(units, evidence, "b" * 64, workers=2), {pc(0)})
            with self.assertRaisesRegex(MprojCacheError, "SOURCE_BOUNDARY"):
                ledger(units, evidence, "c" * 64)
            row = unit.as_record()
            row["source_instructions"][0]["guest_pc"] = "0x4"
            write_jsonl(units, (row,))
            with self.assertRaises(MprojCacheError):
                ledger(units, evidence, "b" * 64)

    def test_proposal_threshold_precedes_selection_and_preserves_controls(self):
        control = _verification_unit(source_pc=0, cache_start=0, exit_pc=4)
        unit = _verification_unit(source_pc=4, cache_start=4, exit_pc=8)
        inputs = survey((candidate("a", (4,), executable=True, dependencies=("control",)),
                         candidate("control", (0,), executable=True)))
        labels = {control.unit_id: "control", unit.unit_id: "a"}
        with patch("tools.coverage_funnel.planning.prioritize_mproj_verification_units") as prioritize:
            proposal, plan = build_proposal(inputs, units=(control, unit), labels=labels, options={})
            self.assertEqual(proposal["gate"], "marginal_pc_upper_bound")
            self.assertIsNone(plan)
            prioritize.assert_not_called()
        proposal, plan = build_proposal(inputs, units=(control, unit), labels=labels,
                                       options={"minimum_marginal_exact_pcs": 1, "unit_limit": 1})
        self.assertEqual(proposal["selected_exact_pcs"], 1)
        self.assertEqual(proposal["selected_units"], 2)
        self.assertEqual(proposal["added_dependency_units"], 1)
        self.assertEqual({row["unit_id"] for row in plan["selections"]}, set(labels))
        self.assertEqual(proposal["cost"]["status"], "unmeasured_total")

    def test_cost_snapshot_requires_whole_attempt_and_counts_shared_once(self):
        snapshot = {"schema_version": 1, "workload": "fixture", "implementation": "current",
                    "measurement_source": "fixture samples", "sample_count": 2,
                    "hardware": "fixture", "concurrency": 2, "confidence": "low",
                    "stages": {name: {"state": 1, "fault": 1, "nzcv": 1, "shared_worker_ms": 10}
                               for name in COST_STAGES}}
        timings, summary = cost_model(snapshot)
        self.assertEqual(timings["state"], 8)
        self.assertEqual(summary["status"], "estimated")
        unit = _verification_unit(source_pc=4, cache_start=4, exit_pc=8)
        inputs = survey((candidate("a", (4,), executable=True),))
        proposal, _ = build_proposal(inputs, units=(unit,), labels={unit.unit_id: "a"},
                                    options={"minimum_marginal_exact_pcs": 1}, cost_snapshot=snapshot)
        self.assertEqual(proposal["cost"]["shared_worker_ms_counted_once"], 80)
        del snapshot["stages"]["reverse"]
        with self.assertRaisesRegex(ValueError, "INCOMPLETE"):
            cost_model(snapshot)

    def test_legacy_frontier_roundtrip_is_unchanged(self):
        from armport.mproj_unit_frontier import MprojUnitFrontierRecord
        item = MprojUnitFrontierRecord.create(family="source_cfg", owner_fragment_index=0,
                                              source_pcs=(0, 4), cache_start=0, cache_end=8)
        before = item.as_record()
        analyze(survey())
        self.assertEqual(MprojUnitFrontierRecord.from_record(before).as_record(), before)


class CLITests(unittest.TestCase):
    def test_remote_progress_failure_is_fail_free_and_disables_retries(self):
        class FailingReporter:
            calls = 0

            def report(self, **_values):
                self.calls += 1
                raise OSError("log server unavailable")

        reporter = FailingReporter()
        remote = _FunnelRemoteProgress(
            reporter, library_count=1, workers=1, started_at=0,
            interval_seconds=0,
        )
        remote(0, "fixture: stage=1/8 validate graph", 0, 10)
        remote(0, "fixture: stage=1/8 validate graph", 10, 10)
        self.assertEqual(reporter.calls, 1)
        self.assertIsNone(remote.reporter)

    def test_freeze_real_artifacts_report_read_only_and_reject_stale(self):
        from armport.extract import scan_elf
        from armport.mproj_bridge import parse_mproj_cache
        from armport.mproj_fragment_ir import build_mproj_fragment_graph
        from armport.mproj_static_closure import analyze_mproj_static_closure
        from armport.mproj_verification_builder import build_mproj_verification_units
        from tests.helpers import write_arm_elf
        from tests.test_milestone_k import _write_portable_cache

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, cache_path, runtime = root / "source.o", root / "cache", root / "runtime"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            # The portable parser fixture uses opaque profiles; static closure
            # needs the supported decoded profile format used by E3 fixtures.
            import struct
            image = bytearray(cache_path.read_bytes())
            profile_offset = struct.unpack_from("<I", image, 0x78)[0]
            image[profile_offset:profile_offset + 48] = bytes(48)
            struct.pack_into("<I", image, profile_offset + 32, 1)
            cache_path.write_bytes(image)
            runtime.write_bytes(b"fixture runtime")
            cache = parse_mproj_cache(cache_path)
            runtime_id = sha256_file(runtime)
            graph = build_mproj_fragment_graph(cache=cache, source_path=source,
                                               runtime_sha256=runtime_id, baseline_id="d" * 64)
            graph_rows = tuple(row.as_record() for row in graph.records)
            closure = analyze_mproj_static_closure(cache=cache, source_path=source,
                                                 runtime_sha256=runtime_id, graph_report=graph.report,
                                                 graph_records=graph_rows)
            closure_rows = tuple(row.as_record() for row in closure.decisions)
            packets, _ = scan_elf(source)
            write_jsonl(root / "packets.jsonl", packets)
            ownership = root / "ownership.jsonl.gz"
            construction = build_mproj_verification_units(
                cache=cache, source_path=source, runtime_sha256=runtime_id,
                graph_report=graph.report, graph_records=graph_rows,
                static_closure_report=closure.report, static_closure_records=closure_rows,
                packets=packets, packet_corpus_sha256=sha256_file(root / "packets.jsonl"),
                ownership_cache_path=ownership)
            artifacts = {"source": str(source), "cache": str(cache_path), "runtime": str(runtime),
                         "ownership_cache": str(ownership), "packets": str(root / "packets.jsonl")}
            for name, value in (("graph_report", graph.report), ("closure_report", closure.report)):
                path = root / (name + ".json")
                write_json(path, value)
                artifacts[name] = str(path)
            streams = {"graph_records": graph_rows, "closure_records": closure_rows,
                       "units": [u.as_record() for u in construction.units],
                       "anchors": [a.as_record() for a in construction.anchors],
                       "rejections": [r.as_record() for r in construction.rejections],
                       "accepted_units": [], "accepted_evidence": []}
            for name, rows in streams.items():
                path = root / (name + ".jsonl")
                write_jsonl(path, rows)
                artifacts[name] = str(path)
            config = root / "config.json"
            write_json(config, {"schema_version": 1, "libraries": [{"library": "fixture", "artifacts": artifacts}]})
            stdout, stderr = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                self.assertEqual(main(["freeze", str(config), "--output", str(root / "frozen")]), 0)
                manifest = root / "frozen/inputs.json"
                before = {name: Path(path).read_bytes() for name, path in artifacts.items()}
                result = main(["report", str(manifest), "--output", str(root / "report")])
            self.assertEqual(result, 2, stderr.getvalue())
            self.assertEqual(before, {name: Path(path).read_bytes() for name, path in artifacts.items()})
            report = read_json(root / "report/funnel-report.json")
            self.assertEqual(report["denominator_exact_pcs"], 2)
            self.assertEqual(report["stages"]["accepted"]["status"], "unmeasured")
            self.assertNotRegex(stdout.getvalue() + stderr.getvalue(), r"[0-9a-f]{64}")
            self.assertTrue((root / "report/library-0/losses.jsonl.gz").is_file())
            with redirect_stdout(stdout), redirect_stderr(stderr):
                self.assertEqual(main(["report", str(manifest), "--output", str(root / "repeat")]), 2)
                self.assertEqual(main(["propose", str(manifest), "--output", str(root / "proposal")]), 2)
            for path in (root / "report").rglob("*"):
                if path.is_file():
                    self.assertEqual(path.read_bytes(), (root / "repeat" / path.relative_to(root / "report")).read_bytes())
            self.assertFalse((root / "proposal/library-0/proposed-priority-plan.json").exists())
            config_value = read_json(config)
            config_value["libraries"].append({**config_value["libraries"][0], "library": "alias"})
            write_json(root / "duplicate.json", config_value)
            with self.assertRaisesRegex(ValueError, "DUPLICATE_SOURCE_ARTIFACT"):
                freeze_config(root / "duplicate.json")
            stamps = validate_manifest(read_json(manifest))
            with Path(artifacts["accepted_units"]).open("a") as stream:
                stream.write("\n")
            with self.assertRaisesRegex(ValueError, "CHANGED_DURING"):
                require_unchanged(stamps)
            with redirect_stderr(stderr):
                self.assertEqual(main(["report", str(manifest), "--output", str(root / "stale")]), 1)
            self.assertFalse((root / "stale").exists())
            self.assertFalse(list(root.glob(".coverage-funnel-*")))

    def test_console_is_bounded_and_hash_free(self):
        report, _ = analyze(survey())
        combined = combine([report])
        self.assertNotRegex(render(combined), r"[0-9a-f]{64}")
        self.assertIn("accepted=unmeasured", render(combined))

    def test_existing_output_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as temporary, redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                main(["freeze", "unused.json", "--output", temporary])

    def test_proposal_stops_before_next_library_after_failed_gate(self):
        inputs = survey()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = root / "manifest.json"
            write_json(manifest, {"libraries": [{"library": "one", "artifacts": {}},
                                                 {"library": "two", "artifacts": {}}]})
            with (patch("tools.coverage_funnel.__main__.validate_manifest", return_value={}),
                  patch("tools.coverage_funnel.__main__.load_survey", return_value=(inputs, (), {}, {})) as loader,
                  redirect_stdout(io.StringIO())):
                self.assertEqual(main(["propose", str(manifest), "--output", str(root / "proposal")]), 2)
            self.assertEqual(loader.call_count, 1)
            report = read_json(root / "proposal/funnel-report.json")
            self.assertEqual(report["unprocessed_libraries"], 1)

    def test_atomic_proposal_exports_existing_units_without_rewriting(self):
        unit = _verification_unit(source_pc=4, cache_start=0, exit_pc=8)
        inputs = survey((candidate("a", (4,), executable=True),))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = root / "manifest.json"
            write_json(manifest, {"libraries": [{"library": "fixture", "artifacts": {},
                                                 "proposal": {"minimum_marginal_exact_pcs": 1}}]})
            with (patch("tools.coverage_funnel.__main__.validate_manifest", return_value={}),
                  patch("tools.coverage_funnel.__main__.load_survey", return_value=(inputs, (unit,), {unit.unit_id: "a"}, {})),
                  redirect_stdout(io.StringIO())):
                self.assertEqual(main(["propose", str(manifest), "--output", str(root / "proposal")]), 0)
            exported = list(read_jsonl(root / "proposal/library-0/proposed-units.jsonl.gz"))
            self.assertEqual(exported, [unit.as_record()])


if __name__ == "__main__":
    unittest.main()
